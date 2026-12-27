//! Reads a document to its end and holds what decryption needs of it: the
//! selected `EncryptedData`, and the keys that may belong to it wherever they
//! stand, each inside the tags of the elements around it.

use std::{string::String, vec::Vec};

use super::EncryptedDataSelection;
use super::cipher_value::{CipherValue, Ended};
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Characters as _, Element, Event, EventReader, Item};
use crate::xml_input::lexical::escape_attribute;
use crate::xmldsig::streamed::StreamedElement;
use crate::xmldsig::streamed::characters::{ReadDocument, StreamedText};
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::prologue::MetIds;
use crate::xmldsig::streamed::walk::{Occurrence, Positions, Stop, ids};
use crate::xmlenc::XmlEncError;
use crate::xmlenc::types::{XMLENC_NS, XMLENC11_NS};

/// What was read of a document.
pub(super) struct Scanned<'s> {
    /// The small document that stands for the one that was read.
    pub(super) document: String,
    /// Where the selected `EncryptedData` starts in it. Its `CipherValue` is
    /// left empty there.
    pub(super) offset: usize,
    /// The octets of that `CipherValue`.
    pub(super) ciphertext: Ended<'s>,
    pub(super) element: StreamedElement,
    pub(super) read: ReadDocument<'s>,
}

/// An open element.
struct Open {
    element: Element,
    /// Where its start tag starts in the small document.
    tag: usize,
    /// Something inside it stays in the small document.
    retained: bool,
}

/// The outermost open element of which all content is held.
struct Held {
    depth: usize,
    /// How many IDs were held when it started.
    named: usize,
    /// It is, or holds, something decryption may need.
    needed: bool,
}

/// The text right beside the selected element of which the small document has
/// to keep something: what comes in the place of the element may not form
/// `]]>` with it (XML 1.0, 2.4).
#[derive(Clone, Copy)]
enum Brackets {
    /// How many `]`, at most two, end the text that was read last.
    Before(usize),
    /// How many `]` are all that follows the element so far.
    After(usize),
    /// Nothing more has to be kept.
    Passed,
}

impl Brackets {
    /// The next text in the document. Returns what has to be kept of the text
    /// after the element.
    fn text(&mut self, text: &str) -> &'static str {
        match self {
            Self::Before(count) => {
                let last = text.len() - text.trim_end_matches(']').len();
                let all = if last == text.len() {
                    *count + last
                } else {
                    last
                };
                *count = all.min(2);
            }
            Self::After(count) => {
                for character in text.bytes() {
                    match (character, *count) {
                        (b']', 0 | 1) => *count += 1,
                        (b'>', count) => {
                            *self = Self::Passed;
                            return ["]]>", "]>", ">"][2 - count];
                        }
                        _ => {
                            *self = Self::Passed;
                            break;
                        }
                    }
                }
            }
            Self::Passed => {}
        }
        ""
    }

    /// Anything but text comes next.
    fn markup(&mut self) {
        *self = match self {
            Self::Before(_) => Self::Before(0),
            Self::After(_) | Self::Passed => Self::Passed,
        };
    }
}

struct Selected {
    offset: usize,
    depth: usize,
    element: StreamedElement,
}

pub(super) struct Scan<'a, 's> {
    selection: EncryptedDataSelection<'a>,
    registrations: &'a [IdAttributeRegistration],
    max_element: usize,
    max_prefix: usize,
    open: Vec<Open>,
    positions: Positions,
    document: String,
    held: Option<Held>,
    /// The IDs of the elements in the small document.
    named: Vec<String>,
    /// How many elements are around the start node, while it is open.
    under: Option<usize>,
    /// The occurrences of the start node.
    start: Occurrence,
    /// The occurrences of what is selected.
    met: Occurrence,
    selected: Option<Selected>,
    brackets: Brackets,
    /// How many `CipherValue`s the selected element had so far.
    values: Occurrence,
    /// The text of the first one is being read.
    capturing: bool,
    ciphertext: CipherValue<'s>,
    ids: MetIds,
}

fn is(element: &Element, namespace: &str, name: &str) -> bool {
    element.name == name && element.namespace.as_deref() == Some(namespace)
}

/// Whether a key may be found by `element`, which it holds.
fn binds_key(element: &Element) -> bool {
    is(element, XMLENC_NS, "ReferenceList")
        || is(element, XMLENC_NS, "CarriedKeyName")
        || is(element, XMLENC11_NS, "DerivedKeyName")
}

impl<'a, 's> Scan<'a, 's> {
    /// Reads what is selected; `ciphertext` takes its `CipherValue`.
    pub(super) fn new(
        selection: EncryptedDataSelection<'a>,
        registrations: &'a [IdAttributeRegistration],
        resources: &ResourcePolicy,
        ciphertext: CipherValue<'s>,
    ) -> Self {
        Self {
            selection,
            registrations,
            max_element: resources.max_streamed_element_bytes,
            max_prefix: resources.max_streamed_prefix_bytes,
            open: Vec::new(),
            positions: Positions::new(),
            document: String::new(),
            held: None,
            named: Vec::new(),
            under: None,
            start: Occurrence::None,
            met: Occurrence::None,
            selected: None,
            brackets: Brackets::Before(0),
            values: Occurrence::None,
            capturing: false,
            ciphertext,
            ids: MetIds::new(resources.max_streamed_prefix_bytes, None),
        }
    }

    /// Reads the whole document.
    pub(super) fn read(
        mut self,
        operation: &Operation<'s>,
        text: StreamedText<'s>,
    ) -> Result<Scanned<'s>, XmlEncError> {
        let mut reader = operation.events(text)?;
        while let Some(item) = reader
            .next()
            .map_err(|failure| operation.stopped(Stop::from(failure)))?
        {
            self.item(operation, &mut reader, item)?;
        }
        self.finish(reader.into_characters().read_whole()?)
    }

    fn item(
        &mut self,
        operation: &Operation<'_>,
        reader: &mut EventReader<StreamedText<'_>>,
        item: Item,
    ) -> Result<(), XmlEncError> {
        match &item.event {
            Event::Start(element) => {
                self.enter(element, &item, reader)?;
                self.brackets.markup();
                let tag = self.document.len();
                self.hold(reader.text_of(&item))?;
                self.positions.enter();
                let Event::Start(element) = item.event else {
                    unreachable!("the item is a start tag");
                };
                self.open.push(Open {
                    element,
                    tag,
                    retained: false,
                });
                self.begin_capture();
                let depth = self.open.len() - 1;
                if let Some(selected) = &mut self.selected
                    && selected.depth == depth
                    && selected.offset == tag
                {
                    let open = self.open.iter().map(|open| &open.element);
                    selected.element.path = self.positions.path(open);
                }
            }
            Event::End => self.leave(&item, reader)?,
            Event::Text(text) if self.captures() => {
                operation
                    .work()
                    .charge(text.len())
                    .map_err(XmlEncError::from)?;
                let before = self.ciphertext.held_len();
                self.ciphertext.push(text)?;
                reader
                    .characters_mut()
                    .holds_replaced(self.ciphertext.held_len() - before)?;
            }
            _ if self.held.is_some() => self.hold(reader.text_of(&item))?,
            Event::Text(_) => {
                let kept = self.brackets.text(reader.text_of(&item));
                self.hold(kept)?;
            }
            _ => self.brackets.markup(),
        }
        Ok(())
    }

    /// Takes note of `element`, whose start tag `item` is.
    fn enter(
        &mut self,
        element: &Element,
        item: &Item,
        reader: &mut EventReader<StreamedText<'_>>,
    ) -> Result<(), XmlEncError> {
        let depth = self.open.len();
        if let Some(id) = self.selection.start_node()
            && ids(element, self.registrations).any(|met| met == id)
        {
            self.start = self.start.next();
            self.under = (self.start == Occurrence::One).then_some(depth);
        }
        let encrypted = is(element, XMLENC_NS, "EncryptedData");
        let selected = encrypted && self.selects(element);
        if selected {
            if let (None, Brackets::Before(count)) = (&self.held, self.brackets) {
                self.hold(&"]]"[..count])?;
            }
            self.selected = Some(Selected {
                offset: self.document.len(),
                depth,
                element: StreamedElement {
                    path: Vec::new(),
                    bytes: item.bytes.clone(),
                },
            });
            reader.characters_mut().replaced_from(item.bytes.start)?;
        }
        let key = is(element, XMLENC_NS, "EncryptedKey") || is(element, XMLENC11_NS, "DerivedKey");
        if self.held.is_none() && (selected || key) {
            self.held = Some(Held {
                depth,
                named: self.named.len(),
                needed: false,
            });
        }
        let first = self.named.len();
        let mut earlier: Vec<&str> = Vec::new();
        for id in ids(element, self.registrations) {
            // An element may repeat its own ID in several attributes.
            if !earlier.contains(&id) {
                self.ids.add(id, false);
                earlier.push(id);
            }
        }
        if let Some(held) = &mut self.held {
            self.named.extend(earlier.into_iter().map(String::from));
            held.needed |= selected || self.named.len() > first || binds_key(element);
        }
        Ok(())
    }

    /// Whether the selection is `element`, an `EncryptedData`.
    fn selects(&mut self, element: &Element) -> bool {
        let wanted = match self.selection {
            EncryptedDataSelection::Only | EncryptedDataSelection::First => true,
            EncryptedDataSelection::Id(id) => element
                .attributes()
                .any(|own| own.namespace.is_none() && own.name == "Id" && own.value == id),
            EncryptedDataSelection::OnlyUnder(_) | EncryptedDataSelection::FirstUnder(_) => {
                self.under.is_some()
            }
        };
        if wanted {
            self.met = self.met.next();
        }
        wanted && self.met == Occurrence::One
    }

    /// Starts to take the text of the innermost open element, if that is the
    /// first `CipherValue` of the selected element.
    fn begin_capture(&mut self) {
        let Some(selected) = &self.selected else {
            return;
        };
        // Another element at this depth may follow the selected one.
        if let Some([own, data, value]) = self.open.get(selected.depth..)
            && own.tag == selected.offset
            && is(&data.element, XMLENC_NS, "CipherData")
            && is(&value.element, XMLENC_NS, "CipherValue")
        {
            // A second one is held, and refused when it is parsed.
            self.values = self.values.next();
            self.capturing = self.values == Occurrence::One;
        }
    }

    /// Whether text here is that of the `CipherValue`.
    fn captures(&self) -> bool {
        self.capturing
            && self
                .selected
                .as_ref()
                .is_some_and(|selected| self.open.len() == selected.depth + 3)
    }

    /// Takes note of the end of the innermost open element.
    fn leave(
        &mut self,
        item: &Item,
        reader: &mut EventReader<StreamedText<'_>>,
    ) -> Result<(), XmlEncError> {
        if self.captures() {
            self.capturing = false;
            let before = self.ciphertext.held_len();
            self.ciphertext.end()?;
            reader
                .characters_mut()
                .holds_replaced(self.ciphertext.held_len() - before)?;
        }
        let closed = self.open.pop().expect("an element is open where one ends");
        self.positions.leave();
        let depth = self.open.len();
        self.brackets.markup();
        if let Some(selected) = &mut self.selected
            && selected.depth == depth
            && selected.offset == closed.tag
        {
            self.brackets = Brackets::After(0);
            selected.element.bytes.end = item.bytes.end;
            reader.characters_mut().replaced_to(item.bytes.end)?;
        }
        self.under.take_if(|under| *under == depth);

        let mut retained = closed.retained;
        match &self.held {
            Some(held) if held.depth < depth => {
                return self.hold(reader.text_of(item));
            }
            Some(held) => {
                retained = held.needed;
                if !retained {
                    self.named.truncate(held.named);
                }
                self.held = None;
            }
            None if retained => {
                let own = ids(&closed.element, self.registrations).map(String::from);
                self.named.extend(own);
                if depth == 0 {
                    self.repeat_ids()?;
                }
            }
            None => {}
        }
        if !retained {
            self.document.truncate(closed.tag);
            return Ok(());
        }
        if let Some(parent) = self.open.last_mut() {
            parent.retained = true;
        }
        self.hold(reader.text_of(item))
    }

    /// Lets each ID in the small document that several elements of the whole
    /// document have select nothing in the small one either: another element
    /// there has it as well. All elements were met.
    fn repeat_ids(&mut self) -> Result<(), XmlEncError> {
        let mut named = core::mem::take(&mut self.named);
        named.sort_unstable();
        named.dedup();
        for id in named {
            let Some(met) = self.ids.get(&id) else {
                return Err(PolicyViolation::ResourceLimitExceeded {
                    resource: resource_name::STREAMED_PREFIX_BYTES,
                    maximum: self.max_prefix,
                }
                .into());
            };
            if met.times == Occurrence::Several {
                self.hold(&format!("<x xmlns=\"\" ID=\"{}\"/>", escape_attribute(&id)))?;
            }
        }
        Ok(())
    }

    /// Adds `text` to the small document.
    fn hold(&mut self, text: &str) -> Result<(), XmlEncError> {
        if text.len() > self.max_element - self.document.len() {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::STREAMED_ELEMENT_BYTES,
                maximum: self.max_element,
                actual: self.document.len() + text.len(),
            }
            .into());
        }
        self.document.push_str(text);
        Ok(())
    }

    fn finish(self, read: ReadDocument<'s>) -> Result<Scanned<'s>, XmlEncError> {
        if let Some(id) = self.selection.start_node()
            && self.start != Occurrence::One
        {
            return Err(XmlEncError::SelectedNodeUnavailable { id: id.into() });
        }
        let selected = self.selected.ok_or(XmlEncError::EncryptedDataNotFound)?;
        if self.met == Occurrence::Several && self.selection.is_only() {
            return Err(XmlEncError::AmbiguousEncryptedData);
        }
        Ok(Scanned {
            document: self.document,
            offset: selected.offset,
            ciphertext: self.ciphertext.into_octets()?,
            element: selected.element,
            read,
        })
    }
}
