//! Reads a document to its end and holds what decryption needs of it: the
//! ciphertext of the selected `EncryptedData`, and the small document with the
//! rest of it and the keys.

use std::string::String;

use super::EncryptedDataSelection;
use super::cipher_value::{CipherValue, Ended};
use crate::policy::ResourcePolicy;
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Characters as _, Element, Event, EventReader, Item};
use crate::xmldsig::streamed::StreamedElement;
use crate::xmldsig::streamed::characters::{ReadDocument, StreamedText};
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::walk::{Occurrence, Positions, Stop, ids};
use crate::xmlenc::XmlEncError;
use crate::xmlenc::small_document::{SmallDocument, is};
use crate::xmlenc::types::XMLENC_NS;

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

struct Selected {
    /// Where it starts in the small document.
    offset: usize,
    depth: usize,
    /// Its end was not read yet.
    open: bool,
    element: StreamedElement,
}

pub(super) struct Scan<'a, 's> {
    selection: EncryptedDataSelection<'a>,
    registrations: &'a [IdAttributeRegistration],
    positions: Positions,
    document: SmallDocument<'a>,
    /// How many elements are around the start node, while it is open.
    under: Option<usize>,
    /// The occurrences of the start node.
    start: Occurrence,
    /// The occurrences of what is selected.
    met: Occurrence,
    selected: Option<Selected>,
    /// How many `CipherValue`s the selected element had so far.
    values: Occurrence,
    /// The text of the first one is being read.
    capturing: bool,
    ciphertext: CipherValue<'s>,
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
            positions: Positions::new(),
            document: SmallDocument::new(registrations, resources),
            under: None,
            start: Occurrence::None,
            met: Occurrence::None,
            selected: None,
            values: Occurrence::None,
            capturing: false,
            ciphertext,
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
        match item.event {
            Event::Start(ref element) => {
                let selected = self.selects(element);
                if selected {
                    reader.characters_mut().replaced_from(item.bytes.start)?;
                }
                let tag = reader.text_of(&item);
                let Event::Start(element) = item.event else {
                    unreachable!("the item is a start tag");
                };
                let offset = self.document.enter(element, tag, selected)?;
                self.positions.enter();
                if selected {
                    let open = self.document.open();
                    self.selected = Some(Selected {
                        offset,
                        depth: open.len() - 1,
                        open: true,
                        element: StreamedElement {
                            path: self.positions.path(open.iter().map(|open| &open.element)),
                            bytes: item.bytes,
                        },
                    });
                }
                self.begin_capture();
            }
            Event::End => self.leave(&item, reader)?,
            Event::Text(ref text) if self.captures() => {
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
            _ => {
                let written = reader.text_of(&item);
                self.document.pass(item.event, written)?;
            }
        }
        Ok(())
    }

    /// Whether `element`, which comes next, is the selected one.
    fn selects(&mut self, element: &Element) -> bool {
        if let Some(id) = self.selection.start_node()
            && ids(element, self.registrations).any(|met| met == id)
        {
            self.start = self.start.next();
            self.under = (self.start == Occurrence::One).then_some(self.document.open().len());
        }
        if !is(element, XMLENC_NS, "EncryptedData") {
            return false;
        }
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
        if let Some(selected) = &self.selected
            && selected.open
            && let Some([_, data, value]) = self.document.open().get(selected.depth..)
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
                .is_some_and(|selected| self.document.open().len() == selected.depth + 3)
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
        self.positions.leave();
        let depth = self.document.open().len() - 1;
        if let Some(selected) = &mut self.selected
            && selected.open
            && selected.depth == depth
        {
            selected.open = false;
            selected.element.bytes.end = item.bytes.end;
            reader.characters_mut().replaced_to(item.bytes.end)?;
        }
        self.under.take_if(|under| *under == depth);
        Ok(self.document.leave(reader.text_of(item))?)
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
            document: self.document.into_text(),
            offset: selected.offset,
            ciphertext: self.ciphertext.into_octets()?,
            element: selected.element,
            read,
        })
    }
}
