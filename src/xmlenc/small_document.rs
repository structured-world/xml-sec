//! The small document that stands for an encrypted one that is streamed.
//!
//! It is what decryption holds and parses: the `EncryptedData`, and the keys
//! that may belong to it wherever they stand, each inside the tags of the
//! elements around it. Encryption makes the same one of the document it
//! writes, so the limits on it admit the same documents in both directions.

use alloc::{format, string::String, vec::Vec};

use super::types::{XMLENC_NS, XMLENC11_NS};
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Element, Event};
use crate::xml_input::lexical::escape_attribute;
use crate::xmldsig::streamed::enclosed::admit_enclosed;
use crate::xmldsig::streamed::prologue::MetIds;
use crate::xmldsig::streamed::walk::{Occurrence, ids};

/// An open element.
pub(super) struct Open {
    pub(super) element: Element,
    /// It is the encrypted data.
    data: bool,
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

/// The text right beside the encrypted data of which the small document has to
/// keep something: what comes in the place of the element may not form `]]>`
/// with it (XML 1.0, 2.4).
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

pub(super) struct SmallDocument<'a> {
    registrations: &'a [IdAttributeRegistration],
    max_element: usize,
    max_prefix: usize,
    open: Vec<Open>,
    text: String,
    held: Option<Held>,
    /// The IDs of the elements in the small document.
    named: Vec<String>,
    brackets: Brackets,
    /// The IDs of all elements met.
    ids: MetIds,
}

pub(super) fn is(element: &Element, namespace: &str, name: &str) -> bool {
    element.name == name && element.namespace.as_deref() == Some(namespace)
}

/// Whether a key may be found by `element`, which it holds.
fn binds_key(element: &Element) -> bool {
    is(element, XMLENC_NS, "ReferenceList")
        || is(element, XMLENC_NS, "CarriedKeyName")
        || is(element, XMLENC11_NS, "DerivedKeyName")
}

impl<'a> SmallDocument<'a> {
    pub(super) fn new(
        registrations: &'a [IdAttributeRegistration],
        resources: &ResourcePolicy,
    ) -> Self {
        Self {
            registrations,
            max_element: resources.max_streamed_element_bytes,
            max_prefix: resources.max_streamed_prefix_bytes,
            open: Vec::new(),
            text: String::new(),
            held: None,
            named: Vec::new(),
            brackets: Brackets::Before(0),
            ids: MetIds::new(resources.max_streamed_prefix_bytes, None),
        }
    }

    /// The open elements, from the document element inwards.
    pub(super) fn open(&self) -> &[Open] {
        &self.open
    }

    /// The small document, once the whole document has passed.
    pub(super) fn into_text(self) -> String {
        self.text
    }

    /// Takes the next `event` of the document, `written` there, which does not
    /// start the encrypted data.
    pub(super) fn pass(&mut self, event: Event, written: &str) -> Result<(), PolicyViolation> {
        match event {
            Event::Start(element) => self.enter(element, written, false).map(|_| ()),
            Event::End => self.leave(written),
            _ if self.held.is_some() => self.hold(written),
            Event::Text(_) => {
                let kept = self.brackets.text(written);
                self.hold(kept)
            }
            _ => {
                self.brackets.markup();
                Ok(())
            }
        }
    }

    /// Enters `element`, which `tag` starts; it is the encrypted data if
    /// `data`. Returns where it starts in the small document.
    pub(super) fn enter(
        &mut self,
        element: Element,
        tag: &str,
        data: bool,
    ) -> Result<usize, PolicyViolation> {
        if data && let (None, Brackets::Before(count)) = (&self.held, self.brackets) {
            self.hold(&"]]"[..count])?;
        }
        self.brackets.markup();
        let key =
            is(&element, XMLENC_NS, "EncryptedKey") || is(&element, XMLENC11_NS, "DerivedKey");
        if self.held.is_none() && (data || key) {
            self.held = Some(Held {
                depth: self.open.len(),
                named: self.named.len(),
                needed: false,
            });
        }
        let own = || ids(&element, self.registrations);
        for (index, id) in own().enumerate() {
            // An element may repeat its own ID in several attributes.
            if !own().take(index).any(|earlier| earlier == id) {
                self.ids.add(id, false);
            }
        }
        if let Some(held) = &mut self.held {
            let first = self.named.len();
            self.named.extend(own().map(String::from));
            held.needed |= data || self.named.len() > first || binds_key(&element);
        }
        let start = self.text.len();
        self.hold(tag)?;
        self.open.push(Open {
            element,
            data,
            tag: start,
            retained: false,
        });
        Ok(start)
    }

    /// Leaves the innermost open element, which `tag` ends.
    pub(super) fn leave(&mut self, tag: &str) -> Result<(), PolicyViolation> {
        let closed = self.open.pop().expect("an element is open where one ends");
        let depth = self.open.len();
        if closed.data {
            self.brackets = Brackets::After(0);
        } else {
            self.brackets.markup();
        }
        let mut retained = closed.retained;
        match &self.held {
            Some(held) if held.depth < depth => return self.hold(tag),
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
            self.text.truncate(closed.tag);
            return Ok(());
        }
        if let Some(parent) = self.open.last_mut() {
            parent.retained = true;
        }
        self.hold(tag)
    }

    /// Lets each ID in the small document that several elements of the whole
    /// document have select nothing in the small one either: another element
    /// there has it as well. All elements were met.
    fn repeat_ids(&mut self) -> Result<(), PolicyViolation> {
        let mut named = core::mem::take(&mut self.named);
        named.sort_unstable();
        named.dedup();
        for id in named {
            let Some(met) = self.ids.get(&id) else {
                return Err(PolicyViolation::ResourceLimitExceeded {
                    resource: resource_name::STREAMED_PREFIX_BYTES,
                    maximum: self.max_prefix,
                });
            };
            if met.times == Occurrence::Several {
                self.hold(&format!("<x xmlns=\"\" ID=\"{}\"/>", escape_attribute(&id)))?;
            }
        }
        Ok(())
    }

    fn hold(&mut self, text: &str) -> Result<(), PolicyViolation> {
        admit_enclosed(self.max_element, self.text.len() + text.len())?;
        self.text.push_str(text);
        Ok(())
    }
}
