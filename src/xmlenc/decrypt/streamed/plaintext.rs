//! Checks a plaintext in storage where the encrypted data stood, without a
//! tree and without holding it.

use std::{string::String, vec::Vec};

use crate::document::{ReplacementShape, StreamingWork, XmlDocumentError, text_tokens_complete};
use crate::xml::stream::{Characters, Event, Failure, Item, Units};
use crate::xml_input::lexical::decode_references;
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::record::PartReading;
use crate::xmldsig::streamed::walk::Stop;
use crate::xmlenc::XmlEncError;

/// The characters of a plaintext in storage, in pieces.
pub(super) struct PlaintextText<'r> {
    octets: PartReading<'r>,
    /// The start of a character that the next piece completes.
    partial: Vec<u8>,
    work: &'r StreamingWork,
}

impl<'r> PlaintextText<'r> {
    pub(super) fn new(octets: PartReading<'r>, work: &'r StreamingWork) -> Self {
        Self {
            octets,
            partial: Vec::new(),
            work,
        }
    }

    /// Appends the characters that come next to `text`. Returns `false`, and
    /// appends nothing, after the last.
    pub(super) fn next(&mut self, text: &mut String) -> Result<bool, XmlEncError> {
        let Some(mut octets) = self.octets.next_piece()? else {
            return if self.partial.is_empty() {
                Ok(false)
            } else {
                Err(malformed(&self.partial))
            };
        };
        self.work.charge(octets.len())?;
        while !self.partial.is_empty() {
            let Some((first, rest)) = octets.split_first() else {
                return Ok(true);
            };
            self.partial.push(*first);
            octets = rest;
            match core::str::from_utf8(&self.partial) {
                Ok(character) => {
                    text.push_str(character);
                    self.partial.clear();
                }
                Err(error) if error.error_len().is_none() => {}
                Err(_) => return Err(malformed(&self.partial)),
            }
        }
        match core::str::from_utf8(octets) {
            Ok(characters) => text.push_str(characters),
            Err(error) => {
                let (whole, rest) = octets.split_at(error.valid_up_to());
                if let Some(length) = error.error_len() {
                    return Err(malformed(&rest[..length]));
                }
                text.push_str(core::str::from_utf8(whole).expect("these octets were valid"));
                self.partial.extend_from_slice(rest);
            }
        }
        Ok(true)
    }
}

/// The refusal of `octets`, which are no UTF-8. The error keeps the octets it
/// is made of, so it gets no others of the plaintext.
fn malformed(octets: &[u8]) -> XmlEncError {
    String::from_utf8(octets.to_vec())
        .expect_err("these octets are not valid")
        .into()
}

/// The small document with the plaintext in the place of the encrypted data.
struct Spliced<'r> {
    before: Option<&'r str>,
    plaintext: PlaintextText<'r>,
    after: &'r str,
    /// How the document encodes the plaintext, and how many bytes that takes
    /// as far as it was read.
    units: Units,
    encoded: u64,
}

impl Characters for Spliced<'_> {
    type Error = XmlEncError;

    fn more(&mut self, text: &mut String) -> Result<bool, XmlEncError> {
        if let Some(before) = self.before.take() {
            text.push_str(before);
            return Ok(false);
        }
        let start = text.len();
        if self.plaintext.next(text)? {
            self.encoded += self.units.width(&text[start..]);
            return Ok(false);
        }
        text.push_str(self.after);
        Ok(true)
    }

    fn layout(&self) -> Option<(usize, Units)> {
        Some((0, Units::Utf8))
    }
}

/// Refuses `plaintext` between `before` and `after` where the replacement in a
/// tree refuses it. Returns how many bytes it takes in a document of `units`.
pub(super) fn check<'r>(
    operation: &'r Operation<'_>,
    plaintext: PartReading<'r>,
    (before, after): (&'r str, &'r str),
    shape: ReplacementShape,
    units: Units,
) -> Result<u64, XmlEncError> {
    let start = before.len() as u64;
    let mut slot = Slot {
        start,
        end: start + plaintext.len(),
        shape,
        depth: 0,
        around: 0,
        elements: 0,
        section: false,
        passed: false,
    };
    let mut reader = operation.events(Spliced {
        before: Some(before),
        plaintext: PlaintextText::new(plaintext, operation.work()),
        after,
        units,
        encoded: 0,
    })?;
    loop {
        let next = reader.next().map_err(|failure| match failure {
            Failure::Characters(error) => error,
            Failure::Markup => operation.stopped(Stop::Reading(Failure::Markup)).into(),
            Failure::Document(error) => operation
                .stopped(Stop::Reading(Failure::Document(error)))
                .into(),
        })?;
        let Some(item) = next else {
            slot.finish()?;
            return Ok(reader.into_characters().encoded);
        };
        slot.item(&item, reader.text_of(&item))?;
    }
}

fn escaped() -> XmlEncError {
    XmlDocumentError::escaped_replacement().into()
}

/// The place of the plaintext, and what was met in it.
struct Slot {
    start: u64,
    end: u64,
    shape: ReplacementShape,
    /// How many elements are open.
    depth: usize,
    /// How many of them were opened before the slot.
    around: usize,
    /// How many elements the plaintext has outside its other elements.
    elements: usize,
    /// A CDATA section is open.
    section: bool,
    /// Something after the slot was met.
    passed: bool,
}

impl Slot {
    /// Takes note of `item`, whose markup is `markup`.
    fn item(&mut self, item: &Item, markup: &str) -> Result<(), XmlEncError> {
        let range = &item.text;
        // An event of a construct that another event precedes is empty, and
        // lies where the construct ends.
        let inside = if range.is_empty() {
            self.start < range.start && range.start <= self.end
        } else {
            self.start < range.end && range.start < self.end
        };
        if !inside {
            if range.start >= self.end && !range.is_empty() && !self.passed {
                self.passed = true;
                self.closed()?;
            }
            match item.event {
                Event::Start(_) => self.depth += 1,
                Event::End => self.depth -= 1,
                _ => {}
            }
            if range.end <= self.start {
                self.around = self.depth;
            }
            return Ok(());
        }
        let whole = self.start <= range.start && range.end <= self.end;
        let place = |place: u64| {
            usize::try_from(place - range.start).expect("the markup of one item is in memory")
        };
        let own = &markup[place(range.start.max(self.start))..place(range.end.min(self.end))];
        match &item.event {
            Event::Text(text) => {
                self.delimiters(own);
                // Text folded with what stands beside the plaintext.
                if whole {
                    return self.text(text);
                }
                if !text_tokens_complete(own) {
                    return Err(escaped());
                }
                if !self.stands_beside_the_element() {
                    return Ok(());
                }
                // White space may be written as references (XML 1.0, 4.1). A
                // document with other entities is not read in one pass.
                self.text(&decode_references(own).map_err(|_| escaped())?)
            }
            _ if !whole => Err(escaped()),
            Event::Start(_) => {
                if self.depth == self.around {
                    self.elements += 1;
                }
                self.depth += 1;
                Ok(())
            }
            Event::End if self.depth == self.around => Err(escaped()),
            Event::End => {
                self.depth -= 1;
                Ok(())
            }
            Event::Comment(_) | Event::ProcessingInstruction { .. } => Ok(()),
            Event::Nothing => {
                if self.delimiters(own) || own.trim().is_empty() {
                    return Ok(());
                }
                // Markup that stands only at the start of a document.
                Err(escaped())
            }
        }
    }

    /// Takes note of the delimiters of a CDATA section, which are read alone
    /// or with its content. Neither may stand in other text. Returns whether
    /// there was one.
    fn delimiters(&mut self, markup: &str) -> bool {
        let starts = !self.section && markup.starts_with("<![CDATA[");
        self.section |= starts;
        let ends = self.section && markup.ends_with("]]>");
        self.section &= !ends;
        starts || ends
    }

    /// Whether text here may be white space only.
    fn stands_beside_the_element(&self) -> bool {
        self.shape == ReplacementShape::SingleElement && self.depth == self.around
    }

    fn text(&self, text: &str) -> Result<(), XmlEncError> {
        if self.stands_beside_the_element() && !text.trim().is_empty() {
            return Err(XmlDocumentError::not_single_element().into());
        }
        Ok(())
    }

    /// Whether all that the plaintext opened was closed in it.
    fn closed(&self) -> Result<(), XmlEncError> {
        if self.section || self.depth != self.around {
            return Err(escaped());
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), XmlEncError> {
        if self.shape == ReplacementShape::SingleElement && self.elements != 1 {
            return Err(XmlDocumentError::not_single_element().into());
        }
        Ok(())
    }
}
