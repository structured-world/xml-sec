//! One element of a document that is read, held inside the tags around it.

use alloc::{string::String, vec::Vec};

use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::xml::stream::Element;

/// The start tags open at the place reached, as written, and what is held
/// after them, within the limit on a security element.
///
/// Signing and verification both hold a signature this way, and encryption the
/// encrypted data that decryption will hold, so one limit admits the same
/// documents in both directions.
pub(crate) struct Enclosed {
    text: String,
    /// Where each open start tag begins in `text`.
    tags: Vec<usize>,
    maximum: usize,
}

impl Enclosed {
    pub(crate) fn new(resources: &ResourcePolicy) -> Self {
        Self {
            text: String::new(),
            tags: Vec::new(),
            maximum: resources.max_streamed_element_bytes,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.text.len()
    }

    /// Enters the element that `tag` starts.
    pub(crate) fn enter(&mut self, tag: &str) -> Result<(), PolicyViolation> {
        self.tags.push(self.text.len());
        self.hold(tag)
    }

    /// Leaves the innermost element, of which nothing is needed.
    pub(crate) fn leave(&mut self) {
        let start = self.tags.pop().expect("an element is left once");
        self.text.truncate(start);
    }

    /// Adds `text` inside the innermost element.
    pub(crate) fn hold(&mut self, text: &str) -> Result<(), PolicyViolation> {
        admit_enclosed(self.maximum, self.text.len() + text.len())?;
        self.text.push_str(text);
        Ok(())
    }

    pub(crate) fn take_text(&mut self) -> String {
        core::mem::take(&mut self.text)
    }
}

/// Whether a security element may be held that takes `length` bytes inside the
/// tags around it.
pub(crate) fn admit_enclosed(maximum: usize, length: usize) -> Result<(), PolicyViolation> {
    if length > maximum {
        return Err(PolicyViolation::ResourceLimit {
            resource: resource_name::STREAMED_ELEMENT_BYTES,
            maximum,
            actual: length,
        });
    }
    Ok(())
}

/// The end tags of `elements`, given from the inside out.
pub(crate) fn end_tags<'e>(elements: impl IntoIterator<Item = &'e Element>) -> String {
    let mut tags = String::new();
    for element in elements {
        tags.push_str("</");
        if let Some(prefix) = &element.prefix {
            tags.push_str(prefix);
            tags.push(':');
        }
        tags.push_str(&element.name);
        tags.push('>');
    }
    tags
}
