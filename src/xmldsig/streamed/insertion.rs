//! The place in a document that is read where a signature is to be added.

use alloc::{borrow::ToOwned, string::String};
use core::ops::Range;

use super::enclosed::{Enclosed, end_tags};
use super::walk::{Occurrence, ids};
use crate::c14n::serialize::streamed::OpenElement;
use crate::policy::{PolicyViolation, ResourcePolicy};
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Item, Units};

/// Looks for the element whose last child the signature becomes.
pub(crate) struct Insertion<'a> {
    /// `None` for the document element.
    parent: Option<&'a str>,
    met: Occurrence,
    /// The start tags open, until the place is found.
    open: Enclosed,
    place: Option<InsertionPlace>,
}

/// Where the signature goes, and the tags around it.
pub(crate) struct InsertionPlace {
    /// The bytes to replace: none before an end tag, or the delimiter that
    /// makes a start tag an empty-element tag.
    pub(crate) bytes: Range<u64>,
    /// The end tag that the parent needs after the signature.
    pub(crate) unclosed: Option<String>,
    /// The start tags of the elements around the signature, as written, and
    /// their end tags.
    pub(crate) before: String,
    pub(crate) after: String,
    /// How many elements that are.
    pub(crate) around: usize,
    /// The signature would be part of what a Reference covers.
    pub(crate) covered: bool,
}

impl<'a> Insertion<'a> {
    pub(crate) fn new(parent: Option<&'a str>, resources: &ResourcePolicy) -> Self {
        Self {
            parent,
            met: Occurrence::None,
            open: Enclosed::new(resources),
            place: None,
        }
    }

    /// Enters the element that `tag` starts.
    pub(super) fn enter(&mut self, tag: &str) -> Result<(), PolicyViolation> {
        if self.place.is_some() {
            return Ok(());
        }
        self.open.enter(tag)
    }

    /// Leaves the innermost element.
    pub(super) fn leave(&mut self) {
        if self.place.is_none() {
            self.open.leave();
        }
    }

    /// Whether the signature goes into `open`, as far as was read.
    pub(super) fn is_parent(
        &mut self,
        open: &OpenElement<'_>,
        registrations: &[IdAttributeRegistration],
    ) -> bool {
        let Some(parent) = self.parent else {
            return open.depth() == 0;
        };
        if !ids(open.element(), registrations).any(|id| id == parent) {
            return false;
        }
        self.met = self.met.next();
        self.met == Occurrence::One
    }

    /// Takes the end of `open`, which `item` starts, as the place, and returns
    /// where the bytes to replace start.
    pub(super) fn at_end(
        &mut self,
        open: &OpenElement<'_>,
        item: &Item,
        end: &Range<u64>,
        units: Units,
        covered: bool,
    ) -> u64 {
        const EMPTY: &str = "/>";
        let mut before = self.open.take_text();
        let (bytes, unclosed) = if end.is_empty() {
            before.truncate(before.len() - EMPTY.len());
            before.push('>');
            let delimiter = item.bytes.end - units.width(EMPTY)..item.bytes.end;
            (delimiter, Some(end_tags([open.element()])))
        } else {
            (end.start..end.start, None)
        };
        let start = bytes.start;
        self.place = Some(InsertionPlace {
            bytes,
            unclosed,
            before,
            after: end_tags(open.outwards()),
            around: open.depth() + 1,
            covered,
        });
        start
    }

    /// The place in a document that was read whole, or the ID that no element
    /// or several have.
    pub(crate) fn found(self) -> Result<InsertionPlace, String> {
        self.place
            .filter(|_| self.met != Occurrence::Several)
            .ok_or_else(|| {
                self.parent
                    .expect("a document has a document element")
                    .to_owned()
            })
    }
}
