//! The place in a document that is read where a signature is to be added.

use alloc::{
    borrow::ToOwned,
    string::{String, ToString as _},
};
use core::fmt::Display;
use core::ops::Range;

use super::walk::{Occurrence, ids};
use crate::c14n::serialize::streamed::OpenElement;
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Element, Item, Units};
use crate::xml_input::lexical::escape_attribute;

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// Looks for the element whose last child the signature becomes.
pub(crate) struct Insertion<'a> {
    /// `None` for the document element.
    parent: Option<&'a str>,
    met: Occurrence,
    place: Option<InsertionPlace>,
}

/// Where the signature goes, and what the elements around it give it.
pub(crate) struct InsertionPlace {
    /// The bytes to replace: none before an end tag, or the delimiter that
    /// makes a start tag an empty-element tag.
    pub(crate) bytes: Range<u64>,
    /// The name that needs an end tag after the signature.
    pub(crate) unclosed: Option<String>,
    /// The start tags of the elements around the signature, with the
    /// namespaces and the `xml` attributes that reach it, and their end tags.
    pub(crate) before: String,
    pub(crate) after: String,
    /// How many elements that are.
    pub(crate) around: usize,
    /// The signature would be part of what a Reference covers.
    pub(crate) covered: bool,
}

impl<'a> Insertion<'a> {
    pub(crate) fn new(parent: Option<&'a str>) -> Self {
        Self {
            parent,
            met: Occurrence::None,
            place: None,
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
        let empty_element_tag = end.is_empty();
        let bytes = if empty_element_tag {
            item.bytes.end - units.width("/>")..item.bytes.end
        } else {
            end.start..end.start
        };
        let start = bytes.start;
        let mut before = String::new();
        let mut after = String::new();
        let outwards: alloc::vec::Vec<_> = open.outwards().collect();
        for element in outwards.iter().rev() {
            start_tag(element, &mut before);
        }
        for element in &outwards {
            after.push_str("</");
            after.push_str(&name(element.prefix.as_deref(), &element.name));
            after.push('>');
        }
        self.place = Some(InsertionPlace {
            bytes,
            unclosed: empty_element_tag
                .then(|| name(open.element().prefix.as_deref(), &open.element().name)),
            before,
            after,
            around: outwards.len(),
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

fn name(prefix: Option<&str>, local: &str) -> String {
    prefix.map_or_else(
        || local.to_string(),
        |prefix| alloc::format!("{prefix}:{local}"),
    )
}

/// The start tag of `element` with what the elements inside inherit from it.
fn start_tag(element: &Element, tags: &mut String) {
    let attribute = |name: &dyn Display, value: &str| {
        let value = escape_attribute(value);
        alloc::format!(" {name}=\"{value}\"")
    };
    tags.push('<');
    tags.push_str(&name(element.prefix.as_deref(), &element.name));
    for (prefix, uri) in element.declarations() {
        let declared = if prefix.is_empty() {
            "xmlns".to_string()
        } else {
            name(Some("xmlns"), prefix)
        };
        tags.push_str(&attribute(&declared, uri));
    }
    for inherited in element.attributes() {
        if inherited.namespace.as_deref() == Some(XML_NAMESPACE) {
            let inherited_name = name(Some("xml"), &inherited.name);
            tags.push_str(&attribute(&inherited_name, &inherited.value));
        }
    }
    tags.push('>');
}
