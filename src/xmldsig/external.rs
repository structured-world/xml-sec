//! External resources an operation needs before or without authentication.
//!
//! No crate fetches a resource a document names: the caller reads it and
//! passes the bytes with the operation. These entries tell it which, under the
//! operation's own selection and policy. A verified signature's `Reference`s
//! are not among them before verification: they are read only after the
//! signature value verified, through lazily fetched resources or the detached
//! completion of a verified session, so a forged signature makes the caller
//! fetch none of them.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::NodeIdentity;
use crate::xml::dom::Node;

impl ExternalResource {
    /// The entry for `key`, named by `element` itself or, `through_retrieved`,
    /// by the document `element` retrieved.
    pub(crate) fn named_by(
        kind: ExternalResourceKind,
        node: Node<'_, '_>,
        element: NodeIdentity,
        through_retrieved: bool,
        key: String,
    ) -> Self {
        Self {
            kind,
            element,
            through_retrieved,
            uri: if through_retrieved {
                None
            } else {
                node.attribute("URI").map(ToOwned::to_owned)
            },
            key,
        }
    }
}

/// Keeps the first of `entries` under each key: the caller supplies a
/// resource once, however many elements name it.
pub(crate) fn keep_first_of_each_key<T>(entries: &mut Vec<T>, key: impl Fn(&T) -> &str) {
    let mut seen = BTreeSet::new();
    let first: Vec<bool> = entries
        .iter()
        .map(|entry| seen.insert(key(entry)))
        .collect();
    let mut first = first.into_iter();
    // One flag per entry, so the default is never taken.
    entries.retain(|_| first.next().unwrap_or(true));
}

/// The element kind that names an external resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExternalResourceKind {
    /// A `RetrievalMethod` reading key material (`XMLDSig` 1.1 section 4.5.3).
    RetrievalMethod,
    /// A `dsig11:KeyInfoReference` reading another `KeyInfo` (`XMLDSig` 1.1
    /// section 4.5.10).
    KeyInfoReference,
    /// An `xenc:CipherReference` reading the cipher octets (XML Encryption 1.1
    /// section 3.3.1).
    CipherReference,
    /// A `Reference` of a signing template, whose data the signer digests.
    Reference,
}

/// One external resource an operation needs. A listing holds each resource
/// once, on the first element in document order that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExternalResource {
    /// The kind of element that names it.
    pub kind: ExternalResourceKind,
    /// The element of the operation's document that names it, or, when
    /// [`Self::through_retrieved`] is set, the element that retrieved the
    /// external document naming it.
    pub element: NodeIdentity,
    /// Whether a retrieved external document names the resource rather than
    /// the operation's document.
    pub through_retrieved: bool,
    /// The `URI` attribute as [`Self::element`] writes it, when that element
    /// names the resource itself; `None` for a resource a retrieved document
    /// names, whose URI is relative to that document and resolved in
    /// [`Self::key`].
    pub uri: Option<String>,
    /// The key the operation looks the bytes up by: the URI resolved against
    /// the XML Base its element inherits (RFC 3986 section 5.2), without the
    /// fragment that selects inside the resource.
    pub key: String,
}
