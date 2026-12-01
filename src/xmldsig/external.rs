//! External resources an operation needs before or without authentication.
//!
//! No crate fetches a resource a document names: the caller reads it and
//! passes the bytes with the operation. These entries tell it which, under the
//! operation's own selection and policy. A verified signature's `Reference`s
//! are not among them before verification: they are read only after the
//! signature value verified, through lazily fetched resources or the detached
//! completion of a verified session, so a forged signature makes the caller
//! fetch none of them.

use alloc::string::String;

use crate::NodeIdentity;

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

/// One external resource an operation needs.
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
    /// The key the operation looks the bytes up by: the URI resolved against
    /// the XML Base its element inherits (RFC 3986 section 5.2), without the
    /// fragment that selects inside the resource.
    pub key: String,
}
