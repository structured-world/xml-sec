//! Digests parts of a document while it is read, without its tree.

#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod characters;
#[cfg(all(feature = "xmldsig-sign", feature = "xml-backend-xmloxide"))]
pub(crate) mod copying;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod enclosed;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod error;
#[cfg(all(feature = "xmldsig-sign", feature = "xml-backend-xmloxide"))]
pub(crate) mod insertion;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod operation;
#[cfg(feature = "xmldsig-sign")]
mod output;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod part;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod prologue;
#[cfg(all(feature = "xmlenc", feature = "xml-backend-xmloxide"))]
pub(crate) mod record;
mod source;
#[cfg(feature = "xmlenc")]
pub(crate) mod storage;
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) mod walk;

#[cfg(feature = "xmldsig-sign")]
pub use output::{DocumentSink, SinkError, StreamedEdit, StreamedOutput, StreamedSigning};
pub use source::{DocumentSource, RereadableSource, SourceError, StreamedInput};

use alloc::{string::String, vec::Vec};
use core::ops::Range;

use super::{DigestOutput, VerifyResult};

/// One element on the way from the document to an element, by its place there.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamedPathStep {
    /// Namespace URI of the element, if it is in one.
    pub namespace: Option<String>,
    /// Local name of the element.
    pub local_name: String,
    /// Which child element of its parent it is, counted from 1 over children
    /// of every name.
    pub position: u64,
}

/// An element of a document that was read without its tree.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamedElement {
    /// The elements around it from the document element inwards, then the
    /// element itself.
    pub path: Vec<StreamedPathStep>,
    /// Where it lies in the bytes of the document, its tags included. Not all
    /// of these bytes need be signed: a transform or the canonical form may
    /// leave some out.
    pub bytes: Range<u64>,
}

/// What one Reference of a streamed signature covers.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct StreamedReference {
    /// The element the Reference selects by ID; `None` for the whole document,
    /// for an external resource and when nothing was selected.
    pub element: Option<StreamedElement>,
    /// The digest computed over it, whether or not it is the signed one;
    /// `None` when none was computed.
    pub digest: Option<DigestOutput>,
}

/// The verification of a signature in a document that was read without its
/// tree.
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "inspect the status before accepting the document"]
pub struct StreamedVerification {
    /// The same result an operation on the whole document gives, except that
    /// no node of the document can be named: every `reference_identity` and
    /// `target_identity` is `None`, and [`references`](Self::references) says
    /// what was covered.
    pub result: VerifyResult,
    /// The signature that was verified.
    pub signature: StreamedElement,
    /// One entry for each of
    /// [`signed_info_references`](VerifyResult::signed_info_references).
    pub references: Vec<StreamedReference>,
    /// SHA-256 digest of all bytes of the document that was read. The result
    /// holds for these bytes only.
    pub document_digest: DigestOutput,
    /// Whether the source was read a second time.
    pub reread: bool,
}

/// Why a document or a request cannot be processed while the document is
/// read. An operation on the whole document can process it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotStreamable {
    /// Only [`XmlBackend::Xmloxide`](crate::XmlBackend::Xmloxide) reads a
    /// document in pieces.
    #[error("the {0:?} XML backend reads whole documents only")]
    Backend(crate::XmlBackend),
    /// The provider does not support
    /// [`ProviderCapability::ConcurrentDigests`](crate::provider::ProviderCapability::ConcurrentDigests).
    #[error("the cryptographic provider {0} computes one digest at a time")]
    Provider(&'static str),
    /// The provider does not support
    /// [`ProviderCapability::IncrementalEncryption`](crate::provider::ProviderCapability::IncrementalEncryption)
    /// with the content encryption method.
    #[cfg(feature = "xmlenc")]
    #[error("the cryptographic provider {provider} encrypts with {algorithm} at once only")]
    Encryption {
        /// The name of the provider.
        provider: &'static str,
        /// The URI of the method.
        algorithm: &'static str,
    },
    /// The provider does not support
    /// [`ProviderCapability::IncrementalDecryption`](crate::provider::ProviderCapability::IncrementalDecryption)
    /// with the content encryption method, and the ciphertext is in storage.
    #[cfg(feature = "xmlenc")]
    #[error("the cryptographic provider {provider} decrypts {algorithm} at once only")]
    Decryption {
        /// The name of the provider.
        provider: &'static str,
        /// The URI of the method.
        algorithm: &'static str,
    },
    /// Only UTF-8 and UTF-16 are decoded in pieces.
    #[error("the encoding {0} is decoded for whole documents only")]
    Encoding(&'static str),
    /// The document has a document type declaration.
    #[error("the document has a document type declaration")]
    DocumentType,
    /// The signature was selected by the identity of its node.
    #[error("a document that is being read has no node identities")]
    NodeSelection,
    /// The transforms of a Reference need the tree of what they transform.
    #[error("the transforms of Reference {reference} need the document's tree: {algorithm}")]
    Transforms {
        /// Which Reference of `SignedInfo` it is, counted from 0.
        reference: usize,
        /// The first transform that cannot be applied where it stands.
        algorithm: String,
    },
    /// The policy processes Manifests, and the document or the signature to
    /// create holds one.
    #[error("a Manifest is present whose References may have to be processed")]
    Manifest,
    /// `KeyInfo` refers to key material in a part of the document that is not
    /// held: outside the signature, or outside the encrypted data and the
    /// encrypted keys, or through transforms.
    #[error("KeyInfo refers to a part of the document that is not held: {uri}")]
    KeyReference {
        /// The reference as written.
        uri: String,
    },
    /// A `CipherReference` selects a part of the document, or a transform of
    /// it needs the document's tree.
    #[cfg(feature = "xmlenc")]
    #[error("the CipherReference {uri} needs the document's tree")]
    CipherReference {
        /// The reference as written.
        uri: String,
    },
}
