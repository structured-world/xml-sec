//! Why a document could not be processed while it was read, for every
//! operation that does so.

use alloc::string::String;

use super::{NotStreamable, SourceError};
use crate::c14n::C14nError;
use crate::document::XmlDocumentError;
use crate::policy::PolicyViolation;
use crate::provider::ProviderError;
use crate::xmldsig::transforms::ReferenceDigestError;

/// A cause that verification and signing name in their own error types.
#[derive(Debug)]
pub(crate) enum StreamingError {
    Policy(PolicyViolation),
    Provider(ProviderError),
    NotStreamable(NotStreamable),
    Document(XmlDocumentError),
    /// A namespace name that has no canonical form.
    Canonicalization(C14nError),
    /// The content of a Reference was refused for all of them.
    Digest(ReferenceDigestError),
    Source(SourceError),
    #[cfg(feature = "xmldsig-sign")]
    Destination(super::SinkError),
    SourceChanged,
    /// More than `maximum` bytes are needed again from a source read once.
    SourceReadOnce {
        maximum: usize,
    },
    /// The storage of a decryption failed.
    #[cfg(feature = "xmlenc")]
    Storage(super::SinkError),
    /// The stores would hold more than `maximum` bytes.
    #[cfg(feature = "xmlenc")]
    StorageLimit {
        maximum: u64,
    },
    /// The storage did not return what was written to it.
    #[cfg(feature = "xmlenc")]
    StorageChanged,
    /// The document holds a signature besides the only one it may hold.
    AnotherSignature,
    MissingSignature,
    /// No element, or several, have the ID the caller selected.
    SelectedNodeUnavailable {
        id: String,
    },
}

impl From<PolicyViolation> for StreamingError {
    fn from(error: PolicyViolation) -> Self {
        Self::Policy(error)
    }
}

impl From<ProviderError> for StreamingError {
    fn from(error: ProviderError) -> Self {
        Self::Provider(error)
    }
}

impl From<NotStreamable> for StreamingError {
    fn from(error: NotStreamable) -> Self {
        Self::NotStreamable(error)
    }
}

impl From<ReferenceDigestError> for StreamingError {
    fn from(error: ReferenceDigestError) -> Self {
        Self::Digest(error)
    }
}
