//! Where a document goes that is changed while it is read.

use alloc::{boxed::Box, vec::Vec};
use core::ops::Range;

use super::StreamedElement;
use crate::policy::PolicyAudit;
use crate::xmldsig::DigestOutput;

/// Why a sink could not take a document.
pub type SinkError = Box<dyn core::error::Error + Send + Sync>;

/// Takes the bytes of one document in order.
///
/// With the `std` feature every [`std::io::Write`] is one. It is not flushed:
/// that is left to the application, as is closing it.
pub trait DocumentSink {
    /// Takes all of `bytes`, or fails.
    ///
    /// # Errors
    /// Returns the sink's own failure, which ends the operation. Some of
    /// `bytes` may have been taken then.
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SinkError>;
}

#[cfg(feature = "std")]
impl<W: std::io::Write> DocumentSink for W {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.write_all(bytes).map_err(Into::into)
    }
}

/// What becomes of a document that is signed, encrypted or decrypted while it
/// is read.
///
/// The bytes of the document are copied as they are, in its own encoding. Only
/// the signature is added, or the plaintext or the encrypted data replaced.
pub enum StreamedOutput<'s> {
    /// A sink whose bytes others may see at once, such as a network
    /// connection. It is given nothing unless the operation succeeded, so the
    /// document has to fit in
    /// [`max_streamed_prefix_bytes`](crate::policy::ResourcePolicy::max_streamed_prefix_bytes).
    ///
    /// Only the sink itself can fail once it was given anything, and the
    /// stores of `DecryptContext::decrypt_streamed_with_storage`, which are
    /// read for it. What the sink took stays there then: the beginning of the
    /// right result, but not all of it.
    Observed(&'s mut dyn DocumentSink),
    /// A private draft, such as a temporary file, which the application
    /// publishes after the operation has succeeded and discards otherwise.
    ///
    /// It is written while the document is read, except that plaintext is never
    /// written before all of it was accepted. Only what follows the change has
    /// to fit in
    /// [`max_streamed_prefix_bytes`](crate::policy::ResourcePolicy::max_streamed_prefix_bytes);
    /// if it does not, a source that
    /// [can be read again](super::StreamedInput::Rereadable) is, under a policy that
    /// permits
    /// [`StreamingSourceReplay::AllowOnce`](crate::policy::StreamingSourceReplay::AllowOnce).
    /// Decryption never reads the source again.
    Staged(&'s mut dyn DocumentSink),
    /// Nothing is written: the application makes the [`StreamedEdit`] itself.
    Edit,
}

#[cfg(feature = "xml-backend-xmloxide")]
impl<'s> StreamedOutput<'s> {
    /// The same sink for a shorter time.
    pub(crate) fn within<'t>(self) -> StreamedOutput<'t>
    where
        's: 't,
    {
        match self {
            Self::Observed(sink) => StreamedOutput::Observed(sink),
            Self::Staged(sink) => StreamedOutput::Staged(sink),
            Self::Edit => StreamedOutput::Edit,
        }
    }
}

impl core::fmt::Debug for StreamedOutput<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Observed(_) => "Observed",
            Self::Staged(_) => "Staged",
            Self::Edit => "Edit",
        })
    }
}

/// The change that makes a document the signed, encrypted or decrypted one.
///
/// It is right for the document with this length and digest only.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct StreamedEdit {
    /// The bytes of the document to replace. They are none for a signature,
    /// and the `/>` of an empty-element tag when a signature or encrypted
    /// content goes into it.
    pub range: Range<u64>,
    /// What replaces them, in the encoding of the document.
    pub replacement: Vec<u8>,
    /// How many bytes the document has.
    pub source_length: u64,
    /// SHA-256 digest of these bytes.
    pub source_digest: DigestOutput,
}

/// A document that was signed while it was read.
#[derive(Debug)]
#[non_exhaustive]
pub struct StreamedSigning {
    /// What the signing policy decided.
    pub policy: PolicyAudit,
    /// The change that was made to the document, or is to be made.
    pub edit: StreamedEdit,
    /// For each Reference of `SignedInfo`, the element of the document that it
    /// selects by ID. `None` for the whole document, an external resource and
    /// a part of the signature itself.
    pub references: Vec<Option<StreamedElement>>,
    /// Whether the source was read a second time.
    pub reread: bool,
}
