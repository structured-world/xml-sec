//! Where a decryption keeps what is too long for memory.

use super::{DocumentSink, RereadableSource, SinkError};

/// Keeps bytes that are written in order and then read back, once or more.
///
/// Nothing is entrusted to it: what it keeps is encrypted and authenticated
/// with a key that never leaves the operation, so others learn nothing but its
/// length, and an operation that reads back other bytes fails. A file has to be
/// open for reading and writing.
///
/// Reading starts with [`RereadableSource::restart`], and writing with
/// [`clear`](Self::clear).
pub trait DecryptionStore: DocumentSink + RereadableSource {
    /// Drops all bytes. What is written next is the first of them.
    ///
    /// # Errors
    /// Returns the store's own failure, which ends the operation.
    fn clear(&mut self) -> Result<(), SinkError>;
}

// no-std: an implementation of the caller's.
#[cfg(feature = "std")]
impl DecryptionStore for std::fs::File {
    fn clear(&mut self) -> Result<(), SinkError> {
        self.set_len(0)?;
        std::io::Seek::rewind(self).map_err(Into::into)
    }
}

// no-std: an implementation of the caller's.
#[cfg(feature = "std")]
impl DecryptionStore for std::io::Cursor<alloc::vec::Vec<u8>> {
    fn clear(&mut self) -> Result<(), SinkError> {
        self.get_mut().clear();
        self.set_position(0);
        Ok(())
    }
}

/// What one decryption keeps outside memory, and where.
///
/// Each store belongs to the operation while it runs, and three different ones
/// are needed. All of them are emptied before anything is written to one. What
/// is left in them afterwards cannot be read by anyone.
/// [`ResourcePolicy::max_decryption_storage_bytes`](crate::policy::ResourcePolicy::max_decryption_storage_bytes)
/// bounds what they hold together.
pub struct DecryptionStorage<'s> {
    /// Takes the ciphertext.
    pub ciphertext: &'s mut dyn DecryptionStore,
    /// Takes the plaintext until all of it was accepted.
    pub plaintext: &'s mut dyn DecryptionStore,
    /// Takes what follows the encrypted data in the document. It stays empty
    /// for [`StreamedOutput::Edit`](super::StreamedOutput::Edit).
    pub rest: &'s mut dyn DecryptionStore,
}

#[cfg(feature = "xml-backend-xmloxide")]
impl DecryptionStorage<'_> {
    /// The same stores for a shorter time.
    pub(crate) fn within<'t>(self) -> DecryptionStorage<'t>
    where
        Self: 't,
    {
        DecryptionStorage {
            ciphertext: self.ciphertext,
            plaintext: self.plaintext,
            rest: self.rest,
        }
    }
}

impl core::fmt::Debug for DecryptionStorage<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DecryptionStorage")
            .finish_non_exhaustive()
    }
}
