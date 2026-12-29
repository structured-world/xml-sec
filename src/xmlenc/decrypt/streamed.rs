//! Decrypts a part of a document while the document is read.
//!
//! The document is read to its end first. The `EncryptedData` and the keys
//! that may belong to it are then decrypted as a small document inside the
//! tags of the elements around them, and only after that the plaintext is
//! written.

use super::{DecryptContext, XmlEncError};
use crate::XmlBackend;
use crate::policy::PolicyAudit;
#[cfg(feature = "xml-backend-xmloxide")]
use crate::provider::{CryptoProvider, ProviderCapability};
use crate::xml::dom::ParseError;
use crate::xmldsig::streamed::storage::DecryptionStorage;
use crate::xmldsig::streamed::{
    NotStreamable, StreamedEdit, StreamedElement, StreamedInput, StreamedOutput,
};
#[cfg(feature = "xml-backend-xmloxide")]
use crate::xmlenc::DataEncryptionAlgorithm;

/// Which `EncryptedData` of a document that is read is decrypted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptedDataSelection<'a> {
    /// The only one of the document.
    #[default]
    Only,
    /// The only one whose `Id` attribute has this value.
    Id(&'a str),
    /// The only one that is, or is inside, the element with this ID.
    OnlyUnder(&'a str),
    /// The first one of the document.
    First,
    /// The first one that is, or is inside, the element with this ID.
    FirstUnder(&'a str),
}

#[cfg(feature = "xml-backend-xmloxide")]
impl<'a> EncryptedDataSelection<'a> {
    /// The ID that one element of the document must have.
    fn start_node(self) -> Option<&'a str> {
        match self {
            Self::OnlyUnder(id) | Self::FirstUnder(id) => Some(id),
            Self::Only | Self::Id(_) | Self::First => None,
        }
    }

    /// Whether another match makes the selection ambiguous.
    fn is_only(self) -> bool {
        matches!(self, Self::Only | Self::Id(_) | Self::OnlyUnder(_))
    }
}

/// A document of which a part was decrypted while it was read.
#[derive(Debug)]
#[non_exhaustive]
pub struct StreamedDecryption {
    /// What the decryption policy decided.
    pub policy: PolicyAudit,
    /// The `EncryptedData` that was decrypted.
    pub element: StreamedElement,
    /// The change that decrypts the document, for [`StreamedOutput::Edit`]:
    /// the plaintext in the place of the `EncryptedData`. `None` if it was
    /// made.
    pub edit: Option<StreamedEdit>,
}

impl DecryptContext<'_> {
    /// Replace one `EncryptedData` with its plaintext in a document that is
    /// read without its tree.
    ///
    /// The plaintext is the one [`Self::decrypt_document`] puts there, and is
    /// refused where that refuses it. All other bytes of the document stay as
    /// they are. The ciphertext and the plaintext are held in memory, unless
    /// [`Self::decrypt_streamed_with_storage`] is used;
    /// otherwise what stays there is bounded by the policy whatever the length
    /// of the document, see [`StreamedOutput`]. `max_streamed_prefix_bytes`
    /// bounds the ciphertext together with what is held of the document.
    /// `max_xml_document_bytes`, `max_xml_nodes` and
    /// `max_xml_parse_work_bytes` bound the encrypted data, its keys and the
    /// plaintext, not the document as a whole; `max_streamed_document_bytes`
    /// and `max_streaming_work_bytes` do.
    ///
    /// No key is asked for before the document was read to its end, and no
    /// plaintext leaves the operation unless all of it was accepted. The
    /// source is read once, whatever the policy permits: what follows the
    /// encrypted data is held for a [`Staged`](StreamedOutput::Staged) output
    /// too, because a change of the source would be noticed only after the
    /// plaintext was written. An
    /// `EncryptedKey` may stand anywhere in the document. Key material that
    /// `KeyInfo` refers to elsewhere in the document, a `CipherReference` to a
    /// part of it, and one with a transform other than a single Base64 are
    /// refused with [`XmlEncError::NotStreamable`] and never processed another
    /// way.
    ///
    /// # Errors
    /// Returns what [`Self::decrypt_document`] returns, the failures of the
    /// source and of the sink, and what cannot be processed in one pass.
    ///
    /// # Examples
    ///
    #[cfg_attr(feature = "xml-backend-xmloxide", doc = "```")]
    #[cfg_attr(not(feature = "xml-backend-xmloxide"), doc = "```no_run")]
    /// use xml_sec::XmlBackend;
    /// use xml_sec::xmldsig::{StreamedInput, StreamedOutput};
    /// use xml_sec::xmlenc::{
    ///     DataEncryptionAlgorithm, DecryptContext, EncryptedDataBuilder, EncryptedDataSelection,
    ///     SymmetricKeyDecryptor,
    /// };
    ///
    /// let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
    ///     .direct_key([7; 32])
    ///     .encrypt_xml("<total>42</total>")?
    ///     .encrypted_data_xml;
    /// let document = format!("<report>{encrypted}</report>");
    /// let mut source = document.as_bytes();
    /// let mut decrypted = Vec::new();
    /// let key = SymmetricKeyDecryptor::new([7; 32]);
    /// DecryptContext::new(&key)
    ///     .xml_backend(XmlBackend::Xmloxide)
    ///     .decrypt_streamed(
    ///         StreamedInput::Once(&mut source),
    ///         EncryptedDataSelection::Only,
    ///         StreamedOutput::Observed(&mut decrypted),
    ///     )?;
    /// assert_eq!(decrypted, b"<report><total>42</total></report>");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decrypt_streamed(
        &self,
        input: StreamedInput<'_>,
        selection: EncryptedDataSelection<'_>,
        output: StreamedOutput<'_>,
    ) -> Result<StreamedDecryption, XmlEncError> {
        self.decrypt_reading(input, selection, output, None)
    }

    /// [`Self::decrypt_streamed`] that keeps the ciphertext, the plaintext and
    /// what follows the encrypted data in `storage` instead of memory.
    ///
    /// The document and the refusals are the same. `max_streamed_prefix_bytes`
    /// then bounds what precedes the encrypted data for an
    /// [`Observed`](StreamedOutput::Observed) output only, and
    /// `max_xml_document_bytes`, `max_xml_nodes` and
    /// `max_xml_parse_work_bytes` do not count the plaintext:
    /// `max_encryption_plaintext_bytes`, `max_streaming_work_bytes` and
    /// `max_decryption_storage_bytes` do. A plaintext for [`StreamedOutput::Edit`] and the octets of a
    /// `CipherReference` stay in memory, where
    /// [`ResourcePolicy::max_resident_plaintext_bytes`](crate::policy::ResourcePolicy::max_resident_plaintext_bytes)
    /// bounds the plaintext as the document encodes it.
    ///
    /// The provider has to support
    /// [`ProviderCapability::IncrementalDecryption`](crate::provider::ProviderCapability::IncrementalDecryption),
    /// and to give out the content key. It writes the plaintext encrypted, to a
    /// store that is read by this operation alone, and no plaintext is written
    /// to `output` before the authentication tag, where the algorithm has one,
    /// and the XML were accepted. An
    /// [`Observed`](StreamedOutput::Observed) output gets nothing at all before
    /// that; a [`Staged`](StreamedOutput::Staged) one takes the unchanged bytes
    /// that precede the encrypted data while they are read, so a refused
    /// operation leaves them in the draft, which is to be discarded. A
    /// store that fails or returns other bytes later than that ends the
    /// operation like a sink that fails: with a part of the document written,
    /// but no part of it wrong.
    ///
    /// # Errors
    /// Returns what [`Self::decrypt_streamed`] returns, and
    /// [`XmlEncError::Storage`] and [`XmlEncError::StorageChanged`].
    ///
    /// # Examples
    ///
    #[cfg_attr(feature = "xml-backend-xmloxide", doc = "```")]
    #[cfg_attr(not(feature = "xml-backend-xmloxide"), doc = "```no_run")]
    /// use std::io::Cursor;
    ///
    /// use xml_sec::XmlBackend;
    /// use xml_sec::xmldsig::{StreamedInput, StreamedOutput};
    /// use xml_sec::xmlenc::{
    ///     DataEncryptionAlgorithm, DecryptContext, DecryptionStorage, EncryptedDataBuilder,
    ///     EncryptedDataSelection, SymmetricKeyDecryptor,
    /// };
    ///
    /// let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
    ///     .direct_key([7; 32])
    ///     .encrypt_xml("<total>42</total>")?
    ///     .encrypted_data_xml;
    /// let document = format!("<report>{encrypted}</report>");
    /// let mut source = document.as_bytes();
    /// let mut decrypted = Vec::new();
    /// // Files, unless the document is as short as this one.
    /// let mut stores = [const { Cursor::new(Vec::new()) }; 3];
    /// let [ciphertext, plaintext, rest] = &mut stores;
    /// let key = SymmetricKeyDecryptor::new([7; 32]);
    /// DecryptContext::new(&key)
    ///     .xml_backend(XmlBackend::Xmloxide)
    ///     .decrypt_streamed_with_storage(
    ///         StreamedInput::Once(&mut source),
    ///         EncryptedDataSelection::Only,
    ///         StreamedOutput::Observed(&mut decrypted),
    ///         DecryptionStorage {
    ///             ciphertext,
    ///             plaintext,
    ///             rest,
    ///         },
    ///     )?;
    /// assert_eq!(decrypted, b"<report><total>42</total></report>");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decrypt_streamed_with_storage(
        &self,
        input: StreamedInput<'_>,
        selection: EncryptedDataSelection<'_>,
        output: StreamedOutput<'_>,
        storage: DecryptionStorage<'_>,
    ) -> Result<StreamedDecryption, XmlEncError> {
        self.decrypt_reading(input, selection, output, Some(storage))
    }

    fn decrypt_reading(
        &self,
        input: StreamedInput<'_>,
        selection: EncryptedDataSelection<'_>,
        output: StreamedOutput<'_>,
        storage: Option<DecryptionStorage<'_>>,
    ) -> Result<StreamedDecryption, XmlEncError> {
        self.policy.validate()?;
        let backend = self.xml_backend;
        if !backend.is_available() {
            return Err(ParseError::BackendUnavailable { backend }.into());
        }
        #[cfg(feature = "xml-backend-xmloxide")]
        if backend == XmlBackend::Xmloxide {
            return reading::decrypt(
                self,
                input.within(),
                selection,
                output.within(),
                storage.map(DecryptionStorage::within),
            );
        }
        #[cfg(not(feature = "xml-backend-xmloxide"))]
        let (_, _, _, _, XmlBackend::Xmloxide | XmlBackend::Roxmltree | XmlBackend::Differential) =
            (input, selection, output, storage, backend);
        Err(NotStreamable::Backend(backend).into())
    }
}

/// Refuses a provider that decrypts only what is in memory.
#[cfg(feature = "xml-backend-xmloxide")]
pub(super) fn require_incremental_decryption(
    provider: &dyn CryptoProvider,
    algorithm: DataEncryptionAlgorithm,
) -> Result<(), NotStreamable> {
    if provider.supports(ProviderCapability::IncrementalDecryption(algorithm)) {
        return Ok(());
    }
    Err(NotStreamable::Decryption {
        provider: provider.name(),
        algorithm: algorithm.uri(),
    })
}

#[cfg(feature = "xml-backend-xmloxide")]
mod cipher_value;
#[cfg(feature = "xml-backend-xmloxide")]
mod plaintext;
#[cfg(feature = "xml-backend-xmloxide")]
mod reading;
#[cfg(feature = "xml-backend-xmloxide")]
mod scan;
