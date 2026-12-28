//! Encrypts a part of a document while the document is read.
//!
//! The keys are established when the element is met. Its characters are then
//! encrypted as they arrive, and nothing of them is kept.

use super::{BoundEncryption, DocumentEncryptionOptions, EncryptedDataBuilder, XmlEncError};
use crate::XmlBackend;
use crate::policy::PolicyAudit;
use crate::xml::dom::ParseError;
use crate::xmldsig::streamed::{NotStreamable, StreamedEdit, StreamedInput, StreamedOutput};

/// A document of which a part was encrypted while it was read.
#[derive(Debug)]
#[non_exhaustive]
pub struct StreamedEncryption {
    /// What the encryption policy decided.
    pub policy: PolicyAudit,
    /// The change that encrypts the document, for [`StreamedOutput::Edit`].
    /// `None` if it was made.
    pub edit: Option<StreamedEdit>,
    /// Whether the source was read a second time.
    pub reread: bool,
}

impl EncryptedDataBuilder {
    /// Encrypt the document element, or one element selected by XML ID, in a
    /// document that is read without its tree.
    ///
    /// The `EncryptedData` is the one [`Self::encrypt_document`] puts there,
    /// and is refused where that refuses it. All other bytes of the document
    /// stay as they are. What stays in memory is bounded by the policy
    /// whatever the length of the document, see [`StreamedOutput`]:
    /// [`Staged`](StreamedOutput::Staged) takes the ciphertext while the
    /// plaintext is read, [`Observed`](StreamedOutput::Observed) and
    /// [`Edit`](StreamedOutput::Edit) need `max_streamed_prefix_bytes` for it
    /// too. `max_xml_document_bytes`, `max_xml_nodes` and
    /// `max_xml_parse_work_bytes` bound the `EncryptedData` without its
    /// ciphertext, not the document.
    ///
    /// A plaintext over
    /// [`max_resident_plaintext_bytes`](crate::policy::ResourcePolicy::max_resident_plaintext_bytes),
    /// which a policy has to permit by raising
    /// `max_encryption_plaintext_bytes`, is decrypted by
    /// [`decrypt_streamed_with_storage`](crate::xmlenc::DecryptContext::decrypt_streamed_with_storage)
    /// only, into a [`Staged`](StreamedOutput::Staged) or
    /// [`Observed`](StreamedOutput::Observed) output. Make sure that the
    /// recipients can do that first.
    ///
    /// The keys are used before the rest of the document was read. An
    /// ephemeral key is therefore spent even if that is refused.
    ///
    /// # Errors
    /// Returns [`XmlEncError::NotStreamable`] for what only
    /// [`Self::encrypt_document`] can do; nothing falls back to it. Other
    /// errors are those of [`Self::encrypt_document`], and those of the source
    /// and the sink.
    ///
    /// # Examples
    #[cfg_attr(feature = "xml-backend-xmloxide", doc = "```")]
    #[cfg_attr(not(feature = "xml-backend-xmloxide"), doc = "```no_run")]
    /// use xml_sec::XmlBackend;
    /// use xml_sec::xmldsig::{StreamedInput, StreamedOutput};
    /// use xml_sec::xmlenc::{
    ///     DataEncryptionAlgorithm, DecryptContext, DocumentEncryptionOptions,
    ///     EncryptedDataBuilder, SymmetricKeyDecryptor,
    /// };
    ///
    /// let document = r#"<report><total Id="t">42</total></report>"#;
    /// let mut source = document.as_bytes();
    /// let mut encrypted = Vec::new();
    /// EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
    ///     .direct_key([7; 16])
    ///     .xml_backend(XmlBackend::Xmloxide)
    ///     .encrypt_streamed(
    ///         StreamedInput::Once(&mut source),
    ///         DocumentEncryptionOptions { element_id: Some("t") },
    ///         StreamedOutput::Staged(&mut encrypted),
    ///     )?;
    ///
    /// let key = SymmetricKeyDecryptor::new([7; 16]);
    /// let encrypted = std::str::from_utf8(&encrypted)?;
    /// let decrypted = DecryptContext::new(&key).decrypt_document(encrypted, None)?;
    /// assert_eq!(decrypted.output, document);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn encrypt_streamed(
        &self,
        input: StreamedInput<'_>,
        options: DocumentEncryptionOptions<'_>,
        output: StreamedOutput<'_>,
    ) -> Result<StreamedEncryption, XmlEncError> {
        self.execution().encrypt_streamed(input, options, output)
    }
}

impl BoundEncryption<'_> {
    fn encrypt_streamed(
        &self,
        input: StreamedInput<'_>,
        options: DocumentEncryptionOptions<'_>,
        output: StreamedOutput<'_>,
    ) -> Result<StreamedEncryption, XmlEncError> {
        self.policy.validate()?;
        let backend = self.xml_backend;
        if !backend.is_available() {
            return Err(ParseError::BackendUnavailable { backend }.into());
        }
        #[cfg(feature = "xml-backend-xmloxide")]
        if backend == XmlBackend::Xmloxide {
            return reading::encrypt(self, input.within(), options.element_id, output.within());
        }
        #[cfg(not(feature = "xml-backend-xmloxide"))]
        let (_, _, _, XmlBackend::Xmloxide | XmlBackend::Roxmltree | XmlBackend::Differential) =
            (input, options, output, backend);
        Err(NotStreamable::Backend(backend).into())
    }
}

#[cfg(feature = "xml-backend-xmloxide")]
mod reading;
#[cfg(feature = "xml-backend-xmloxide")]
mod sealing;
