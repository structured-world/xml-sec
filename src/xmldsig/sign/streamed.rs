//! Signs a document while it is read.
//!
//! What the References cover is digested in one reading to the end. The
//! signature is then completed as a small document inside the tags of the
//! elements around it, and only after that the document is written.

use super::{SignContext, SigningDigestError, SigningError};
use crate::XmlBackend;
use crate::xml::dom::ParseError;
use crate::xmldsig::builder::SignatureBuilder;
use crate::xmldsig::streamed::{NotStreamable, StreamedInput, StreamedOutput, StreamedSigning};

impl SignContext<'_> {
    /// Add a signature to a document while it is read, without its tree.
    ///
    /// The signature is the one [`Self::sign_with_builder`] adds, in the same
    /// place: as the last child of the document element, or of the element
    /// that [`Self::start_node_id`] names. All other bytes of the document
    /// stay as they are. What stays in memory is bounded by the policy
    /// whatever the length of the document; see [`StreamedOutput`] for what
    /// that depends on. `max_xml_document_bytes`, `max_xml_nodes` and
    /// `max_xml_parse_work_bytes` bound the signature, not the document as a
    /// whole; `max_streamed_document_bytes` and `max_streaming_work_bytes` do.
    ///
    /// The limits on the form of a document (its length, its depth, its
    /// namespaces, one markup construct and one security element) are asked of
    /// the signed document before the key is used, so a streaming verifier with
    /// the same limits reads what is handed over. An ECDSA value written as
    /// DER counts with the longest encoding it may have. The work left also
    /// has to suffice for a second reading of the source by then.
    ///
    /// `max_streaming_work_bytes` and `max_streamed_prefix_bytes` bound what
    /// one operation does and holds. A verifier does and holds other amounts,
    /// which also depend on whether its source can be read again, so signing
    /// does not predict them.
    ///
    /// The document is read to its end before the key is used, and the key is
    /// used once. A `Reference` may select the document, an element by ID, or
    /// an external resource. Its transforms may remove the enveloped
    /// signature, then canonicalize or decode Base64, then decode Base64
    /// again. Everything that needs the tree is refused with
    /// [`SigningError::NotStreamable`] and is never processed another way.
    ///
    /// # Errors
    /// Returns what [`Self::sign_with_builder`] returns, the failures of the
    /// source and of the sink, and what cannot be processed in one pass.
    ///
    /// # Examples
    ///
    #[cfg_attr(feature = "xml-backend-xmloxide", doc = "```")]
    #[cfg_attr(not(feature = "xml-backend-xmloxide"), doc = "```no_run")]
    /// use xml_sec::XmlBackend;
    /// use xml_sec::c14n::{C14nAlgorithm, C14nMode};
    /// use xml_sec::xmldsig::{
    ///     DigestAlgorithm, HmacSigningKey, ReferenceBuilder, SignContext, SignatureAlgorithm,
    ///     SignatureBuilder, StreamedInput, StreamedOutput, Transform,
    /// };
    ///
    /// let canonical = C14nAlgorithm::new(C14nMode::Exclusive1_0, false);
    /// let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::HmacSha256)
    ///     .add_reference(
    ///         ReferenceBuilder::new(DigestAlgorithm::Sha256)
    ///             .uri("")
    ///             .transform(Transform::Enveloped)
    ///             .transform(Transform::C14n(canonical)),
    ///     );
    /// let key = HmacSigningKey::new(vec![7; 32])?;
    /// let mut source: &[u8] = b"<report>42</report>";
    /// let mut signed = Vec::new();
    /// SignContext::new(&key)
    ///     .xml_backend(XmlBackend::Xmloxide)
    ///     .sign_streamed(
    ///         StreamedInput::Once(&mut source),
    ///         &builder,
    ///         StreamedOutput::Observed(&mut signed),
    ///     )?;
    /// assert!(signed.starts_with(b"<report>42<"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn sign_streamed(
        &self,
        input: StreamedInput<'_>,
        builder: &SignatureBuilder,
        output: StreamedOutput<'_>,
    ) -> Result<StreamedSigning, SigningError> {
        self.policy.validate()?;
        let backend = self.xml_backend;
        if !backend.is_available() {
            return Err(
                SigningDigestError::XmlParse(ParseError::BackendUnavailable { backend }).into(),
            );
        }
        #[cfg(feature = "xml-backend-xmloxide")]
        if backend == XmlBackend::Xmloxide {
            return reading::sign(self, input.within(), builder, output.within());
        }
        #[cfg(not(feature = "xml-backend-xmloxide"))]
        let (_, _, _, XmlBackend::Xmloxide | XmlBackend::Roxmltree | XmlBackend::Differential) =
            (input, builder, output, backend);
        Err(NotStreamable::Backend(backend).into())
    }
}

#[cfg(feature = "xml-backend-xmloxide")]
mod reading;
