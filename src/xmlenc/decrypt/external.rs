//! The external resources a decryption reads, listed by the decryption's own
//! reading of the `EncryptedData` and the keys it consults.

use super::{
    DecryptContext, DecryptionInput, DecryptionOperationBudgets, DecryptionReferenceGate,
    OperationExecutionContext, Recipients, XMLENC_NS, XmlDocument, XmlEncError,
    cipher_reference_node, compile_decryption_plan, resolve_key_cipher_references,
};
use crate::xmldsig::external::{ExternalResource, keep_first_of_each_key};

impl DecryptContext<'_> {
    /// The external resources decrypting the `EncryptedData` element
    /// `encrypted_data` of `document` reads that the caller has not supplied:
    /// its `CipherReference`, the `CipherReference`s of the `EncryptedKey`s
    /// the decryption consults, and the documents their `RetrievalMethod`s and
    /// `dsig11:KeyInfoReference`s name, under this context's key resolver,
    /// policy and supplied resources.
    ///
    /// The caller fetches them itself and passes their bytes with
    /// [`Self::external_resources`]; a supplied key document is read as
    /// decryption reads it, so what it names in turn is listed by the next
    /// call. A resource several elements name is listed once, on the first of
    /// them. A resolver that supplies the content key itself consults no
    /// `EncryptedKey`, so none of theirs is listed.
    ///
    /// The listing discards ciphertext and runs no `CipherReference`
    /// transform, so the modules and `document()` resources a stylesheet in
    /// those transforms reads are not listed: the caller supplies them through
    /// [`Self::stylesheet_resources`], and a module that source lacks still
    /// fails the decryption after an empty listing.
    ///
    /// # Errors
    /// The refusal decryption would report before reading ciphertext: an
    /// identity of another document or generation, a node that is no
    /// `EncryptedData`, invalid encryption metadata, a URI class, transform
    /// or method the policy refuses, or an exhausted budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::XmlDocument;
    /// use xml_sec::policy::DecryptionPolicy;
    /// use xml_sec::xmldsig::{ExternalResourceKind, UriTypeSet};
    /// use xml_sec::xmlenc::{DecryptContext, SymmetricKeyDecryptor};
    ///
    /// let xml = concat!(
    ///     r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#">"#,
    ///     r#"<EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>"#,
    ///     r#"<CipherData><CipherReference URI="payload.bin"/></CipherData>"#,
    ///     r#"</EncryptedData>"#
    /// );
    /// let mut policy = DecryptionPolicy::default();
    /// policy.uris.references = UriTypeSet::ALL;
    /// let key = SymmetricKeyDecryptor::new([0x31; 32]);
    /// let document = XmlDocument::parse(xml)?;
    /// let root = document
    ///     .with_view(|view| view.identity_of(view.document().root_element()))
    ///     .expect("the root belongs to the document");
    /// let needed = DecryptContext::new(&key)
    ///     .policy(policy)
    ///     .needed_resources(&document, root)?;
    /// assert_eq!(needed.len(), 1);
    /// assert_eq!(needed[0].kind, ExternalResourceKind::CipherReference);
    /// assert_eq!(needed[0].key, "payload.bin");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn needed_resources(
        &self,
        document: &XmlDocument,
        encrypted_data: crate::NodeIdentity,
    ) -> Result<Vec<ExternalResource>, XmlEncError> {
        self.policy.resources.validate()?;
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        let mut operation = OperationExecutionContext::new(
            self.policy.clone(),
            DecryptionOperationBudgets::from_policy(&self.policy),
            Some((document.identity(), document.generation())),
        );
        let plan = compile_decryption_plan(&mut operation, false)?;
        document.with_view(|view| {
            let node = view.resolve_node(encrypted_data)?;
            if !node.has_tag_name((XMLENC_NS, "EncryptedData")) {
                return Err(XmlEncError::EncryptedDataNotFound);
            }
            let source = view.document();
            let gate = DecryptionReferenceGate {
                operation: &operation,
                document: plan.document,
                ciphertext: plan.ciphertext,
            };
            let recipients = Recipients::of_resolver(self.resolver);
            let references = self
                .cipher_references(&operation, &gate, recipients, None)?
                .listing();
            operation.run(plan.document, || Ok::<_, XmlEncError>(()))?;
            operation.run(plan.ciphertext, || {
                let (mut encrypted, origins) = self.parse_decryption_metadata(
                    DecryptionInput::Document {
                        document: source,
                        node: node.id(),
                    },
                    Some((source, Some(node.id()))),
                    &references,
                    &operation,
                )?;
                // What decryption refuses before reading ciphertext is
                // refused here: nothing is offered for fetching in vain.
                self.validate_decryption_metadata(&encrypted, operation.policy())?;
                let bound = references.bind_document(source);
                // The listing discards every ciphertext, so each reference to
                // one is checked and listed, not read.
                if let super::super::CipherData::Reference { uri, transforms } =
                    &encrypted.cipher_data
                {
                    bound.check_parsed(cipher_reference_node(node)?, uri, transforms)?;
                }
                if recipients == Recipients::Consulted {
                    // A listing context checks the keys' references; it reads
                    // none of their ciphertext.
                    resolve_key_cipher_references(
                        &mut encrypted.to_mut().encrypted_keys,
                        source,
                        &origins,
                        &bound,
                        &operation.budgets().xml_parse,
                    )?;
                }
                Ok::<_, XmlEncError>(())
            })?;
            let mut missing = references.take_missing();
            // Arena ids follow document order; the stable sort keeps the
            // reading order of the resources one instruction leads to.
            missing.sort_by_key(|entry| entry.element);
            keep_first_of_each_key(&mut missing, |entry| &entry.key);
            missing
                .into_iter()
                .map(|entry| {
                    let node = source.get_node(entry.element).ok_or_else(|| {
                        XmlEncError::OperationPlan(
                            "a missing resource names no element of the document".into(),
                        )
                    })?;
                    Ok(ExternalResource::named_by(
                        entry.kind,
                        node,
                        view.node_identity(node),
                        entry.through_retrieved,
                        entry.key,
                    ))
                })
                .collect()
        })
    }
}
