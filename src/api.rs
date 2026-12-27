//! Cohesive, policy-bound XML Security operations.
//!
//! [`XmlSecurity`] borrows one compiled policy and explicitly selected provider.
//! Operation handles expose request data, never policy replacement or provider
//! fallback. Advanced APIs remain in [`crate::xmldsig`], [`crate::c14n`] and
//! the feature-gated `xmlenc` module.
#![doc = include_str!("../docs/rust-api.md")]

#[cfg(feature = "xmldsig-sign")]
use crate::key_manager::KeyInventory;
use crate::policy::CompiledPolicies;
#[cfg(feature = "xmldsig-sign")]
use crate::policy::{Audited, PolicyAudit};
use crate::provider::CryptoProvider;
#[cfg(feature = "xmldsig-sign")]
use crate::xmldsig::{
    KeyInfoWriter, SignContext, SignatureAlgorithm, SignatureBuilder, SignatureTemplateSelection,
    SigningKey,
};
use crate::xmldsig::{
    KeyResolver, StreamedInput, StreamedVerification, VerificationRequest, VerifyContext,
    VerifyEvidence, VerifyResult, VerifyingKey,
};
use crate::{IdAttributeRegistration, XmlBackend, XmlDocument, XmlSecError};
#[cfg(feature = "xmldsig-sign")]
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use alloc::{string::String, sync::Arc};

/// The operation whose immutable policy governs document preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// `XMLDSig` verification.
    Verify,
    /// `XMLDSig` signature generation.
    #[cfg(feature = "xmldsig-sign")]
    Sign,
    /// XML Encryption generation.
    #[cfg(feature = "xmlenc")]
    Encrypt,
    /// XML Encryption recovery.
    #[cfg(feature = "xmlenc")]
    Decrypt,
}

/// Reusable immutable binding, with no keys, documents or ambient I/O.
///
/// The binding is `Send + Sync`; operation handles retain the thread-safety of
/// their caller-supplied keys/resolvers. Cloning this binding copies references,
/// not policy sets, keys or provider reference counts. The caller keeps both
/// borrowed objects alive; it may hold them in its own `Arc` if needed.
#[derive(Clone, Copy)]
pub struct XmlSecurity<'a> {
    policies: &'a CompiledPolicies,
    provider: &'a dyn CryptoProvider,
    backend: XmlBackend,
}

impl<'a> XmlSecurity<'a> {
    /// Bind compiled permissions to the actual provider, validating capabilities
    /// before parsing or key selection. No default engine is selected here.
    ///
    /// # Errors
    /// Returns a policy violation if the provider cannot satisfy the compiled
    /// permissions or an authorization is no longer valid.
    pub fn new(
        policies: &'a CompiledPolicies,
        provider: &'a dyn CryptoProvider,
    ) -> Result<Self, XmlSecError> {
        policies.validate_provider(provider)?;
        Ok(Self {
            policies,
            provider,
            backend: XmlBackend::default(),
        })
    }

    /// Select a compiled parser implementation, not a different XML policy.
    #[must_use]
    pub fn xml_backend(mut self, backend: XmlBackend) -> Self {
        self.backend = backend;
        self
    }

    /// Prepare an owned document under one enabled operation's XML policy.
    ///
    /// An owned `String` moves into the document. Preparation is a separate
    /// operation; subsequent retained-document calls validate its provenance.
    /// For a single parse+operation budget use the string operation entry points.
    ///
    /// # Errors
    /// Returns `OperationDisabled`, or XML parsing, policy and resource failures
    /// from preparation under the selected operation's snapshot.
    pub fn parse_document(
        &self,
        xml: impl AsRef<str> + Into<String>,
        operation: Operation,
    ) -> Result<XmlDocument, XmlSecError> {
        let missing = XmlSecError::OperationDisabled(operation);
        Ok(match operation {
            Operation::Verify => XmlDocument::parse_with_policy_and_backend(
                xml,
                self.policies.verification().ok_or(missing)?,
                self.backend,
            )?,
            #[cfg(feature = "xmldsig-sign")]
            Operation::Sign => XmlDocument::parse_with_policy_and_backend(
                xml,
                self.policies.signing().ok_or(missing)?,
                self.backend,
            )?,
            #[cfg(feature = "xmlenc")]
            Operation::Encrypt => XmlDocument::parse_with_policy_and_backend(
                xml,
                self.policies.encryption().ok_or(missing)?,
                self.backend,
            )?,
            #[cfg(feature = "xmlenc")]
            Operation::Decrypt => XmlDocument::parse_with_policy_and_backend(
                xml,
                self.policies.decryption().ok_or(missing)?,
                self.backend,
            )?,
        })
    }

    /// Begin verification. Caller keys and request targets remain explicit.
    ///
    /// # Errors
    /// Returns `OperationDisabled` when the compiled snapshot disables verification.
    pub fn verifier(&self) -> Result<Verifier<'_>, XmlSecError> {
        let policy = self
            .policies
            .shared_verification()
            .ok_or(XmlSecError::OperationDisabled(Operation::Verify))?;
        Ok(Verifier {
            context: VerifyContext::new()
                .snapshot(policy, self.policies.shared_identity())
                .provider(self.provider)
                .xml_backend(self.backend),
        })
    }

    /// Begin signing with an opaque caller-owned key.
    ///
    /// # Errors
    /// Returns `OperationDisabled` when the compiled snapshot disables signing.
    #[cfg(feature = "xmldsig-sign")]
    pub fn signer<'s>(&self, key: &'s dyn SigningKey) -> Result<Signer<'s>, XmlSecError>
    where
        'a: 's,
    {
        let policy = self
            .policies
            .shared_signing()
            .ok_or(XmlSecError::OperationDisabled(Operation::Sign))?;
        Ok(Signer {
            context: SignContext::new(key)
                .snapshot(policy, self.policies.shared_identity())
                .provider(self.provider)
                .xml_backend(self.backend),
        })
    }

    /// Select/import an authorized named key using the same provider and policy.
    ///
    /// # Errors
    /// Returns `OperationDisabled`, or inventory selection, key import and
    /// signing-policy failures without selecting another provider.
    #[cfg(feature = "xmldsig-sign")]
    pub fn signing_key(
        &self,
        inventory: &KeyInventory,
        name: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<Box<dyn SigningKey + Send + Sync>, XmlSecError> {
        let policy = self
            .policies
            .signing()
            .ok_or(XmlSecError::OperationDisabled(Operation::Sign))?;
        Ok(inventory.signing_key_with_provider(name, algorithm, policy, self.provider)?)
    }

    /// Bind encryption request material without cloning its keys or recipients.
    /// The compiled snapshot overrides any policy/provider stored in the builder.
    ///
    /// # Errors
    /// Returns `OperationDisabled` when the compiled snapshot disables encryption.
    #[cfg(feature = "xmlenc")]
    pub fn encryptor<'b>(
        &self,
        builder: &'b crate::xmlenc::EncryptedDataBuilder,
    ) -> Result<Encryptor<'b>, XmlSecError>
    where
        'a: 'b,
    {
        let policy = self
            .policies
            .shared_encryption()
            .ok_or(XmlSecError::OperationDisabled(Operation::Encrypt))?;
        Ok(Encryptor {
            execution: builder.bind(
                policy,
                self.policies.shared_identity(),
                self.provider,
                self.backend,
            ),
        })
    }

    /// Begin decryption with a caller-owned resolver; never discover keys or I/O.
    ///
    /// # Errors
    /// Returns `OperationDisabled` when the compiled snapshot disables decryption.
    #[cfg(feature = "xmlenc")]
    pub fn decryptor<'s>(
        &self,
        resolver: &'s dyn crate::xmlenc::DecryptionKeyResolver,
    ) -> Result<Decryptor<'s>, XmlSecError>
    where
        'a: 's,
    {
        let policy = self
            .policies
            .shared_decryption()
            .ok_or(XmlSecError::OperationDisabled(Operation::Decrypt))?;
        Ok(Decryptor {
            context: crate::xmlenc::DecryptContext::new(resolver)
                .snapshot(policy, self.policies.shared_identity())
                .provider(self.provider)
                .xml_backend(self.backend),
        })
    }

    /// Select a named recovery key with the bound provider and decryption policy.
    ///
    /// # Errors
    /// Returns `OperationDisabled`, or inventory selection, key import and
    /// decryption-policy failures without selecting another provider.
    #[cfg(feature = "xmlenc")]
    pub fn decryption_key(
        &self,
        inventory: &KeyInventory,
        name: &str,
    ) -> Result<Box<dyn crate::xmlenc::DecryptionKeyResolver + Send + Sync>, XmlSecError> {
        let policy = self
            .policies
            .decryption()
            .ok_or(XmlSecError::OperationDisabled(Operation::Decrypt))?;
        Ok(inventory.decryption_resolver_with_provider(name, policy, self.provider)?)
    }
}

/// An owned [`XmlSecurity`]: shared compiled policies and provider, validated
/// against each other once, for callers that keep a binding across calls
/// (application state, foreign-language handles) instead of borrowing it.
///
/// The compiled snapshot is immutable, so the validation stays true for the
/// binding's life; every operation still rechecks authorization expiry at its
/// own entry.
#[derive(Clone)]
pub struct SharedSecurity {
    policies: Arc<CompiledPolicies>,
    provider: Arc<dyn CryptoProvider>,
    backend: XmlBackend,
}

impl SharedSecurity {
    /// Bind `policies` to `provider` as [`XmlSecurity::new`] does.
    ///
    /// # Errors
    /// Returns a policy violation if the provider cannot satisfy the compiled
    /// permissions or an authorization is no longer valid.
    pub fn new(
        policies: Arc<CompiledPolicies>,
        provider: Arc<dyn CryptoProvider>,
    ) -> Result<Self, XmlSecError> {
        policies.validate_provider(&*provider)?;
        Ok(Self {
            policies,
            provider,
            backend: XmlBackend::default(),
        })
    }

    /// Select a compiled parser implementation, not a different XML policy.
    #[must_use]
    pub fn xml_backend(mut self, backend: XmlBackend) -> Self {
        self.backend = backend;
        self
    }

    /// The borrowed binding operations are created from, without validating
    /// again.
    #[must_use]
    pub fn binding(&self) -> XmlSecurity<'_> {
        XmlSecurity {
            policies: &self.policies,
            provider: &*self.provider,
            backend: self.backend,
        }
    }

    /// The compiled policies this binding enforces.
    #[must_use]
    pub fn policies(&self) -> &CompiledPolicies {
        &self.policies
    }
}

/// Verification request binding. It cannot replace the compiled policy/provider.
pub struct Verifier<'a> {
    context: VerifyContext<'a>,
}

impl<'a> Verifier<'a> {
    /// Supply an explicitly caller-trusted verification key.
    #[must_use]
    pub fn key(mut self, key: &'a dyn VerifyingKey) -> Self {
        self.context = self.context.key(key);
        self
    }
    /// Supply an existing policy-aware resolver, including an inventory adapter.
    #[must_use]
    pub fn key_resolver(mut self, resolver: &'a dyn KeyResolver) -> Self {
        self.context = self.context.key_resolver(resolver);
        self
    }
    /// Supply caller-declared ID spellings, without changing XML allowances.
    #[must_use]
    pub fn id_attributes(mut self, attributes: &'a [IdAttributeRegistration]) -> Self {
        self.context = self.context.id_attributes(attributes);
        self
    }
    /// Supply application-owned UTC history for certificate validation.
    #[must_use]
    pub fn utc_facts(mut self, facts: structured_pkix::temporal::LeapTable<'a>) -> Self {
        self.context = self.context.utc_facts(facts);
        self
    }
    /// Verify all selected request requirements against the retained generation.
    /// `Ok` is not acceptance: call `evidence.accepted(document)` and consume only
    /// caller-selected, authenticated targets. Invalid signatures remain evidence.
    ///
    /// # Errors
    /// Propagates request preparation, document provenance, policy and resource
    /// failures; per-signature failures remain in the returned evidence.
    pub fn verify(
        &self,
        document: &XmlDocument,
        request: &VerificationRequest<'_>,
    ) -> Result<VerifyEvidence, XmlSecError> {
        Ok(self.context.verify_request(document, request)?)
    }
    /// Verify one signature with the existing borrowed XML pipeline.
    /// This returns mathematical diagnostics, not expected-target authorization;
    /// use `verify` for application acceptance and multiple signatures.
    ///
    /// # Errors
    /// Returns XML/structure, key resolution, policy, resource or provider
    /// processing failures; a completed signature mismatch is a result status.
    pub fn verify_signature_xml(&self, xml: &str) -> Result<VerifyResult, XmlSecError> {
        Ok(self.context.verify(xml)?)
    }
    /// Verify one signature while its document is read, without its tree, so
    /// that the document may be much larger than memory.
    /// This is never chosen for the caller: what needs the tree is refused.
    /// See [`VerifyContext::verify_streamed`] for what can be verified this way.
    ///
    /// # Errors
    /// Returns what [`verify_signature_xml`](Self::verify_signature_xml)
    /// returns, the source's failures and
    /// [`NotStreamable`](crate::xmldsig::NotStreamable) constructs.
    pub fn verify_signature_streamed(
        &self,
        input: StreamedInput<'_>,
    ) -> Result<StreamedVerification, XmlSecError> {
        Ok(self.context.verify_streamed(input)?)
    }
}

/// Signing request binding over the existing operation-plan/mutation pipeline.
#[cfg(feature = "xmldsig-sign")]
pub struct Signer<'a> {
    context: SignContext<'a>,
}

#[cfg(feature = "xmldsig-sign")]
impl<'a> Signer<'a> {
    /// Fill a template's `KeyInfo` placeholder through its existing writer.
    /// Builder-based calls must request that placeholder with `key_info(true)`.
    #[must_use]
    pub fn key_info_writer(mut self, writer: &'a dyn KeyInfoWriter) -> Self {
        self.context = self.context.key_info_writer(writer);
        self
    }
    /// Borrow detached inputs; the compiled URI policy remains authoritative.
    #[must_use]
    pub fn external_resources(mut self, resources: &'a BTreeMap<String, Vec<u8>>) -> Self {
        self.context = self.context.external_resources(resources);
        self
    }
    /// Add explicit ID registrations for target selection and dereferencing.
    #[must_use]
    pub fn id_attributes(mut self, attributes: &'a [IdAttributeRegistration]) -> Self {
        self.context = self.context.id_attributes(attributes);
        self
    }
    /// Select the caller's append/template scope by ID.
    #[must_use]
    pub fn start_node_id(mut self, id: &'a str) -> Self {
        self.context = self.context.start_node_id(id);
        self
    }
    /// Select an existing template, not an algorithm or policy exception.
    #[must_use]
    pub fn template_selection(mut self, selection: SignatureTemplateSelection) -> Self {
        self.context = self.context.signature_template_selection(selection);
        self
    }
    /// Stage and commit a signature as one document generation on success,
    /// and return what the signing policy decided.
    ///
    /// # Errors
    /// Returns target/template, provenance, policy, resource, resolver or signing
    /// failures. A failed operation does not commit its staged mutation.
    pub fn sign(
        &self,
        document: &mut XmlDocument,
        builder: &SignatureBuilder,
    ) -> Result<PolicyAudit, XmlSecError> {
        Ok(self.context.sign_document_with_builder(document, builder)?)
    }
    /// Parse, sign and return XML through the same cumulative-budget pipeline.
    ///
    /// # Errors
    /// Returns parsing, template/target, policy, resource, signing or output
    /// serialization failures from the operation pipeline.
    pub fn sign_xml(
        &self,
        xml: &str,
        builder: &SignatureBuilder,
    ) -> Result<Audited<String>, XmlSecError> {
        Ok(self.context.sign_with_builder(xml, builder)?)
    }
    /// Sign a document while it is read, without its tree, so that it may be
    /// much larger than memory.
    /// This is never chosen for the caller: what needs the tree is refused.
    /// See [`SignContext::sign_streamed`] for what can be signed this way and
    /// [`StreamedOutput`](crate::xmldsig::StreamedOutput) for where it goes.
    ///
    /// # Errors
    /// Returns what [`sign_xml`](Self::sign_xml) returns, the failures of the
    /// source and the sink, and
    /// [`NotStreamable`](crate::xmldsig::NotStreamable) constructs.
    pub fn sign_streamed(
        &self,
        input: StreamedInput<'_>,
        builder: &SignatureBuilder,
        output: crate::xmldsig::StreamedOutput<'_>,
    ) -> Result<crate::xmldsig::StreamedSigning, XmlSecError> {
        Ok(self.context.sign_streamed(input, builder, output)?)
    }
    /// Fill an existing template in a retained document atomically, and
    /// return what the signing policy decided.
    ///
    /// # Errors
    /// Returns provenance, template, policy, resource, resolver or signing
    /// failures without committing a partial mutation.
    pub fn sign_template(&self, document: &mut XmlDocument) -> Result<PolicyAudit, XmlSecError> {
        Ok(self.context.sign_document(document)?)
    }
    /// Fill an existing template using the string convenience path.
    ///
    /// # Errors
    /// Returns XML/template, policy, resource, resolver, signing or serialization failures.
    pub fn sign_template_xml(&self, xml: &str) -> Result<Audited<String>, XmlSecError> {
        Ok(self.context.sign_template(xml)?)
    }
}

/// Encryption execution borrows all request keys and the selected provider.
#[cfg(feature = "xmlenc")]
pub struct Encryptor<'a> {
    execution: crate::xmlenc::BoundEncryption<'a>,
}

#[cfg(feature = "xmlenc")]
impl Encryptor<'_> {
    /// Encrypt and commit one selected retained-document target, and return
    /// what the encryption policy decided.
    ///
    /// # Errors
    /// Returns target/provenance, policy, resource, key establishment, cipher
    /// or serialization failures without committing a partial replacement.
    pub fn encrypt(
        &self,
        document: &mut XmlDocument,
        options: crate::xmlenc::DocumentEncryptionOptions<'_>,
    ) -> Result<PolicyAudit, XmlSecError> {
        Ok(self.execution.encrypt_owned_document(document, options)?)
    }
    /// Parse, replace and return a complete encrypted document.
    ///
    /// # Errors
    /// Returns parsing/target, policy, resource, key establishment, cipher
    /// or serialization failures from the encryption pipeline.
    pub fn encrypt_xml(
        &self,
        xml: &str,
        options: crate::xmlenc::DocumentEncryptionOptions<'_>,
    ) -> Result<Audited<String>, XmlSecError> {
        Ok(self.execution.encrypt_document(xml, options)?)
    }
    /// Encrypt a standalone XML element/content fragment without insertion.
    ///
    /// # Errors
    /// Returns fragment parsing, policy, resource, key establishment, cipher
    /// or encrypted-fragment serialization failures.
    pub fn encrypt_fragment(
        &self,
        xml: &str,
    ) -> Result<crate::xmlenc::EncryptionResult, XmlSecError> {
        Ok(self.execution.encrypt_xml(xml)?)
    }
    /// Encrypt borrowed opaque bytes, not an XML document.
    ///
    /// # Errors
    /// Returns policy, resource, key establishment, cipher or encrypted-output
    /// serialization failures; the bytes are not parsed as XML.
    pub fn encrypt_binary(
        &self,
        bytes: &[u8],
    ) -> Result<crate::xmlenc::EncryptionResult, XmlSecError> {
        Ok(self.execution.encrypt_binary(bytes)?)
    }
}

/// Decryption request binding; failures never commit a partial document mutation.
#[cfg(feature = "xmlenc")]
pub struct Decryptor<'a> {
    context: crate::xmlenc::DecryptContext<'a>,
}

#[cfg(feature = "xmlenc")]
impl<'a> Decryptor<'a> {
    /// Borrow external ciphertext inputs under the original URI/transform policy.
    #[must_use]
    pub fn external_resources(mut self, resources: &'a BTreeMap<String, Vec<u8>>) -> Self {
        self.context = self.context.external_resources(resources);
        self
    }
    /// Register explicit ID spellings for ciphertext and key references.
    /// The `decrypt` selector still names the schema's `EncryptedData/@Id`.
    #[must_use]
    pub fn id_attributes(mut self, attributes: &'a [IdAttributeRegistration]) -> Self {
        self.context = self.context.id_attributes(attributes);
        self
    }
    /// Recover and atomically replace one retained `EncryptedData` target, and
    /// return what the decryption policy decided.
    /// `id` optionally selects its schema `Id` attribute, not another ID spelling.
    ///
    /// # Errors
    /// Returns target/provenance, policy, resource, key resolution, ciphertext
    /// or plaintext-structure failures without committing a partial replacement.
    pub fn decrypt(
        &self,
        document: &mut XmlDocument,
        id: Option<&str>,
    ) -> Result<PolicyAudit, XmlSecError> {
        Ok(self.context.decrypt_owned_document(document, id)?)
    }
    /// Parse, recover and return a complete document.
    ///
    /// # Errors
    /// Returns parsing/target, policy, resource, key resolution, ciphertext,
    /// plaintext-structure or serialization failures.
    pub fn decrypt_xml(&self, xml: &str, id: Option<&str>) -> Result<Audited<String>, XmlSecError> {
        Ok(self.context.decrypt_document(xml, id)?)
    }
    /// Recover a standalone `EncryptedData` fragment without document insertion.
    ///
    /// # Errors
    /// Returns malformed encryption metadata, policy, resource, key resolution
    /// or ciphertext authentication/decryption failures.
    pub fn decrypt_fragment(
        &self,
        xml: &str,
    ) -> Result<Audited<crate::xmlenc::DecryptedContent>, XmlSecError> {
        Ok(self.context.decrypt(xml)?)
    }
}
