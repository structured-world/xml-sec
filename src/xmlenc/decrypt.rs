//! `XMLEnc` decryption entry point and key resolvers.

use std::{borrow::Cow, fmt, sync::Arc};

#[cfg(test)]
use crate::xml::dom::Document;

use crate::document::{
    DocumentParseSettings, PreparedDocumentMutation, StreamingWork, XmlDocument, XmlParseWorkBudget,
};
use crate::operation::{
    OperationExecutionContext, OperationNodeId, OperationNodeKind, OperationPlanError,
    OperationStage,
};
use crate::policy::{Audited, PolicyAudit, PolicyDecision};
use rsa::PrivateKey as RsaPrivateKey;

use super::cipher_reference::{ContentOctets, HeldDocument};
use super::parse::validate_encrypted_data_metadata;
use super::types::{MAX_CIPHER_VALUE_BASE64_LEN, XMLENC_NS, validate_ciphertext_framing};
use super::{
    DataEncryptionAlgorithm, DecryptedContent, EncryptedData, EncryptedDataType, EncryptedKey,
    KeyTransportAlgorithm, KeyWrapAlgorithm, OaepDigestAlgorithm, RsaOaepParameters, XmlEncError,
    map_document_error,
};

#[cfg(test)]
use super::parse_encrypted_data;

mod external;
pub(super) mod streamed;

/// Aggregate key-candidate work allowance for one cryptographic operation.
///
/// Resolver implementations must consume one unit before each key lookup or
/// unwrap attempt. A single budget is shared across direct and recipient keys.
#[derive(Debug)]
pub struct KeyCandidateBudget {
    maximum: usize,
    remaining: usize,
    pub(super) key_establishment: super::key_establishment_budget::KeyEstablishmentUsage,
}

impl KeyCandidateBudget {
    /// Create the fixed implementation-wide budget for one operation.
    #[must_use]
    pub fn for_operation() -> Self {
        Self::with_limit(crate::hard_limits::KEY_CANDIDATE_CEILING)
    }

    /// Create a budget from a validated operation policy ceiling.
    #[must_use]
    pub fn with_limit(maximum: usize) -> Self {
        Self {
            maximum,
            remaining: maximum,
            key_establishment: super::key_establishment_budget::KeyEstablishmentUsage::default(),
        }
    }

    /// Number of candidate attempts still available to this operation.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Derive a key against the caller's operation snapshot, retaining all KDF
    /// reservations in this same budget across nested sources and retries.
    /// Resolvers must forward the snapshot received by their policy-aware entry
    /// point; they must never choose a profile from document content.
    ///
    /// # Errors
    /// Returns an error for denied KDF parameters, exhausted cumulative budgets,
    /// or failure of the selected provider's derivation operation.
    pub fn derive_key(
        &mut self,
        provider: &dyn crate::provider::CryptoProvider,
        policy: &crate::policy::DecryptionPolicy,
        parameters: &crate::provider::KdfParameters<'_>,
        secret: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, XmlEncError> {
        self.key_establishment
            .derive_key(&policy.key_establishment, provider, parameters, secret)
    }

    /// Establish a shared secret and derive its consuming key after reserving
    /// both outputs and checking both permissions before either provider call.
    /// Candidate allowance includes scalar multiplication and derivation.
    ///
    /// # Errors
    /// Returns an error for denied agreement or KDF parameters, exhausted
    /// candidate/output budgets, or a provider agreement or derivation failure.
    pub fn agree_and_derive(
        &mut self,
        provider: &dyn crate::provider::CryptoProvider,
        policy: &crate::policy::DecryptionPolicy,
        key: &dyn crate::provider::KeyAgreementKey,
        agreement: &crate::provider::KeyAgreementParameters<'_>,
        parameters: &crate::provider::KdfParameters<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, XmlEncError> {
        self.consume(2)?;
        self.key_establishment.agree_and_derive(
            &policy.key_establishment,
            provider,
            key,
            agreement,
            parameters,
        )
    }

    /// Charge attempted candidate work before performing it.
    ///
    /// # Errors
    /// Returns a resource-policy error if `count` exceeds the remaining allowance.
    pub fn consume(&mut self, count: usize) -> Result<(), XmlEncError> {
        self.require_available(count)?;
        self.remaining -= count;
        Ok(())
    }

    pub(super) fn require_available(&self, count: usize) -> Result<(), XmlEncError> {
        if count > self.remaining {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::KEY_CANDIDATES,
                maximum: self.maximum,
                actual: self
                    .maximum
                    .saturating_sub(self.remaining)
                    .saturating_add(count),
            }
            .into());
        }
        Ok(())
    }

    fn account_returned_candidates(
        &mut self,
        remaining_before: usize,
        returned: usize,
    ) -> Result<(), XmlEncError> {
        let resolver_charged = remaining_before.saturating_sub(self.remaining);
        self.consume(returned.saturating_sub(resolver_charged))
    }
}

/// Supplies a content-encryption key for parsed `XMLEnc` data.
/// A source resolved for a wrapping algorithm. Its output is never implicitly
/// treated as a CEK or exported from a non-exportable provider handle.
pub enum KeyEncryptionKeySource<'a> {
    /// Experimental KEM producing this operation's wrapping key.
    Encapsulation(&'a crate::key_establishment::EncapsulationMechanism),
    /// Application-owned key material without transported establishment hints.
    Direct,
    /// A key transporting this operation's wrapping key.
    Encrypted(&'a EncryptedKey),
    /// Agreement producing this operation's wrapping key.
    Agreement(&'a super::AgreementMethod),
    /// Derivation producing this operation's wrapping key.
    Derived(&'a super::DerivedKey),
}

/// Supplies keys for an `XMLEnc` operation under its immutable policy snapshot.
pub trait DecryptionKeyResolver {
    /// Whether the resolver recovers keys from the `EncryptedKey` elements of
    /// a `KeyInfo`. One that supplies the content key itself never does, so
    /// the operation neither dereferences their `CipherReference`s nor
    /// offers them to it.
    fn consults_encrypted_keys(&self) -> bool {
        true
    }

    /// Resolve an experimental KEM source under the operation snapshot. Raw
    /// content-key resolvers refuse by default rather than bypassing the KEM.
    ///
    /// # Errors
    /// Returns `KeyNotFound` by default. Implementations propagate policy,
    /// resource, key-recovery, and provider failures without dropping rejection state.
    fn resolve_encapsulation_content_keys_with_policy(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _descriptor: &crate::key_establishment::EncapsulationMechanism,
        _policy: &crate::policy::DecryptionPolicy,
        _budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }
    /// Resolve an actual KEK purpose; default refusal prevents incorrectly
    /// adapting a content algorithm merely because its key width happens to fit.
    ///
    /// # Errors
    /// Returns `KeyNotFound` by default. Implementations report denied wrapping
    /// purposes, resource exhaustion, and key-establishment or recovery failures.
    fn resolve_key_encryption_keys_with_policy(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: KeyWrapAlgorithm,
        _source: KeyEncryptionKeySource<'_>,
        _policy: &crate::policy::DecryptionPolicy,
        _budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }
    /// Resolve an agreement under the operation snapshot and shared allowance.
    /// Default refusal prevents a raw content key from bypassing `AgreementMethod`.
    ///
    /// # Errors
    /// Returns `KeyNotFound` by default. Implementations propagate agreement,
    /// derivation, provider, policy, and shared-budget failures.
    fn resolve_agreement_content_keys_with_policy(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _descriptor: &super::AgreementMethod,
        _policy: &crate::policy::DecryptionPolicy,
        _budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }
    /// Resolve a transported derivation descriptor using the same immutable
    /// operation policy and cumulative candidate/KDF allowance. The default
    /// refuses it; a raw content-key resolver must not bypass derivation.
    ///
    /// # Errors
    /// Returns `KeyNotFound` by default. Implementations propagate invalid or
    /// denied KDF parameters, exhausted budgets, and provider failures.
    fn resolve_derived_content_keys_with_policy(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _descriptor: &super::DerivedKey,
        _policy: &crate::policy::DecryptionPolicy,
        _budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }
    /// Resolve operation candidates without dropping implicit-rejection state.
    /// Wrappers around recipient resolvers must forward this method; converting
    /// recovered candidates to raw bytes loses the final content acceptance gate.
    ///
    /// # Errors
    /// Propagates key-resolution failures. Policy errors terminate resolution;
    /// candidate-local failures may leave later ordered sources eligible.
    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        self.resolve_key_candidates_with_policy(provider, algorithm, encrypted_key, policy, budget)
            .map(|keys| {
                keys.into_iter()
                    .map(crate::provider::RecoveredContentKey::confirmed)
                    .collect()
            })
    }
    /// Resolve under the operation's immutable snapshot. RSA resolvers enforce
    /// `rsa_keys` before provider recovery; wrappers must forward this snapshot.
    ///
    /// The default supports direct content keys only and returns
    /// [`XmlEncError::KeyNotFound`] for recipients without invoking legacy
    /// resolution. Recipient resolvers must override this method: recovered
    /// symmetric bytes cannot prove the original key met the operation policy.
    ///
    /// # Errors
    /// Returns an error for invalid policy, unsupported recipient recovery,
    /// exhausted candidate allowance, or failure of direct-key resolution.
    fn resolve_key_candidates_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<Vec<u8>>, XmlEncError> {
        policy.validate()?;
        if encrypted_key.is_some() {
            return Err(XmlEncError::KeyNotFound);
        }
        self.resolve_key_candidates(provider, algorithm, None, budget)
    }

    /// Resolve the symmetric key for `algorithm`, optionally unwrapping `encrypted_key`.
    ///
    /// # Errors
    /// Returns an error if no eligible key exists, key recovery fails, or the
    /// implementation rejects the algorithm, input, policy, or resource usage.
    fn resolve_key(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError>;

    /// Resolve ordered candidate keys for one prepared decryption operation.
    ///
    /// The default preserves single-key resolver behavior. Key rings override
    /// this method so parsing, policy validation, and ciphertext decoding occur
    /// once while only authenticated primitive decryption is retried. Overrides
    /// must consume the shared budget before every lookup or unwrap attempt.
    /// The context also accounts for any returned candidates an implementation
    /// did not explicitly charge. Returning [`XmlEncError::Policy`] rejects the
    /// complete operation and never advances to another key source; use a
    /// candidate-local error such as [`XmlEncError::KeyNotFound`] when later
    /// ordered sources are still eligible.
    ///
    /// # Errors
    /// Returns a candidate-budget error before lookup, or propagates the
    /// resolver's missing-key, recovery, provider, or policy error.
    fn resolve_key_candidates(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<Vec<u8>>, XmlEncError> {
        budget.consume(1)?;
        self.resolve_key(provider, algorithm, encrypted_key)
            .map(|key| vec![key])
    }
}

/// Derive a direct content key or wrapping key from caller-owned secret
/// material and parsed KDF parameters. The operation, not this request object,
/// supplies permission and cumulative allowance. Secret material is borrowed.
pub struct DerivedKeyDecryptor<'a> {
    method: &'a super::KeyDerivationMethod,
    input: DerivedKeyInput<'a>,
    purpose: DerivedKeyPurpose,
    master_key_name: Option<&'a str>,
}

/// Application-owned key-establishment input; private handles and secret bytes
/// are borrowed, and document data cannot replace their provenance.
pub enum DerivedKeyInput<'a> {
    /// Caller-selected secret or password octets.
    Secret(&'a [u8]),
    /// Caller-selected private handle and peer parameters for agreement.
    Agreement {
        /// Opaque private key belonging to the selected provider.
        key: &'a dyn crate::provider::KeyAgreementKey,
        /// Encoded public peer and the requested agreement algorithm.
        parameters: crate::provider::KeyAgreementParameters<'a>,
    },
}

enum DerivedKeyPurpose {
    Content(DataEncryptionAlgorithm),
    Wrapping(KeyWrapAlgorithm),
}

impl<'a> DerivedKeyDecryptor<'a> {
    /// Bind explicitly selected KDF parameters to an application-owned secret.
    /// This does not discover keys or permit algorithms on the caller's behalf.
    #[must_use]
    pub fn content(
        method: &'a super::KeyDerivationMethod,
        input: DerivedKeyInput<'a>,
        algorithm: DataEncryptionAlgorithm,
    ) -> Self {
        Self {
            method,
            input,
            purpose: DerivedKeyPurpose::Content(algorithm),
            master_key_name: None,
        }
    }

    /// Bind a wrapping-key derivation rather than a content-key derivation.
    /// Purpose is application context, never inferred from untrusted XML widths.
    #[must_use]
    pub fn wrapping(
        method: &'a super::KeyDerivationMethod,
        input: DerivedKeyInput<'a>,
        algorithm: KeyWrapAlgorithm,
    ) -> Self {
        Self {
            method,
            input,
            purpose: DerivedKeyPurpose::Wrapping(algorithm),
            master_key_name: None,
        }
    }

    /// Bind XML `MasterKeyName` to the caller-selected material. A transported
    /// name never selects or substitutes private material by itself.
    #[must_use]
    pub fn master_key_name(mut self, name: &'a str) -> Self {
        self.master_key_name = Some(name);
        self
    }

    fn derive(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        width: usize,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, XmlEncError> {
        let parameters = self.method.parameters(width)?;
        match &self.input {
            DerivedKeyInput::Secret(secret) => {
                budget.consume(1)?;
                budget.derive_key(provider, policy, &parameters, secret)
            }
            DerivedKeyInput::Agreement {
                key,
                parameters: agreement,
            } => budget.agree_and_derive(provider, policy, *key, agreement, &parameters),
        }
    }
}

impl fmt::Debug for DerivedKeyDecryptor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DerivedKeyDecryptor")
            .finish_non_exhaustive()
    }
}

impl DecryptionKeyResolver for DerivedKeyDecryptor<'_> {
    fn resolve_key_encryption_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: KeyWrapAlgorithm,
        source: KeyEncryptionKeySource<'_>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        if !matches!(self.purpose, DerivedKeyPurpose::Wrapping(expected) if expected == algorithm) {
            return Err(XmlEncError::KeyNotFound);
        }
        match source {
            KeyEncryptionKeySource::Derived(descriptor)
                if descriptor
                    .method
                    .as_ref()
                    .is_none_or(|method| method == self.method)
                    && descriptor
                        .master_key_name
                        .as_deref()
                        .is_none_or(|name| Some(name) == self.master_key_name) => {}
            KeyEncryptionKeySource::Agreement(descriptor) => {
                let DerivedKeyInput::Agreement { parameters, .. } = &self.input else {
                    return Err(XmlEncError::KeyNotFound);
                };
                if descriptor.algorithm.uri() != parameters.algorithm
                    || descriptor
                        .method
                        .as_ref()
                        .is_some_and(|method| method != self.method)
                    || descriptor.originator.is_some()
                    || descriptor.recipient.is_some()
                    || !descriptor.nonce.is_empty()
                    || descriptor.legacy_digest.is_some()
                {
                    return Err(XmlEncError::KeyNotFound);
                }
            }
            _ => return Err(XmlEncError::KeyNotFound),
        }
        budget.require_available(match self.input {
            DerivedKeyInput::Secret(_) => 2,
            DerivedKeyInput::Agreement { .. } => 3,
        })?;
        let mut key = self.derive(provider, algorithm.key_len(), policy, budget)?;
        Ok(vec![crate::provider::RecoveredContentKey::confirmed(
            core::mem::take(&mut *key),
        )])
    }
    fn resolve_agreement_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        descriptor: &super::AgreementMethod,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        let DerivedKeyInput::Agreement { parameters, .. } = &self.input else {
            return Err(XmlEncError::KeyNotFound);
        };
        // This request binds both parties out of band. A transported selector
        // requires the full expected-descriptor resolver, not silent ignoring.
        if descriptor.algorithm.uri() != parameters.algorithm
            || descriptor
                .method
                .as_ref()
                .is_some_and(|method| method != self.method)
            || descriptor.originator.is_some()
            || descriptor.recipient.is_some()
            || !descriptor.nonce.is_empty()
            || descriptor.legacy_digest.is_some()
        {
            return Err(XmlEncError::KeyNotFound);
        }
        self.resolve_content_keys_with_policy(provider, algorithm, None, policy, budget)
    }
    fn resolve_derived_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        descriptor: &super::DerivedKey,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        // XMLEnc 1.1 §5.4.1 leaves AlgorithmID/party validation to the
        // application. Match its entire expected descriptor BEFORE dispatch,
        // retaining bit boundaries and preventing document-selected context.
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ConcatKDF
        if descriptor
            .method
            .as_ref()
            .is_some_and(|method| method != self.method)
            || descriptor
                .master_key_name
                .as_deref()
                .is_some_and(|name| Some(name) != self.master_key_name)
        {
            return Err(XmlEncError::KeyNotFound);
        }
        self.resolve_content_keys_with_policy(provider, algorithm, None, policy, budget)
    }
    fn resolve_key(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        // A policy-free legacy callback must not create a fresh KDF allowance.
        Err(XmlEncError::KeyNotFound)
    }

    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        match (&self.purpose, encrypted_key) {
            (DerivedKeyPurpose::Content(_), Some(_)) | (DerivedKeyPurpose::Wrapping(_), None) => {
                return Err(XmlEncError::KeyNotFound);
            }
            (DerivedKeyPurpose::Content(expected), None) if *expected != algorithm => {
                return Err(XmlEncError::KeyNotFound);
            }
            _ => {}
        }
        let wrap = match encrypted_key {
            None => None,
            Some(encrypted_key) => {
                validate_encrypted_key_policy(encrypted_key, policy)?;
                encrypted_key.encryption_method.validate_structure()?;
                Some(KeyWrapAlgorithm::from_uri(
                    &encrypted_key.encryption_method.algorithm,
                )?)
            }
        };
        if let (DerivedKeyPurpose::Wrapping(expected), Some(actual)) = (&self.purpose, wrap)
            && *expected != actual
        {
            return Err(XmlEncError::KeyNotFound);
        }
        let width = match wrap {
            Some(wrap) => wrap.key_len(),
            None => algorithm.key_len(),
        };
        // Check the complete attempt before expensive password or scalar work.
        // Individual stages still charge themselves, retaining failed work and
        // forwarding this same budget into the existing unwrap implementation.
        let derivation_attempts = match self.input {
            DerivedKeyInput::Secret(_) => 1,
            DerivedKeyInput::Agreement { .. } => 2,
        };
        let required = if wrap.is_some() {
            derivation_attempts + 1
        } else {
            derivation_attempts
        };
        budget.require_available(required)?;
        let mut key = self.derive(provider, width, policy, budget)?;
        if let Some(wrap) = wrap {
            // Reuse the existing policy-aware recipient path rather than keeping
            // a second implementation of wrap-family, framing and key checks.
            return KekDecryptor::borrowed_with_kind(&key, wrap.key_kind())
                .resolve_content_keys_with_policy(
                    provider,
                    algorithm,
                    encrypted_key,
                    policy,
                    budget,
                );
        }
        Ok(vec![crate::provider::RecoveredContentKey::confirmed(
            core::mem::take(&mut *key),
        )])
    }
}

/// Direct non-exportable content key, with no private-key or symmetric-byte export.
pub struct OpaqueContentKeyResolver {
    key: std::sync::Arc<dyn crate::provider::ContentDecryptionKey>,
}

impl OpaqueContentKeyResolver {
    /// Retain a caller-selected handle; policy remains in the operation context.
    pub fn new(key: std::sync::Arc<dyn crate::provider::ContentDecryptionKey>) -> Self {
        Self { key }
    }
}

impl DecryptionKeyResolver for OpaqueContentKeyResolver {
    fn consults_encrypted_keys(&self) -> bool {
        false
    }

    fn resolve_key(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        Err(crate::provider::ProviderError::KeyNotExportable.into())
    }
    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        if encrypted_key.is_some() {
            return Err(XmlEncError::KeyNotFound);
        }
        budget.consume(1)?;
        provider.require_capability(crate::provider::ProviderCapability::Decrypt(algorithm))?;
        validate_content_key_len(algorithm, self.key.key_len())?;
        Ok(vec![crate::provider::RecoveredContentKey::opaque(
            self.key.clone(),
        )])
    }
}

/// Opaque KEK recipient resolver that retains the unwrapped CEK in its provider.
pub struct OpaqueKekDecryptor {
    key: std::sync::Arc<dyn crate::provider::KeyUnwrappingKey>,
}

impl OpaqueKekDecryptor {
    /// Select a caller-owned KEK without adding a second policy surface.
    pub fn new(key: std::sync::Arc<dyn crate::provider::KeyUnwrappingKey>) -> Self {
        Self { key }
    }
}

impl DecryptionKeyResolver for OpaqueKekDecryptor {
    fn resolve_key(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        Err(crate::provider::ProviderError::KeyNotExportable.into())
    }
    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
        validate_encrypted_key_policy(encrypted_key, policy)?;
        encrypted_key.encryption_method.validate_structure()?;
        let wrap = KeyWrapAlgorithm::from_uri(&encrypted_key.encryption_method.algorithm)?;
        provider.require_capability(crate::provider::ProviderCapability::KeyUnwrap(wrap))?;
        budget.consume(1)?;
        let wrapped = encrypted_key.cipher_data.octets()?;
        let expected = wrap
            .wrapped_len(algorithm.key_len())
            .ok_or_else(|| XmlEncError::UnsupportedAlgorithm(wrap.uri().into()))?;
        if wrapped.len() != expected {
            return Err(XmlEncError::InvalidWrappedKeyLength {
                expected,
                actual: wrapped.len(),
            });
        }
        let key = provider.unwrap_content_key(self.key.as_ref(), wrap, algorithm, &wrapped)?;
        validate_content_key_len(algorithm, key.key_len())?;
        Ok(vec![key])
    }
}

/// Caller-owned target selection for document decryption.
#[derive(Debug, Clone, Copy, Default)]
pub struct DocumentDecryptionOptions<'a> {
    /// Select a specific `EncryptedData` by its `Id` attribute.
    pub encrypted_data_id: Option<&'a str>,
}

/// Immutable `XMLEnc` decryption operation context.
pub struct DecryptContext<'a> {
    resolver: &'a dyn DecryptionKeyResolver,
    // Shared with the compiled snapshot it came from.
    policy: Arc<crate::policy::DecryptionPolicy>,
    identity: Option<Arc<crate::policy::PolicyIdentity>>,
    provider: &'a dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
    id_attributes: &'a [crate::IdAttributeRegistration],
    external_resources: Option<&'a std::collections::BTreeMap<String, Vec<u8>>>,
    plain_path_reading: crate::xmldsig::PlainPathReading,
    default_encryption_method: Option<DataEncryptionAlgorithm>,
    caller_transforms: Option<&'a dyn crate::xmldsig::caller::CallerTransforms>,
    stylesheet_resources: Option<&'a Arc<dyn crate::xmldsig::StylesheetResources>>,
    reads_ended: crate::xmldsig::ReadsEnded,
    supplied_read_in: Option<&'a crate::xmldsig::SuppliedReservation>,
}

/// One decryption operation, sharing its policy snapshot.
type DecryptionExecution =
    OperationExecutionContext<Arc<crate::policy::DecryptionPolicy>, DecryptionOperationBudgets>;

struct DecryptionPlanNodes {
    document: OperationNodeId,
    ciphertext: OperationNodeId,
    key: OperationNodeId,
    crypto: OperationNodeId,
    evidence: OperationNodeId,
    mutation: Option<OperationNodeId>,
}

struct DecryptionOperationBudgets {
    key_candidates: std::cell::RefCell<KeyCandidateBudget>,
    xml_parse: XmlParseWorkBudget,
    /// What the operation spent of its external-resource and parse budgets,
    /// recorded once its references were read whether it then succeeded or
    /// not, for a caller whose operation goes on after it.
    spent: alloc::rc::Rc<core::cell::Cell<DecryptionSpent>>,
    /// The reservation of the operation the decryption continues, from
    /// which the supplied resources it reads are released.
    #[cfg(feature = "std")]
    continues: Option<crate::xmldsig::SuppliedReservation>,
    /// The XSLT work an earlier part of the operation spent, kind by kind,
    /// which the references' stylesheets count on from.
    #[cfg(feature = "xslt")]
    xslt_before: crate::xmldsig::XsltUsage,
    /// The total work of a decryption that reads the document without its
    /// tree; no other has one.
    work: StreamingWork,
}

/// What one decryption spent of the budgets an operation continuing after it
/// counts on from.
#[derive(Debug, Clone, Copy, Default)]
struct DecryptionSpent {
    xml_parse_work_bytes: usize,
    external_resource_bytes: usize,
    reads_ended: crate::xmldsig::ReadsEnded,
    xml_base_bytes: usize,
    #[cfg(feature = "xslt")]
    xslt: crate::xmldsig::XsltUsage,
}

struct DecryptionReferenceGate<'a> {
    operation: &'a DecryptionExecution,
    document: OperationNodeId,
    ciphertext: OperationNodeId,
}

impl super::cipher_reference::ReferenceOperationGate for DecryptionReferenceGate<'_> {
    fn run_resource(
        &self,
        identity: &crate::operation::OperationResourceIdentity,
        action: &mut dyn FnMut() -> Result<Vec<u8>, XmlEncError>,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.operation
            .run_discovered_resource(self.document, self.ciphertext, identity, action)
    }

    fn record_reference(&self, uri: &str, transforms: &[crate::xmldsig::transforms::Transform]) {
        record_cipher_reference(self.operation, uri, transforms);
    }
}

impl DecryptionOperationBudgets {
    fn from_policy(policy: &crate::policy::DecryptionPolicy) -> Self {
        Self {
            key_candidates: std::cell::RefCell::new(KeyCandidateBudget::with_limit(
                policy.resources.max_key_candidates,
            )),
            xml_parse: XmlParseWorkBudget::from_resources(&policy.resources),
            spent: alloc::rc::Rc::default(),
            #[cfg(feature = "std")]
            continues: None,
            #[cfg(feature = "xslt")]
            xslt_before: crate::xmldsig::XsltUsage::default(),
            work: StreamingWork::default(),
        }
    }

    /// Takes everything these budgets admit from `total` as well.
    #[cfg(feature = "xml-backend-xmloxide")]
    fn streaming(self, total: &StreamingWork) -> Self {
        Self {
            xml_parse: self.xml_parse.within_streaming(total.clone()),
            work: total.clone(),
            ..self
        }
    }
}

/// Records what `operation`'s references read and its parses took, which is
/// the operation's whether it succeeded or not.
fn record_spent(operation: &DecryptionExecution, references: &super::CipherReferenceContext<'_>) {
    let (external_resource_bytes, reads_ended) = references.external_spent();
    operation.budgets().spent.set(DecryptionSpent {
        xml_parse_work_bytes: operation.budgets().xml_parse.consumed(),
        external_resource_bytes,
        reads_ended,
        xml_base_bytes: references.xml_base_spent(),
        // This part's work alone: its stylesheets counted on from the earlier
        // parts' (`DecryptionOperationBudgets::xslt_before`).
        #[cfg(feature = "xslt")]
        xslt: references
            .xslt_spent()
            .since(&operation.budgets().xslt_before),
    });
    // The octets of the supplied resources it read are in its count, so the
    // operation it continues holds them reserved no longer.
    #[cfg(feature = "std")]
    if let Some(continues) = &operation.budgets().continues {
        references.release_read_from(continues);
    }
}

/// Records what the operation's references spent ([`record_spent`]) when it
/// drops, however the decryption ends.
struct RecordSpentOnDrop<'a, 'r>(
    &'a DecryptionExecution,
    &'a super::CipherReferenceContext<'r>,
);

impl Drop for RecordSpentOnDrop<'_, '_> {
    fn drop(&mut self) {
        record_spent(self.0, self.1);
    }
}

/// Copies what a counted decryption spent into the caller's `spent` when it
/// drops, however the decryption ends.
struct ReportSpentOnDrop<'a> {
    report: alloc::rc::Rc<core::cell::Cell<DecryptionSpent>>,
    spent: &'a mut crate::xmldsig::ChainUsage,
}

impl Drop for ReportSpentOnDrop<'_> {
    fn drop(&mut self) {
        let reported = self.report.get();
        self.spent.xml_parse_work_bytes = reported.xml_parse_work_bytes;
        self.spent.external_resource_bytes = reported.external_resource_bytes;
        self.spent.reads_ended = reported.reads_ended;
        self.spent.xml_base_bytes = reported.xml_base_bytes;
        #[cfg(feature = "xslt")]
        {
            self.spent.xslt = reported.xslt;
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "the mutation stage follows the evidence stage in the fixed plan order, so the edge forms no cycle"
)]
fn compile_decryption_plan(
    operation: &mut DecryptionExecution,
    mutation: bool,
) -> Result<DecryptionPlanNodes, XmlEncError> {
    let document = operation.add_node(OperationNodeKind::Document, OperationStage::Parse, None);
    let ciphertext =
        operation.add_node(OperationNodeKind::Ciphertext, OperationStage::Resolve, None);
    operation
        .add_dependency(ciphertext, document)
        .map_err(map_decryption_plan_error)?;
    let key = operation.add_node(
        OperationNodeKind::Key { index: 0 },
        OperationStage::Resolve,
        None,
    );
    operation
        .add_dependency(key, ciphertext)
        .map_err(map_decryption_plan_error)?;
    let crypto = operation.add_node(OperationNodeKind::Crypto, OperationStage::Crypto, None);
    operation
        .add_dependency(crypto, key)
        .map_err(map_decryption_plan_error)?;
    let evidence = operation.add_node(OperationNodeKind::Evidence, OperationStage::Evidence, None);
    operation
        .add_dependency(evidence, crypto)
        .map_err(map_decryption_plan_error)?;
    let mutation = mutation.then(|| {
        let node = operation.add_node(OperationNodeKind::Mutation, OperationStage::Mutation, None);
        operation
            .add_dependency(node, evidence)
            .expect("evidence-to-mutation stage order is fixed");
        node
    });
    operation.compile().map_err(map_decryption_plan_error)?;
    Ok(DecryptionPlanNodes {
        document,
        ciphertext,
        key,
        crypto,
        evidence,
        mutation,
    })
}

struct ProcessedDecryption<T> {
    output: T,
    operation: DecryptionExecution,
    mutation: Option<OperationNodeId>,
}

#[derive(Clone, Copy)]
enum DecryptionInput<'a> {
    Xml {
        source: &'a str,
        node: Option<crate::NodeId>,
    },
    /// An already parsed document whose `EncryptedData` is `node`.
    Document {
        document: &'a crate::XmlDomDocument<'a>,
        node: crate::NodeId,
    },
    /// The small document that stands for one that was read without its tree.
    #[cfg(feature = "xml-backend-xmloxide")]
    Held(&'a HeldDocument<'a>),
    Parsed(&'a EncryptedData),
}

impl<'a> DecryptionInput<'a> {
    fn held(self) -> Option<&'a HeldDocument<'a>> {
        match self {
            #[cfg(feature = "xml-backend-xmloxide")]
            Self::Held(held) => Some(held),
            Self::Xml { .. } | Self::Document { .. } | Self::Parsed(_) => None,
        }
    }
}

/// Decides whether the content that a key yields is the operation's.
trait ContentAcceptance {
    type Output;

    /// Takes content that is in memory.
    fn whole(
        &mut self,
        content: DecryptedContent,
        parse: &XmlParseWorkBudget,
    ) -> Result<Self::Output, XmlEncError>;

    /// Decrypts a ciphertext in the storage to a plaintext there. A failure of
    /// the storage is [`CandidateFailure::AfterDecryption`], as no other key
    /// helps.
    #[cfg(feature = "xml-backend-xmloxide")]
    fn decrypt_stored(
        &mut self,
        _key: &crate::provider::RecoveredContentKey,
        _algorithm: DataEncryptionAlgorithm,
        _parameters: Option<super::ChaChaParametersRef<'_>>,
    ) -> Result<ContentOctets, CandidateFailure> {
        Err(CandidateFailure::AfterDecryption(nothing_stored()))
    }

    /// Takes the content that [`Self::decrypt_stored`] made.
    #[cfg(feature = "xml-backend-xmloxide")]
    fn stored(&mut self) -> Result<Self::Output, XmlEncError> {
        Err(nothing_stored())
    }
}

#[cfg(feature = "xml-backend-xmloxide")]
fn nothing_stored() -> XmlEncError {
    XmlEncError::OperationPlan("the content is not in storage".into())
}

/// Accepts content in memory only.
struct Whole<F>(F);

impl<T, F> ContentAcceptance for Whole<F>
where
    F: FnMut(DecryptedContent, &XmlParseWorkBudget) -> Result<T, XmlEncError>,
{
    type Output = T;

    fn whole(
        &mut self,
        content: DecryptedContent,
        parse: &XmlParseWorkBudget,
    ) -> Result<T, XmlEncError> {
        (self.0)(content, parse)
    }
}

fn cipher_reference_node<'doc, 'input>(
    node: crate::xml::dom::Node<'doc, 'input>,
) -> Result<crate::xml::dom::Node<'doc, 'input>, XmlEncError> {
    node.children()
        .find(|child| child.has_tag_name((XMLENC_NS, "CipherData")))
        .and_then(|child| {
            child
                .children()
                .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
        })
        .ok_or(XmlEncError::MissingRequired("CipherReference"))
}

fn selected_encrypted_node<'doc, 'input>(
    document: &'doc crate::xml::dom::Document<'input>,
    selected: Option<crate::NodeId>,
) -> Result<crate::xml::dom::Node<'doc, 'input>, XmlEncError> {
    match selected {
        Some(selected) => document
            .get_node(selected)
            .filter(crate::xml::dom::Node::is_element)
            .ok_or_else(|| XmlEncError::OperationPlan("selected encrypted node is absent".into())),
        None => Ok(document.root_element()),
    }
}

fn map_decryption_plan_error(error: OperationPlanError) -> XmlEncError {
    XmlEncError::from(error)
}

impl<'a> DecryptContext<'a> {
    /// Create a context with the default decryption policy and `RustCrypto` provider.
    pub fn new(resolver: &'a dyn DecryptionKeyResolver) -> Self {
        Self {
            resolver,
            policy: Arc::new(crate::policy::DecryptionPolicy::default()),
            identity: None,
            provider: crate::provider::default_provider(),
            xml_backend: crate::XmlBackend::default(),
            id_attributes: &[],
            external_resources: None,
            plain_path_reading: crate::xmldsig::PlainPathReading::PercentDecoded,
            default_encryption_method: None,
            caller_transforms: None,
            stylesheet_resources: None,
            reads_ended: crate::xmldsig::ReadsEnded::default(),
            supplied_read_in: None,
        }
    }

    /// Continue an operation whose earlier part (a nested key read run
    /// separately) ended its external reads as `ended`: a refusal there ends
    /// this decryption's reads too, as it would in one call.
    #[must_use]
    pub fn reads_ended(mut self, ended: crate::xmldsig::ReadsEnded) -> Self {
        self.reads_ended = ended;
        self
    }

    /// Continue an operation whose earlier part (a nested key read run
    /// separately) read some of the external resources supplied up front, as
    /// its `reservation` records them: their octets were charged there, so
    /// this decryption does not reserve them again from the total its
    /// stylesheets read within. The reservation records which resources were
    /// read, not how many octets: this decryption counts its reads from zero
    /// against its policy's total, so a continuation is given a policy whose
    /// total is what the earlier part left of the operation's.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::SuppliedReservation;
    /// use xml_sec::xmlenc::{DecryptContext, SymmetricKeyDecryptor};
    ///
    /// let supplied = BTreeMap::from([("urn:key".to_owned(), b"key".to_vec())]);
    /// let reservation = SuppliedReservation::reserving(&supplied);
    /// // The operation's nested key read took urn:key first.
    /// reservation.release("urn:key");
    /// let resolver = SymmetricKeyDecryptor::new(vec![0; 16]);
    /// let _context = DecryptContext::new(&resolver)
    ///     .external_resources(&supplied)
    ///     .supplied_read_in(&reservation);
    /// ```
    #[must_use]
    pub fn supplied_read_in(
        mut self,
        reservation: &'a crate::xmldsig::SuppliedReservation,
    ) -> Self {
        self.supplied_read_in = Some(reservation);
        self
    }

    /// Run the transforms `callers` implements as steps of the operation's
    /// `CipherReference` and key retrieval chains: an algorithm the core does
    /// not implement is resolved against them and admitted by the policy as a
    /// built-in algorithm is.
    #[must_use]
    pub fn caller_transforms(
        mut self,
        callers: &'a dyn crate::xmldsig::caller::CallerTransforms,
    ) -> Self {
        self.caller_transforms = Some(callers);
        self
    }

    /// Let the stylesheets of the operation's `CipherReference` XSLT
    /// transforms read from `source` (`xsl:import`, `xsl:include`,
    /// `document()`), at the external locations the policy's
    /// [`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)
    /// admits, within the operation's external-resource limits.
    #[must_use]
    pub fn stylesheet_resources(
        mut self,
        source: &'a Arc<dyn crate::xmldsig::StylesheetResources>,
    ) -> Self {
        self.stylesheet_resources = Some(source);
        self
    }

    /// The method an `EncryptedData` without `EncryptionMethod` was encrypted
    /// with, known to its recipient (XML Encryption 1.1 section 3.1); the
    /// policy admits it as it admits a named method.
    #[must_use]
    pub fn default_encryption_method(mut self, method: DataEncryptionAlgorithm) -> Self {
        self.default_encryption_method = Some(method);
        self
    }

    /// Replace the complete immutable decryption policy snapshot.
    #[must_use]
    pub fn policy(mut self, policy: crate::policy::DecryptionPolicy) -> Self {
        self.policy = Arc::new(policy);
        self.identity = None;
        self
    }

    /// Enforce a shared immutable policy snapshot without copying it, as an
    /// application that publishes one snapshot to many operations does.
    #[must_use]
    pub fn shared_policy(mut self, policy: Arc<crate::policy::DecryptionPolicy>) -> Self {
        self.policy = policy;
        self.identity = None;
        self
    }

    /// Enforce a published snapshot as is and report its identity.
    pub(crate) fn snapshot(
        mut self,
        policy: &Arc<crate::policy::DecryptionPolicy>,
        identity: Option<&Arc<crate::policy::PolicyIdentity>>,
    ) -> Self {
        self.policy = Arc::clone(policy);
        self.identity = identity.cloned();
        self
    }

    /// Select the cryptographic provider for this decryption operation.
    #[must_use]
    pub fn provider(mut self, provider: &'a dyn crate::provider::CryptoProvider) -> Self {
        self.provider = provider;
        self
    }

    /// Select the compiled XML parser backend for this decryption operation.
    #[must_use]
    pub fn xml_backend(mut self, backend: crate::XmlBackend) -> Self {
        self.xml_backend = backend;
        self
    }

    fn document_parse_settings(&self) -> DocumentParseSettings {
        DocumentParseSettings::from_policy(self.policy.xml, &self.policy.resources)
            .with_backend(self.xml_backend)
    }

    /// Add caller-declared ID attributes for operation start-node lookup.
    #[must_use]
    pub fn id_attributes(mut self, registrations: &'a [crate::IdAttributeRegistration]) -> Self {
        self.id_attributes = registrations;
        self
    }

    /// Supply immutable external ciphertext resources. No implicit I/O occurs.
    #[must_use]
    pub fn external_resources(
        mut self,
        resources: &'a std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Self {
        self.external_resources = Some(resources);
        self
    }

    /// How the reader that supplied the external resources opened a
    /// reference without a scheme, which decides whether the policy's
    /// location check sees escaped separators in it as a UNC path. The
    /// default assumes it percent-decoded them.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::PlainPathReading;
    /// use xml_sec::xmlenc::{DecryptContext, SymmetricKeyDecryptor};
    ///
    /// let key = SymmetricKeyDecryptor::new([0_u8; 16]);
    /// let _context = DecryptContext::new(&key).plain_path_reading(PlainPathReading::AsWritten);
    /// ```
    #[must_use]
    pub fn plain_path_reading(mut self, reading: crate::xmldsig::PlainPathReading) -> Self {
        self.plain_path_reading = reading;
        self
    }

    /// Parse and decrypt a standalone `EncryptedData` XML fragment.
    ///
    /// # Errors
    /// Returns an error for invalid XML or encryption metadata, policy/resource
    /// refusal, unavailable keys, failed authentication, or invalid plaintext.
    pub fn decrypt(&self, xml: &str) -> Result<Audited<DecryptedContent>, XmlEncError> {
        let budgets = DecryptionOperationBudgets::from_policy(&self.policy);
        self.process_decryption_input(
            DecryptionInput::Xml {
                source: xml,
                node: None,
            },
            None,
            false,
            budgets,
            |content, _| Ok(content),
        )
        .map(|processed| self.audited(processed))
    }

    /// Decrypt an already parsed `EncryptedData` value.
    ///
    /// # Errors
    /// Returns an error for invalid encryption metadata, policy/resource refusal,
    /// unavailable keys, provider failure, or failed content authentication.
    pub fn decrypt_data(
        &self,
        encrypted: &EncryptedData,
    ) -> Result<Audited<DecryptedContent>, XmlEncError> {
        self.process_decryption_candidates(
            encrypted,
            None,
            false,
            DecryptionOperationBudgets::from_policy(&self.policy),
            |content, _| Ok(content),
        )
        .map(|processed| self.audited(processed))
    }

    /// Decrypt exactly the `EncryptedData` element `encrypted_data` of
    /// `document`, leaving the document unchanged.
    ///
    /// This is the caller-selected node of libxmlsec1's
    /// `xmlSecEncCtxDecryptToBuffer`: the caller decides what the plaintext
    /// replaces.
    ///
    /// # Errors
    /// Returns an error for an identity of another document or generation, a
    /// node that is no `EncryptedData`, invalid encryption metadata,
    /// policy/resource refusal, unavailable keys, provider failure or failed
    /// content authentication.
    pub fn decrypt_in_document(
        &self,
        document: &XmlDocument,
        encrypted_data: crate::NodeIdentity,
    ) -> Result<Audited<DecryptedContent>, XmlEncError> {
        self.process_in_document(document, encrypted_data)
            .map(|processed| self.audited(processed))
    }

    /// [`Self::decrypt_in_document`] for a caller whose operation goes on
    /// after it within the same allowances, such as replacing the element
    /// with its plaintext or reading a nested key: `spent` is left at what
    /// this decryption spent, counted from zero, of the XML parse work, the
    /// external resources (the octets its reads transferred, and how they
    /// ended, the operation's earlier ending included), and its references'
    /// XSLT work and `xml:base` resolution, whether it succeeded or not, for
    /// the caller to add to what its operation spent before it. The XSLT
    /// work `spent` holds on entry is what the operation's earlier parts
    /// spent: this decryption's stylesheets count on from it kind by kind,
    /// so each kind keeps one total, and it is left out of the report.
    ///
    /// The supplied resources it reads are recorded in
    /// `spent.supplied_reservation`, or, without one, in the reservation
    /// [`Self::supplied_read_in`] handed in. The earlier reads it leaves out
    /// come from both, and are not recorded as its own: a caller that hands
    /// in the operation's reservation through the builder and a fresh one in
    /// `spent` learns which resources this decryption itself read.
    ///
    /// # Errors
    /// As for [`Self::decrypt_in_document`].
    pub fn decrypt_in_document_counting(
        &self,
        document: &XmlDocument,
        encrypted_data: crate::NodeIdentity,
        spent: &mut crate::xmldsig::ChainUsage,
    ) -> Result<Audited<DecryptedContent>, XmlEncError> {
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_mut, reason = "an alloc-only build keeps no reservation")
        )]
        let mut budgets = DecryptionOperationBudgets::from_policy(&self.policy);
        // A handle on the reservation the decryption records its reads in,
        // shared, not copied: the report's, or else the one the builder
        // handed in.
        #[cfg(feature = "std")]
        {
            budgets.continues = Some(match self.supplied_read_in {
                Some(read_in) if spent.supplied_reservation.shared.is_none() => read_in.clone(),
                _ => spent.supplied_reservation.clone(),
            });
        }
        // The XSLT work the earlier parts spent, which this part's
        // stylesheets count on from and the report leaves out.
        #[cfg(feature = "xslt")]
        {
            budgets.xslt_before = spent.xslt;
        }
        // A refusal before anything is read still reports how the operation's
        // reads had ended.
        budgets.spent.set(DecryptionSpent {
            reads_ended: self.reads_ended,
            ..DecryptionSpent::default()
        });
        // Reported however the decryption ends, a panic of a caller's source
        // unwinding through it included.
        let reporting = ReportSpentOnDrop {
            report: alloc::rc::Rc::clone(&budgets.spent),
            spent,
        };
        let processed = self.process_in_document_within(document, encrypted_data, budgets);
        drop(reporting);
        processed.map(|processed| self.audited(processed))
    }

    /// The decryption of [`Self::decrypt_in_document`], before its audit.
    fn process_in_document(
        &self,
        document: &XmlDocument,
        encrypted_data: crate::NodeIdentity,
    ) -> Result<ProcessedDecryption<DecryptedContent>, XmlEncError> {
        let budgets = DecryptionOperationBudgets::from_policy(&self.policy);
        self.process_in_document_within(document, encrypted_data, budgets)
    }

    /// [`Self::process_in_document`] within `budgets`.
    fn process_in_document_within(
        &self,
        document: &XmlDocument,
        encrypted_data: crate::NodeIdentity,
        budgets: DecryptionOperationBudgets,
    ) -> Result<ProcessedDecryption<DecryptedContent>, XmlEncError> {
        self.policy.resources.validate()?;
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        let document_binding = Some((document.identity(), document.generation()));
        document.with_view(|view| {
            let node = view.resolve_node(encrypted_data)?;
            if !node.has_tag_name((XMLENC_NS, "EncryptedData")) {
                return Err(XmlEncError::EncryptedDataNotFound);
            }
            self.process_decryption_input(
                DecryptionInput::Document {
                    document: view.document(),
                    node: node.id(),
                },
                document_binding,
                false,
                budgets,
                |content, _| Ok(content),
            )
        })
    }

    /// A finished operation's output with its audit.
    fn audited<T>(&self, processed: ProcessedDecryption<T>) -> Audited<T> {
        Audited::new(
            processed.output,
            processed.operation.audit(self.identity.as_ref()),
        )
    }

    fn process_decryption_candidates<T>(
        &self,
        encrypted: &EncryptedData,
        document_binding: Option<(crate::DocumentIdentity, u64)>,
        mutates_document: bool,
        budgets: DecryptionOperationBudgets,
        accept: impl FnMut(DecryptedContent, &XmlParseWorkBudget) -> Result<T, XmlEncError>,
    ) -> Result<ProcessedDecryption<T>, XmlEncError> {
        self.process_decryption_input(
            DecryptionInput::Parsed(encrypted),
            document_binding,
            mutates_document,
            budgets,
            accept,
        )
    }

    #[expect(
        clippy::expect_used,
        reason = "XML and document inputs were parsed into the source document before metadata is read"
    )]
    fn parse_decryption_metadata<'input>(
        &self,
        input: DecryptionInput<'input>,
        source_document: Option<(&crate::XmlDomDocument<'_>, Option<crate::NodeId>)>,
        reference_context: &super::CipherReferenceContext<'_>,
        operation: &DecryptionExecution,
    ) -> Result<(Cow<'input, EncryptedData>, Vec<Option<crate::NodeId>>), XmlEncError> {
        if let DecryptionInput::Parsed(encrypted) = input {
            return Ok((Cow::Borrowed(encrypted), Vec::new()));
        }
        let (document, node) = source_document.expect("XML input parsed once");
        let selected = selected_encrypted_node(document, node)?;
        let (encrypted, origins) = super::parse::parse_encrypted_data_node_with_origins(
            selected,
            super::parse::ParsingPolicy::from(&**operation.policy())
                .with_default_method(self.default_encryption_method),
            false,
            self.id_attributes,
            self.provider,
            Some(reference_context),
            Some(&operation.budgets().xml_parse),
        )?;
        Ok((Cow::Owned(encrypted), origins))
    }

    fn validate_decryption_metadata(
        &self,
        encrypted: &EncryptedData,
        policy: &crate::policy::DecryptionPolicy,
    ) -> Result<DataEncryptionAlgorithm, XmlEncError> {
        validate_encrypted_data_metadata(encrypted, policy)?;
        encrypted.encryption_method.validate_structure()?;
        validate_recipient_count(
            encrypted.encrypted_keys.len(),
            policy.resources.max_encryption_recipients,
        )?;
        let algorithm = DataEncryptionAlgorithm::from_uri(&encrypted.encryption_method.algorithm)?;
        crate::policy::check_content_algorithm(
            policy.data_algorithms.as_ref(),
            algorithm,
            "decryption",
        )?;
        self.provider
            .require_capability(crate::provider::ProviderCapability::Decrypt(algorithm))?;
        validate_typed_cipher_values(
            encrypted,
            algorithm,
            policy.resources.max_resident_plaintext_bytes(),
            policy.resources.max_xml_document_bytes,
        )?;
        if matches!(
            algorithm,
            DataEncryptionAlgorithm::ChaCha20 | DataEncryptionAlgorithm::ChaCha20Poly1305
        ) && encrypted
            .encryption_method
            .chacha
            .as_ref()
            .and_then(|parameters| parameters.nonce)
            .is_none()
        {
            return Err(XmlEncError::MissingRequired("ChaCha Nonce"));
        }
        Ok(algorithm)
    }

    /// Decrypt with `candidates` and, when sources were withheld beside them,
    /// with the keys of those once the content failed. A key the lists allow
    /// may be the substitute of an implicitly rejected recovery for another
    /// party, and only the content work tells. Unauthenticated content does
    /// not, so there a second key would be taken on chance.
    fn decrypt_candidates<A: ContentAcceptance>(
        &self,
        search: &ContentKeySearch<'_, '_>,
        candidates: ContentKeyCandidates,
        ciphertext: &ContentOctets,
        accept: &mut A,
    ) -> Result<A::Output, XmlEncError> {
        let algorithm = search.algorithm;
        let mut attempt = |keys| {
            self.decrypt_prepared_candidates(
                keys,
                algorithm,
                search.encrypted,
                ciphertext,
                search.operation,
                accept,
            )
        };
        let listed_failure = match attempt(candidates.keys) {
            // Whether a listed key failed to authenticate the content or its
            // provider refused to run it, it did not decrypt. Ciphertext too
            // short for the algorithm fails so under every key.
            Err(CandidateFailure::NotDecrypted(error))
                if candidates.withheld
                    && algorithm.is_authenticated()
                    && !matches!(error, XmlEncError::DataTooShort { .. }) =>
            {
                error
            }
            decided => return decided.map_err(CandidateFailure::into_error),
        };
        let keys = resolve_withheld_candidates(search)?;
        let Ok(keys) = compatible_decryption_key_candidates(algorithm, keys) else {
            return Err(listed_failure);
        };
        validate_decryption_key_candidates(algorithm, keys.len())?;
        attempt(keys).map_err(|failure| match failure {
            // No withheld key decrypted either: the failure to report stays
            // that of the key the lists allow.
            CandidateFailure::NotDecrypted(_) => listed_failure,
            CandidateFailure::AfterDecryption(error) => error,
        })
    }

    /// Decrypt with the first of `keys` whose content is accepted. When none
    /// is, a failure of content a key did decrypt is reported over that of a
    /// key that did not, and content that failed to authenticate over a key
    /// that could not run, so what follows does not depend on their order.
    fn decrypt_prepared_candidates<A: ContentAcceptance>(
        &self,
        keys: Vec<crate::provider::RecoveredContentKey>,
        algorithm: DataEncryptionAlgorithm,
        encrypted: &EncryptedData,
        ciphertext: &ContentOctets,
        operation: &DecryptionExecution,
        accept: &mut A,
    ) -> Result<A::Output, CandidateFailure> {
        let parameters = encrypted
            .encryption_method
            .chacha
            .as_ref()
            .map(super::ChaChaParameters::borrowed);
        let mut last_failure = CandidateFailure::NotDecrypted(XmlEncError::KeyNotFound);
        for key in keys {
            // No other key is tried once the operation may do no more work.
            operation
                .budgets()
                .work
                .charge(ciphertext.len())
                .map_err(|error| CandidateFailure::AfterDecryption(error.into()))?;
            // An RSAES-PKCS1-v1_5 key may be the substitute of a rejected
            // padding; the content work alone decides, as for any key, so
            // no outcome depends on the padding (XML Encryption 1.1
            // section 6.1.2; draft-irtf-cfrg-rsa-guidance-10 section 7.3).
            // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-bleichenbacher-attack
            let decrypted = validate_content_key_len(algorithm, key.key_len())
                .map_err(CandidateFailure::NotDecrypted)
                .and_then(|()| match ciphertext {
                    ContentOctets::Held(ciphertext) => key
                        .decrypt(self.provider, algorithm, ciphertext, parameters)
                        .map(ContentOctets::Held)
                        .map_err(|error| {
                            let error =
                                map_data_decryption_error(algorithm, ciphertext.len(), error);
                            CandidateFailure::NotDecrypted(error)
                        }),
                    #[cfg(feature = "xml-backend-xmloxide")]
                    ContentOctets::Stored(_) => accept.decrypt_stored(&key, algorithm, parameters),
                });
            let plaintext = match decrypted {
                Ok(plaintext) => plaintext,
                Err(stopped @ CandidateFailure::AfterDecryption(_)) => return Err(stopped),
                Err(CandidateFailure::NotDecrypted(error)) => {
                    if let CandidateFailure::NotDecrypted(last) = &mut last_failure
                        && !matches!(last, XmlEncError::AeadAuthenticationFailed)
                    {
                        *last = error;
                    }
                    continue;
                }
            };
            let accepted = (|| {
                validate_provider_plaintext_len(algorithm, ciphertext.len(), plaintext.len())?;
                validate_plaintext_len(
                    plaintext.len(),
                    plaintext.max_plaintext(&operation.policy().resources),
                )?;
                match plaintext {
                    ContentOctets::Held(plaintext) => {
                        let content = match encrypted.encrypted_type.as_ref() {
                            Some(EncryptedDataType::Element | EncryptedDataType::Content) => {
                                DecryptedContent::Xml(String::from_utf8(plaintext)?)
                            }
                            Some(EncryptedDataType::Other(_)) | None => {
                                DecryptedContent::Bytes(plaintext)
                            }
                        };
                        accept.whole(content, &operation.budgets().xml_parse)
                    }
                    #[cfg(feature = "xml-backend-xmloxide")]
                    ContentOctets::Stored(_) => accept.stored(),
                }
            })();
            match accepted {
                Ok(output) => return Ok(output),
                // The store failed, not the content: no key can change that.
                Err(error @ (XmlEncError::Storage(_) | XmlEncError::StorageChanged)) => {
                    return Err(CandidateFailure::AfterDecryption(error));
                }
                Err(error) => last_failure = CandidateFailure::AfterDecryption(error),
            }
        }
        Err(last_failure)
    }

    /// Parse an XML decryption input under the operation's XML input policy.
    fn parse_source_document<'s>(
        &self,
        input: DecryptionInput<'s>,
        parse: &XmlParseWorkBudget,
    ) -> Result<Option<(crate::XmlDomDocument<'s>, Option<crate::NodeId>)>, XmlEncError> {
        let DecryptionInput::Xml { source, node } = input else {
            return Ok(None);
        };
        let settings = self.document_parse_settings();
        let document =
            crate::document::parse_borrowed_with_settings_and_budget(source, settings, Some(parse))
                .map_err(|error| map_document_error(error, settings))?;
        Ok(Some((document, node)))
    }

    /// The processor of the operation's `CipherReference`s, run under
    /// `policy` through `gate`.
    fn cipher_references<'r>(
        &'r self,
        operation: &'r DecryptionExecution,
        gate: &'r dyn super::cipher_reference::ReferenceOperationGate,
        recipients: Recipients,
        held: Option<&'r HeldDocument<'r>>,
    ) -> Result<super::CipherReferenceContext<'r>, XmlEncError> {
        #[cfg(feature = "std")]
        let continues = operation.budgets().continues.as_ref();
        #[cfg(not(feature = "std"))]
        let continues = None;
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_mut, reason = "an alloc-only build keeps no reservation")
        )]
        let mut references = super::CipherReferenceContext::new(
            operation.policy(),
            self.external_resources,
            self.xml_backend,
            self.id_attributes,
        )?
        .holding(held, &operation.budgets().work)
        .plain_path_reading(self.plain_path_reading)
        .with_operation(gate)
        .declining_recipients(recipients == Recipients::Skipped)
        .with_callers(self.caller_transforms)
        .with_stylesheet_resources(self.stylesheet_resources)
        .with_reads_ended(self.reads_ended);
        // The supplied resources are reserved only where stylesheets may
        // read beside them; the map is otherwise looked up resource by
        // resource and no key is copied.
        #[cfg(feature = "xslt")]
        if self.stylesheet_resources.is_some()
            && operation.policy().uris.stylesheet_resources != crate::xmldsig::UriTypeSet::NONE
        {
            references = references.reserving_supplied();
        }
        // A counted decryption hands what it read on to the operation it
        // continues, so it records each read.
        #[cfg(feature = "std")]
        if continues.is_some() {
            references = references.recording_reads();
        }
        // The earlier reads are taken on from the reservation the decryption
        // settles its own reads in and from the one the builder handed in,
        // which a caller sets apart when it asks after this call's reads.
        let references = references
            .with_supplied_read_in(continues)
            .with_supplied_read_in(self.supplied_read_in);
        // The stylesheets count on from what the earlier parts spent.
        #[cfg(feature = "xslt")]
        references.resume_xslt(&operation.budgets().xslt_before)?;
        Ok(references)
    }

    fn process_decryption_input<T>(
        &self,
        input: DecryptionInput<'_>,
        document_binding: Option<(crate::DocumentIdentity, u64)>,
        mutates_document: bool,
        budgets: DecryptionOperationBudgets,
        accept: impl FnMut(DecryptedContent, &XmlParseWorkBudget) -> Result<T, XmlEncError>,
    ) -> Result<ProcessedDecryption<T>, XmlEncError> {
        self.process_accepting(
            input,
            document_binding,
            mutates_document,
            budgets,
            Whole(accept),
        )
    }

    #[expect(
        clippy::expect_used,
        reason = "a source document binds the reference context, so an XML source has one"
    )]
    fn process_accepting<A: ContentAcceptance>(
        &self,
        input: DecryptionInput<'_>,
        document_binding: Option<(crate::DocumentIdentity, u64)>,
        mutates_document: bool,
        budgets: DecryptionOperationBudgets,
        mut accept: A,
    ) -> Result<ProcessedDecryption<A::Output>, XmlEncError> {
        let mut operation =
            OperationExecutionContext::new(self.policy.clone(), budgets, document_binding);
        operation.policy().resources.validate()?;
        let plan_nodes = compile_decryption_plan(&mut operation, mutates_document)?;
        let parsed_source = operation.run(plan_nodes.document, || {
            self.parse_source_document(input, &operation.budgets().xml_parse)
        })?;
        let source_document = source_document_view(input, parsed_source.as_ref());
        let reference_gate = DecryptionReferenceGate {
            operation: &operation,
            document: plan_nodes.document,
            ciphertext: plan_nodes.ciphertext,
        };
        let recipients = Recipients::of_resolver(self.resolver);
        let reference_context =
            self.cipher_references(&operation, &reference_gate, recipients, input.held())?;
        // Recorded even when a caller's source panics through the decryption.
        let recording = RecordSpentOnDrop(&operation, &reference_context);
        let output = (|| {
            let parsed = operation.run(plan_nodes.ciphertext, || {
                // The graph gates parser work as well as cryptographic callbacks.
                // Typed inputs stay borrowed; XML inputs consume the same operation
                // parse allowance used later for plaintext and controlled mutation.
                let (mut encrypted, origins) = self.parse_decryption_metadata(
                    input,
                    source_document,
                    &reference_context,
                    &operation,
                )?;
                let algorithm =
                    self.validate_decryption_metadata(&encrypted, operation.policy())?;
                record_decryption_method(&operation, algorithm);
                let bound_references =
                    source_document.map(|(document, _)| reference_context.bind_document(document));
                let ciphertext = content_ciphertext(
                    &encrypted,
                    input,
                    source_document.zip(bound_references.as_ref()),
                    &operation.budgets().xml_parse,
                )?;
                #[cfg(feature = "xml-backend-xmloxide")]
                if let ContentOctets::Stored(_) = &ciphertext {
                    streamed::require_incremental_decryption(self.provider, algorithm)?;
                }
                if let (Some((document, _)), Recipients::Consulted) = (source_document, recipients)
                {
                    resolve_key_cipher_references(
                        &mut encrypted.to_mut().encrypted_keys,
                        document,
                        &origins,
                        bound_references
                            .as_ref()
                            .expect("XML source has a bound reference context"),
                        &operation.budgets().xml_parse,
                    )?;
                }
                validate_before_key_resolution(
                    &encrypted,
                    algorithm,
                    &ciphertext,
                    operation.policy(),
                )?;
                release_parsed_cipher_value(&mut encrypted);
                Ok::<_, XmlEncError>((encrypted, algorithm, ciphertext, origins, bound_references))
            });
            let (encrypted, algorithm, ciphertext, origins, bound_references) = parsed?;
            let (search, candidates) = operation.run(plan_nodes.key, || {
                let search = ContentKeySearch {
                    provider: self.provider,
                    algorithm,
                    encrypted: &encrypted,
                    recipients: recipients.of(&encrypted),
                    resolver: self.resolver,
                    operation: &operation,
                    document: key_source_document(
                        source_document,
                        bound_references.as_ref(),
                        &origins,
                    )?,
                };
                let candidates = resolve_content_key_candidates(&search)?;
                Ok::<_, XmlEncError>((search, candidates))
            })?;
            let candidates = candidates.usable_for(algorithm)?;
            let output = operation.run(plan_nodes.crypto, || {
                self.decrypt_candidates(&search, candidates, &ciphertext, &mut accept)
            })?;
            operation.run(plan_nodes.evidence, || Ok::<_, XmlEncError>(output))
        })();
        drop(recording);
        Ok(ProcessedDecryption {
            output: output?,
            operation,
            mutation: plan_nodes.mutation,
        })
    }

    /// Decrypt and replace one selected `EncryptedData` in a caller-owned document.
    ///
    /// # Errors
    /// Returns an error for invalid or ambiguous selection, failed decryption,
    /// rejected plaintext XML, policy/resource refusal, or failed replacement.
    pub fn decrypt_document(
        &self,
        xml: &str,
        encrypted_data_id: Option<&str>,
    ) -> Result<Audited<String>, XmlEncError> {
        decrypt_document_with_context(
            xml,
            DocumentEncryptedDataSelector::EncryptedDataId(encrypted_data_id),
            self,
        )
    }

    /// Decrypt and replace one selected `EncryptedData` in an owned document,
    /// and return what the decryption policy decided.
    ///
    /// # Errors
    /// Returns an error for invalid selection or document policy, failed
    /// decryption, rejected plaintext XML, or failed controlled replacement.
    pub fn decrypt_owned_document(
        &self,
        document: &mut XmlDocument,
        encrypted_data_id: Option<&str>,
    ) -> Result<PolicyAudit, XmlEncError> {
        let budgets = DecryptionOperationBudgets::from_policy(&self.policy);
        decrypt_owned_document_with_context(
            document,
            DocumentEncryptedDataSelector::EncryptedDataId(encrypted_data_id),
            self,
            budgets,
        )
    }

    /// Decrypt and replace the sole `EncryptedData` below an operation start
    /// node selected by ID.
    ///
    /// # Errors
    /// Returns an error for missing or ambiguous targets, failed decryption,
    /// invalid plaintext XML, policy/resource refusal, or failed replacement.
    pub fn decrypt_document_from_start_node(
        &self,
        xml: &str,
        start_node_id: Option<&str>,
    ) -> Result<Audited<String>, XmlEncError> {
        decrypt_document_with_context(
            xml,
            DocumentEncryptedDataSelector::UniqueBelowStartNode(start_node_id),
            self,
        )
    }

    /// Decrypt and replace the first `EncryptedData` below an operation start
    /// node selected by ID, leaving later encrypted descendants untouched.
    ///
    /// # Errors
    /// Returns an error for missing targets, failed decryption, invalid plaintext
    /// XML, policy/resource refusal, or failed controlled replacement.
    pub fn decrypt_first_document_from_start_node(
        &self,
        xml: &str,
        start_node_id: Option<&str>,
    ) -> Result<Audited<String>, XmlEncError> {
        decrypt_document_with_context(
            xml,
            DocumentEncryptedDataSelector::FirstBelowStartNode(start_node_id),
            self,
        )
    }
}

/// Resolver for direct, pre-shared content keys. Clones, the keys it offers
/// and a caller that handed it a [shared key](Self::shared) hold one key
/// object, wiped when its last holder releases it.
#[derive(Clone)]
pub struct SymmetricKeyDecryptor {
    key: Arc<zeroize::Zeroizing<Vec<u8>>>,
    kind: crate::key_manager::SymmetricKeyKind,
}

impl zeroize::Zeroize for SymmetricKeyDecryptor {
    /// Wipes the key, or releases it when another holder still uses it.
    fn zeroize(&mut self) {
        match Arc::get_mut(&mut self.key) {
            Some(key) => key.zeroize(),
            None => self.key = Arc::default(),
        }
    }
}

// The key object wipes itself when its last holder drops it.
impl zeroize::ZeroizeOnDrop for SymmetricKeyDecryptor {}

impl fmt::Debug for SymmetricKeyDecryptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SymmetricKeyDecryptor")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SymmetricKeyDecryptor {
    /// Create a direct AES-key resolver. Key length never selects another family.
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self::with_kind(key, crate::key_manager::SymmetricKeyKind::Aes)
    }

    /// Bind a pre-shared key to its trusted family before reading an algorithm
    /// from the document. `XMLEnc` 1.1 §6.1.3 recommends key separation:
    /// <https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-backwards-compatibility-attacks>
    pub fn with_kind(key: impl Into<Vec<u8>>, kind: crate::key_manager::SymmetricKeyKind) -> Self {
        Self::shared(Arc::new(zeroize::Zeroizing::new(key.into())), kind)
    }

    /// Offer the key object `key` of the trusted family `kind`: decryption
    /// uses the caller's own object, not a copy of it.
    #[must_use]
    pub fn shared(
        key: Arc<zeroize::Zeroizing<Vec<u8>>>,
        kind: crate::key_manager::SymmetricKeyKind,
    ) -> Self {
        Self { key, kind }
    }

    /// Whether the key's family and width are those of `algorithm`.
    fn check(&self, algorithm: DataEncryptionAlgorithm) -> Result<(), XmlEncError> {
        if self.kind != algorithm.key_kind() {
            return Err(XmlEncError::KeyNotFound);
        }
        validate_key_len(algorithm, &self.key)
    }
}

impl DecryptionKeyResolver for SymmetricKeyDecryptor {
    fn consults_encrypted_keys(&self) -> bool {
        false
    }

    fn resolve_content_keys_with_policy(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        if encrypted_key.is_some() {
            return Err(XmlEncError::KeyNotFound);
        }
        budget.consume(1)?;
        self.check(algorithm)?;
        Ok(vec![crate::provider::RecoveredContentKey::shared(
            Arc::clone(&self.key),
        )])
    }

    fn resolve_key(
        &self,
        _provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.check(algorithm)?;
        Ok(self.key.to_vec())
    }
}

/// Resolver backed by an RSA private key for OAEP-wrapped session keys.
#[derive(Clone)]
pub struct PrivateKeyDecryptor {
    key: Arc<dyn crate::provider::KeyRecoveryKey>,
}

/// Resolver backed by a pre-shared, algorithm-family-bound key-encryption key.
/// Owned material is zeroized on drop; borrowed material remains caller-owned.
#[derive(Clone)]
pub struct KekDecryptor<'a> {
    kek: std::borrow::Cow<'a, [u8]>,
    kind: crate::key_manager::SymmetricKeyKind,
}

impl zeroize::Zeroize for KekDecryptor<'_> {
    fn zeroize(&mut self) {
        // Do not use Cow::to_mut: wiping must neither copy nor modify a borrow.
        if let std::borrow::Cow::Owned(kek) = &mut self.kek {
            kek.zeroize();
        }
    }
}

impl zeroize::ZeroizeOnDrop for KekDecryptor<'_> {}

impl Drop for KekDecryptor<'_> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl fmt::Debug for KekDecryptor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KekDecryptor")
            .field("kek", &"[REDACTED]")
            .field("kind", &self.kind)
            .finish()
    }
}

impl KekDecryptor<'static> {
    /// Create a resolver for RFC 3394 AES key-wrap `EncryptedKey` elements.
    pub fn new(kek: impl Into<Vec<u8>>) -> Self {
        Self::with_kind(kek, crate::key_manager::SymmetricKeyKind::Aes)
    }

    /// Bind owned key material to its trusted family, independently of input XML.
    pub fn with_kind(kek: impl Into<Vec<u8>>, kind: crate::key_manager::SymmetricKeyKind) -> Self {
        Self {
            kek: std::borrow::Cow::Owned(kek.into()),
            kind,
        }
    }
}

impl<'a> KekDecryptor<'a> {
    /// Borrow a KEK for operation-scoped recovery without copying secret material.
    #[must_use]
    pub fn borrowed(kek: &'a [u8]) -> Self {
        Self::borrowed_with_kind(kek, crate::key_manager::SymmetricKeyKind::Aes)
    }

    /// Borrow key material while retaining its caller-declared algorithm family.
    #[must_use]
    pub fn borrowed_with_kind(kek: &'a [u8], kind: crate::key_manager::SymmetricKeyKind) -> Self {
        Self {
            kek: std::borrow::Cow::Borrowed(kek),
            kind,
        }
    }
}

impl DecryptionKeyResolver for KekDecryptor<'_> {
    fn resolve_key_encryption_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: KeyWrapAlgorithm,
        source: KeyEncryptionKeySource<'_>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        match source {
            KeyEncryptionKeySource::Direct => {
                if self.kind != algorithm.key_kind() || self.kek.len() != algorithm.key_len() {
                    return Err(XmlEncError::KeyNotFound);
                }
                budget.consume(1)?;
                Ok(vec![crate::provider::RecoveredContentKey::confirmed(
                    self.kek.to_vec(),
                )])
            }
            KeyEncryptionKeySource::Encrypted(key) => {
                validate_encrypted_key_policy(key, policy)?;
                budget.consume(2)?;
                Ok(vec![crate::provider::RecoveredContentKey::confirmed(
                    self.unwrap(provider, algorithm.key_len(), key)?,
                )])
            }
            _ => Err(XmlEncError::KeyNotFound),
        }
    }
    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
        validate_encrypted_key_policy(encrypted_key, policy)?;
        budget.consume(1)?;
        Ok(vec![crate::provider::RecoveredContentKey::confirmed(
            self.resolve_key(provider, algorithm, Some(encrypted_key))?,
        )])
    }

    fn resolve_key_candidates_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<Vec<u8>>, XmlEncError> {
        self.resolve_content_keys_with_policy(provider, algorithm, encrypted_key, policy, budget)?
            .into_iter()
            .map(|key| key.into_key().map_err(XmlEncError::from))
            .collect()
    }

    fn resolve_key(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
        let key = self.unwrap(provider, algorithm.key_len(), encrypted_key)?;
        validate_key_len(algorithm, &key)?;
        Ok(key)
    }
}

impl KekDecryptor<'_> {
    fn unwrap(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        output_len: usize,
        encrypted_key: &EncryptedKey,
    ) -> Result<Vec<u8>, XmlEncError> {
        encrypted_key.encryption_method.validate_structure()?;
        let wrap_algorithm =
            KeyWrapAlgorithm::from_uri(&encrypted_key.encryption_method.algorithm)?;
        // XMLEnc 1.1 section 6.1.3 recommends key separation between algorithms:
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-backwards-compatibility-attacks
        // Equal AES-192 and TripleDES widths do not establish key identity.
        if self.kind != wrap_algorithm.key_kind() {
            return Err(XmlEncError::KeyNotFound);
        }
        let wrapped = encrypted_key.cipher_data.octets()?;
        let expected_kek_len = wrap_algorithm.key_len();
        if self.kek.len() != expected_kek_len {
            return Err(XmlEncError::InvalidKekSize {
                algorithm: wrap_algorithm,
                expected: expected_kek_len,
                actual: self.kek.len(),
            });
        }
        let expected_wrapped_len = wrap_algorithm
            .wrapped_len(output_len)
            .ok_or_else(|| XmlEncError::UnsupportedAlgorithm(wrap_algorithm.uri().into()))?;
        if wrapped.len() != expected_wrapped_len {
            return Err(XmlEncError::InvalidWrappedKeyLength {
                expected: expected_wrapped_len,
                actual: wrapped.len(),
            });
        }
        provider.require_capability(crate::provider::ProviderCapability::KeyUnwrap(
            wrap_algorithm,
        ))?;
        let key = provider
            .unwrap_key(wrap_algorithm, &self.kek, &wrapped)
            .map_err(|error| match error {
                crate::provider::ProviderError::InvalidKeySize { expected, actual } => {
                    XmlEncError::InvalidKekSize {
                        algorithm: wrap_algorithm,
                        expected,
                        actual,
                    }
                }
                crate::provider::ProviderError::AuthenticationFailed
                | crate::provider::ProviderError::InvalidInput(
                    crate::provider::ProviderInputError::AesKeyWrapFraming,
                ) => XmlEncError::KeyWrapIntegrity,
                error => XmlEncError::Provider(error),
            })?;
        if key.len() != output_len {
            return Err(XmlEncError::InvalidWrappedKeyLength {
                expected: output_len,
                actual: key.len(),
            });
        }
        Ok(key)
    }
}

impl PrivateKeyDecryptor {
    /// Create a resolver from an already-parsed RSA private key.
    #[must_use]
    pub fn new(key: RsaPrivateKey) -> Self {
        Self::provider_key(Arc::new(crate::provider::RustCryptoRsaPrivateKey::new(key)))
    }

    /// Create a resolver from an opaque provider-owned recovery key.
    pub fn provider_key(key: Arc<dyn crate::provider::KeyRecoveryKey>) -> Self {
        Self { key }
    }
}

impl DecryptionKeyResolver for PrivateKeyDecryptor {
    fn resolve_key_encryption_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: KeyWrapAlgorithm,
        source: KeyEncryptionKeySource<'_>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        let KeyEncryptionKeySource::Encrypted(key) = source else {
            return Err(XmlEncError::KeyNotFound);
        };
        validate_encrypted_key_policy(key, policy)?;
        let width = validate_key_recovery_key(self.key.as_ref(), policy)?;
        let ciphertext = key.cipher_data.octets()?;
        if width != self.key.ciphertext_len() || ciphertext.len() != width {
            return Err(XmlEncError::InvalidWrappedKeyLength {
                expected: width,
                actual: ciphertext.len(),
            });
        }
        let transport = KeyTransportAlgorithm::from_uri(&key.encryption_method.algorithm)?;
        budget.consume(2)?;
        #[cfg(feature = "legacy-algorithms")]
        if transport == KeyTransportAlgorithm::RsaPkcs1v15 {
            provider.require_capability(crate::provider::ProviderCapability::Pkcs1v15Recovery)?;
            // A decryption keeps no account; the recipient and key-candidate
            // counts of its policy bound the recoveries.
            return Ok(vec![provider.recover_pkcs1v15(
                self.key.as_ref(),
                &ciphertext,
                algorithm.key_len(),
                &crate::provider::unaccounted_execution(),
            )?]);
        }
        let method = &key.encryption_method;
        let parameters = RsaOaepParameters {
            algorithm: transport,
            digest: parse_oaep_digest(method.oaep_digest.as_deref())?,
            mgf_digest: parse_oaep_mgf_digest(method.mgf_algorithm.as_deref())?,
            label: method.oaep_params.clone().unwrap_or_default(),
        };
        provider.require_capability(crate::provider::ProviderCapability::KeyRecovery(
            &parameters,
        ))?;
        let key = zeroize::Zeroizing::new(provider.recover_key(
            self.key.as_ref(),
            &parameters,
            &ciphertext,
        )?);
        if key.len() != algorithm.key_len() {
            return Err(XmlEncError::InvalidKekSize {
                algorithm,
                expected: algorithm.key_len(),
                actual: key.len(),
            });
        }
        let mut key = key;
        Ok(vec![crate::provider::RecoveredContentKey::confirmed(
            core::mem::take(&mut *key),
        )])
    }
    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        policy.validate()?;
        budget.consume(1)?;
        self.resolve_key_with_policy(provider, algorithm, encrypted_key, policy)
            .map(|key| vec![key])
    }
    fn resolve_key_candidates_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<Vec<u8>>, XmlEncError> {
        policy.validate()?;
        budget.consume(1)?;
        self.resolve_key_with_policy(provider, algorithm, encrypted_key, policy)
            .and_then(|key| key.into_key().map_err(XmlEncError::Provider))
            .map(|key| vec![key])
    }

    fn resolve_key(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.resolve_key_with_policy(
            provider,
            algorithm,
            encrypted_key,
            &crate::policy::DecryptionPolicy::default(),
        )
        .and_then(|key| key.into_key().map_err(XmlEncError::Provider))
    }
}

impl PrivateKeyDecryptor {
    /// Recover one session key using the exact operation policy. This avoids
    /// a temporary candidate collection when composing ordered RSA key rings.
    ///
    /// # Errors
    /// Returns an error for invalid policy or recipient metadata, rejected RSA
    /// parameters, invalid ciphertext width, or provider recovery failure.
    pub fn resolve_key_with_policy(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&EncryptedKey>,
        policy: &crate::policy::DecryptionPolicy,
    ) -> Result<crate::provider::RecoveredContentKey, XmlEncError> {
        policy.validate()?;
        let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
        validate_encrypted_key_policy(encrypted_key, policy)?;
        let width = validate_key_recovery_key(self.key.as_ref(), policy)?;
        if width != self.key.ciphertext_len() {
            return Err(crate::policy::PolicyViolation::InvalidKeyMaterial {
                operation: "decryption",
                key_type: "RSA",
                reason: "ciphertext width disagrees with modulus",
            }
            .into());
        }
        encrypted_key.encryption_method.validate_structure()?;
        let wrapped = encrypted_key.cipher_data.octets()?;
        let label = encrypted_key
            .encryption_method
            .oaep_params
            .clone()
            .unwrap_or_default();
        let transport =
            KeyTransportAlgorithm::from_uri(&encrypted_key.encryption_method.algorithm)?;
        let key = match transport {
            #[cfg(feature = "legacy-algorithms")]
            KeyTransportAlgorithm::RsaPkcs1v15 => {
                if wrapped.len() != self.key.ciphertext_len() {
                    return Err(XmlEncError::InvalidWrappedKeyLength {
                        expected: self.key.ciphertext_len(),
                        actual: wrapped.len(),
                    });
                }
                provider
                    .require_capability(crate::provider::ProviderCapability::Pkcs1v15Recovery)?;
                // Recovery conceals padding/range rejection with a deterministic
                // substitute; only operational provider failures propagate
                // here. The RFC padding-error rule is RFC 8017 §7.2.2's note:
                // https://www.rfc-editor.org/rfc/rfc8017#section-7.2.2.
                // A decryption keeps no account; its policy bounds recoveries.
                provider
                    .recover_pkcs1v15(
                        self.key.as_ref(),
                        &wrapped,
                        algorithm.key_len(),
                        &crate::provider::unaccounted_execution(),
                    )
                    .map_err(XmlEncError::Provider)
            }
            KeyTransportAlgorithm::RsaOaepMgf1p => self.decrypt_oaep_mgf1p(
                provider,
                encrypted_key.encryption_method.oaep_digest.as_deref(),
                encrypted_key.encryption_method.mgf_algorithm.as_deref(),
                label,
                &wrapped,
                algorithm,
            ),
            KeyTransportAlgorithm::RsaOaep11 => self.decrypt_oaep11(
                provider,
                encrypted_key.encryption_method.oaep_digest.as_deref(),
                encrypted_key.encryption_method.mgf_algorithm.as_deref(),
                label,
                &wrapped,
                algorithm,
            ),
        }?;
        validate_content_key_len(algorithm, key.key_len())?;
        Ok(key)
    }
}

impl PrivateKeyDecryptor {
    fn decrypt_oaep_mgf1p(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        digest: Option<&str>,
        mgf: Option<&str>,
        label: Vec<u8>,
        wrapped: &[u8],
        algorithm: DataEncryptionAlgorithm,
    ) -> Result<crate::provider::RecoveredContentKey, XmlEncError> {
        let parameters = RsaOaepParameters {
            algorithm: KeyTransportAlgorithm::RsaOaepMgf1p,
            digest: parse_oaep_digest(digest)?,
            mgf_digest: parse_oaep_mgf_digest(mgf)?,
            label,
        };
        recover_rsa_oaep(provider, self.key.as_ref(), &parameters, wrapped, algorithm)
    }

    fn decrypt_oaep11(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        digest: Option<&str>,
        mgf: Option<&str>,
        label: Vec<u8>,
        wrapped: &[u8],
        algorithm: DataEncryptionAlgorithm,
    ) -> Result<crate::provider::RecoveredContentKey, XmlEncError> {
        let parameters = RsaOaepParameters {
            algorithm: KeyTransportAlgorithm::RsaOaep11,
            digest: parse_oaep_digest(digest)?,
            mgf_digest: parse_oaep_mgf_digest(mgf)?,
            label,
        };
        recover_rsa_oaep(provider, self.key.as_ref(), &parameters, wrapped, algorithm)
    }
}

fn parse_oaep_digest(uri: Option<&str>) -> Result<OaepDigestAlgorithm, XmlEncError> {
    let uri = uri.unwrap_or("http://www.w3.org/2000/09/xmldsig#sha1");
    OaepDigestAlgorithm::from_uri(uri)
        .ok_or_else(|| XmlEncError::UnsupportedAlgorithm(uri.to_owned()))
}

fn parse_oaep_mgf_digest(uri: Option<&str>) -> Result<OaepDigestAlgorithm, XmlEncError> {
    let uri = uri.unwrap_or("http://www.w3.org/2009/xmlenc11#mgf1sha1");
    OaepDigestAlgorithm::from_mgf_uri(uri)
        .ok_or_else(|| XmlEncError::UnsupportedAlgorithm(uri.to_owned()))
}

fn recover_rsa_oaep(
    provider: &dyn crate::provider::CryptoProvider,
    key: &dyn crate::provider::KeyRecoveryKey,
    parameters: &RsaOaepParameters,
    wrapped: &[u8],
    algorithm: DataEncryptionAlgorithm,
) -> Result<crate::provider::RecoveredContentKey, XmlEncError> {
    let expected = key.ciphertext_len();
    if wrapped.len() != expected {
        return Err(XmlEncError::InvalidWrappedKeyLength {
            expected,
            actual: wrapped.len(),
        });
    }
    provider.require_capability(crate::provider::ProviderCapability::KeyRecovery(parameters))?;
    provider
        .recover_content_key(key, parameters, algorithm, wrapped)
        .map_err(|error| match error {
            crate::provider::ProviderError::Random(message) => XmlEncError::Rng(message),
            error @ (crate::provider::ProviderError::AuthenticationFailed
            | crate::provider::ProviderError::InvalidInput(_)) => {
                XmlEncError::Rsa(error.to_string())
            }
            error => XmlEncError::Provider(error),
        })
}

/// Parse and decrypt a standalone `EncryptedData` XML fragment.
///
/// # Errors
/// Returns an error for invalid XML or encryption metadata, denied policy or
/// resources, unavailable keys, failed authentication, or invalid plaintext.
pub fn decrypt(
    xml: &str,
    resolver: &dyn DecryptionKeyResolver,
) -> Result<Audited<DecryptedContent>, XmlEncError> {
    DecryptContext::new(resolver).decrypt(xml)
}

/// Decrypt and replace one `EncryptedData` element in a caller-owned XML document.
///
/// When `encrypted_data_id` is `None`, the document must contain exactly one
/// `EncryptedData`. The decrypted value must declare either the `XMLEnc` `Element`
/// or `Content` type. Plaintext is parsed inside a bounded replacement wrapper
/// before insertion, and the returned document is parsed again before exposure.
///
/// # Errors
/// Returns an error for missing or ambiguous targets, failed decryption,
/// rejected plaintext XML, policy/resource refusal, or invalid replacement.
pub fn decrypt_document(
    xml: &str,
    encrypted_data_id: Option<&str>,
    resolver: &dyn DecryptionKeyResolver,
) -> Result<Audited<String>, XmlEncError> {
    decrypt_document_with_options(
        xml,
        DocumentDecryptionOptions { encrypted_data_id },
        resolver,
    )
}

/// Decrypt and replace one `EncryptedData` using the default decryption policy.
///
/// Use [`DecryptContext`] when XML-input or resource policy must differ from
/// the secure defaults; options here contain request selection only.
///
/// # Errors
/// Returns an error for invalid target selection, failed decryption,
/// rejected plaintext XML, resource refusal, or invalid replacement.
pub fn decrypt_document_with_options(
    xml: &str,
    options: DocumentDecryptionOptions<'_>,
    resolver: &dyn DecryptionKeyResolver,
) -> Result<Audited<String>, XmlEncError> {
    DecryptContext::new(resolver).decrypt_document(xml, options.encrypted_data_id)
}

#[derive(Clone, Copy)]
enum DocumentEncryptedDataSelector<'a> {
    EncryptedDataId(Option<&'a str>),
    UniqueBelowStartNode(Option<&'a str>),
    FirstBelowStartNode(Option<&'a str>),
}

fn decrypt_document_with_context(
    xml: &str,
    selector: DocumentEncryptedDataSelector<'_>,
    context: &DecryptContext<'_>,
) -> Result<Audited<String>, XmlEncError> {
    context.policy.resources.validate()?;
    validate_encryption_document_len(xml.len(), &context.policy)?;
    let budgets = DecryptionOperationBudgets::from_policy(&context.policy);
    let settings = context.document_parse_settings();
    let mut document =
        XmlDocument::parse_with_settings_and_budget(xml.to_owned(), settings, &budgets.xml_parse)
            .map_err(|error| map_document_error(error, settings))?;
    let policy = decrypt_owned_document_with_context(&mut document, selector, context, budgets)?;
    Ok(Audited::new(document.into_xml(), policy))
}

/// The XML replacement an `EncryptedData` `Type` attribute requests, if any.
fn replacement_type(type_attribute: Option<&str>) -> Option<EncryptedDataType> {
    match type_attribute {
        Some("http://www.w3.org/2001/04/xmlenc#Element") => Some(EncryptedDataType::Element),
        Some("http://www.w3.org/2001/04/xmlenc#Content") => Some(EncryptedDataType::Content),
        _ => None,
    }
}

/// Validates `plaintext` in the place of the element `target` of `document`,
/// whose markup has the length given with it, without changing the document.
fn prepare_document_replacement(
    context: &DecryptContext<'_>,
    document: &XmlDocument,
    (target, length): (crate::NodeIdentity, usize),
    replacement_type: Option<&EncryptedDataType>,
    plaintext: &str,
    parse_work: &XmlParseWorkBudget,
) -> Result<PreparedDocumentMutation, XmlEncError> {
    validate_encryption_document_len(
        document
            .content_len()
            .saturating_sub(length)
            .saturating_add(plaintext.len()),
        &context.policy,
    )?;
    let settings = context.document_parse_settings();
    match replacement_type {
        Some(EncryptedDataType::Element) => document
            .prepare_element_replacement_with_budget(target, plaintext, settings, parse_work),
        Some(EncryptedDataType::Content) => document
            .prepare_node_fragment_replacement_with_budget(target, plaintext, settings, parse_work),
        Some(EncryptedDataType::Other(_)) | None => {
            return Err(XmlEncError::ReplacementRequiresXml);
        }
    }
    .map_err(|error| map_document_error(error, settings))
}

fn decrypt_owned_document_with_context(
    document: &mut XmlDocument,
    selector: DocumentEncryptedDataSelector<'_>,
    context: &DecryptContext<'_>,
    budgets: DecryptionOperationBudgets,
) -> Result<PolicyAudit, XmlEncError> {
    context.policy.resources.validate()?;
    document.validate_operation_policy(context.policy.xml, &context.policy.resources)?;
    let (target, target_len, target_node, replacement_type) = document.with_view(|view| {
        let start = match selector {
            DocumentEncryptedDataSelector::UniqueBelowStartNode(Some(id))
            | DocumentEncryptedDataSelector::FirstBelowStartNode(Some(id)) => view
                .node_for_id(id, context.id_attributes)
                .ok_or_else(|| XmlEncError::SelectedNodeUnavailable { id: id.to_owned() })
                .and_then(|identity| view.resolve_node(identity).map_err(XmlEncError::from))?,
            DocumentEncryptedDataSelector::UniqueBelowStartNode(None)
            | DocumentEncryptedDataSelector::FirstBelowStartNode(None)
            | DocumentEncryptedDataSelector::EncryptedDataId(_) => view.document().root(),
        };
        let encrypted_data_id = match selector {
            DocumentEncryptedDataSelector::EncryptedDataId(id) => id,
            DocumentEncryptedDataSelector::UniqueBelowStartNode(_)
            | DocumentEncryptedDataSelector::FirstBelowStartNode(_) => None,
        };
        let mut matches = start.descendants().filter(|node| {
            node.has_tag_name((XMLENC_NS, "EncryptedData"))
                && encrypted_data_id.is_none_or(|id| node.attribute("Id") == Some(id))
        });
        let selected = matches.next().ok_or(XmlEncError::EncryptedDataNotFound)?;
        if matches!(
            selector,
            DocumentEncryptedDataSelector::EncryptedDataId(_)
                | DocumentEncryptedDataSelector::UniqueBelowStartNode(_)
        ) && matches.next().is_some()
        {
            return Err(XmlEncError::AmbiguousEncryptedData);
        }
        Ok::<_, XmlEncError>((
            view.node_identity(selected),
            view.markup(selected).len(),
            selected.id(),
            replacement_type(selected.attribute("Type")),
        ))
    })?;
    let document_binding = Some((document.identity(), document.generation()));
    let current: &XmlDocument = document;
    // The retained generation already satisfies this operation's XML policy,
    // so its parsed view supplies the EncryptedData metadata directly.
    let mut processed = current.with_view(|view| {
        context.process_decryption_input(
            DecryptionInput::Document {
                document: view.document(),
                node: target_node,
            },
            document_binding,
            true,
            budgets,
            |candidate, operation_parse_budget| {
                let DecryptedContent::Xml(plaintext) = candidate else {
                    return Err(XmlEncError::ReplacementRequiresXml);
                };
                prepare_document_replacement(
                    context,
                    current,
                    (target, target_len),
                    replacement_type.as_ref(),
                    &plaintext,
                    operation_parse_budget,
                )
            },
        )
    })?;
    let mutation = processed.mutation.ok_or_else(|| {
        XmlEncError::OperationPlan("decryption mutation node is unavailable".into())
    })?;
    processed
        .operation
        .run_document_transition(mutation, document, |document, budgets| {
            document
                .commit_prepared(processed.output, &budgets.xml_parse)
                .map_err(|error| map_document_error(error, context.document_parse_settings()))
        })?;
    Ok(processed.operation.audit(context.identity.as_ref()))
}

fn validate_encryption_document_len(
    actual: usize,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<(), XmlEncError> {
    policy.resources.validate_xml_document_len(actual)?;
    Ok(())
}

fn validate_recipient_count(actual: usize, maximum: usize) -> Result<(), XmlEncError> {
    if actual > maximum {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
            maximum,
            actual,
        }
        .into());
    }
    Ok(())
}

/// Decrypt an already parsed `EncryptedData` value.
///
/// # Errors
/// Returns an error for invalid metadata or ciphertext, policy/resource refusal,
/// unavailable keys, provider failure, or failed content authentication.
pub fn decrypt_data(
    encrypted: &EncryptedData,
    resolver: &dyn DecryptionKeyResolver,
) -> Result<Audited<DecryptedContent>, XmlEncError> {
    DecryptContext::new(resolver).decrypt_data(encrypted)
}

/// Record the content method the policy permitted before any key work.
fn record_decryption_method(operation: &DecryptionExecution, algorithm: DataEncryptionAlgorithm) {
    if let Some(validity) = &operation.policy().validity {
        operation.record_policy(PolicyDecision::exception(validity));
    }
    operation.record_policy(PolicyDecision::algorithm(
        crate::policy::AlgorithmRole::DataEncryption,
        algorithm.uri(),
    ));
}

/// Record a `CipherReference` the policy let the operation resolve: its URI
/// class and every transform applied to the bytes it names.
fn record_cipher_reference(
    operation: &DecryptionExecution,
    uri: &str,
    transforms: &[crate::xmldsig::transforms::Transform],
) {
    operation.record_policy(PolicyDecision::Uri {
        role: crate::policy::UriRole::CipherReference,
        class: crate::xmldsig::UriClass::of(uri),
    });
    for transform in transforms {
        operation.record_policy(PolicyDecision::algorithm(
            crate::policy::AlgorithmRole::Transform,
            transform.algorithm_uri(),
        ));
    }
}

/// Check `key`'s method against the operation's policy and record the
/// decision: the permitted method, or the refusal the error carries.
fn admit_encrypted_key(
    operation: &DecryptionExecution,
    key: &EncryptedKey,
) -> Result<(), XmlEncError> {
    use crate::policy::AlgorithmRole;
    let uri = &key.encryption_method.algorithm;
    match validate_encrypted_key_policy(key, operation.policy()) {
        Ok(oaep) => {
            let role = if KeyTransportAlgorithm::from_uri(uri).is_ok() {
                AlgorithmRole::KeyTransport
            } else {
                AlgorithmRole::KeyWrap
            };
            operation.record_policy(PolicyDecision::algorithm(role, uri));
            // Standard URIs, so an alias or an implied default on the wire
            // audits as the algorithm the encrypting side names.
            if let Some(AdmittedOaep { digest, mgf_digest }) = oaep {
                operation.record_policy(PolicyDecision::algorithm(
                    AlgorithmRole::OaepDigest,
                    digest.uri(),
                ));
                if let Some(mgf) = mgf_digest.mgf_uri() {
                    operation.record_policy(PolicyDecision::algorithm(
                        AlgorithmRole::MaskGeneration,
                        mgf,
                    ));
                }
            }
            Ok(())
        }
        Err(error) => {
            if let XmlEncError::Policy(violation) = &error {
                operation.record_policy(PolicyDecision::Rejected(violation.clone()));
            }
            Err(error)
        }
    }
}

/// Whether one decryption reads the `EncryptedKey` recipients of its
/// `EncryptedData`: the resolver's answer, asked once per operation, so the
/// stage resolving their references and the stage reading their keys agree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recipients {
    Consulted,
    /// A resolver supplying the content key itself reads no recipient.
    Skipped,
}

impl Recipients {
    fn of_resolver(resolver: &dyn DecryptionKeyResolver) -> Self {
        if resolver.consults_encrypted_keys() {
            Self::Consulted
        } else {
            Self::Skipped
        }
    }

    /// The `EncryptedKey` elements of `encrypted` the operation reads.
    fn of(self, encrypted: &EncryptedData) -> &[EncryptedKey] {
        match self {
            Self::Consulted => &encrypted.encrypted_keys,
            Self::Skipped => &[],
        }
    }
}

/// The content-key candidates of `encrypted`, under the operation's policy
/// and key-candidate budget. Each `EncryptedKey` the policy refuses is
/// skipped, not fatal, so the operation's audit records both its refusals and
/// the methods it permits.
fn resolve_content_key_candidates(
    search: &ContentKeySearch<'_, '_>,
) -> Result<ContentKeyCandidates, XmlEncError> {
    let algorithm = search.algorithm;
    let budget = &mut *search.operation.budgets().key_candidates.borrow_mut();
    let mut last_error = None;
    let mut keys = search.unassociated_sources(budget, &mut last_error)?;
    let mut withheld = false;
    for pass in AssociationPass::of(search.operation.policy().reference_list_association) {
        // Beside a usable key, one its list withholds would only make the
        // key of unauthenticated content ambiguous.
        withheld = *pass == AssociationPass::Unlisted
            && keys
                .iter()
                .any(|key| validate_content_key_len(algorithm, key.key_len()).is_ok());
        if withheld {
            break;
        }
        let mut pass_error = None;
        search.associated_sources(*pass, budget, &mut keys, &mut pass_error)?;
        last_error = pass.failure(last_error, pass_error);
    }
    if keys.is_empty() {
        Err(last_error.unwrap_or(XmlEncError::KeyNotFound))
    } else {
        Ok(ContentKeyCandidates { keys, withheld })
    }
}

/// Keys of the sources whose list names only other objects, for authenticated
/// content that no key [`resolve_content_key_candidates`] returned decrypts.
fn resolve_withheld_candidates(
    search: &ContentKeySearch<'_, '_>,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    let budget = &mut *search.operation.budgets().key_candidates.borrow_mut();
    let mut keys = Vec::new();
    // No key the lists allow decrypted the content: that is the failure to
    // report, so what keeps these sources from yielding a key is not.
    let mut unreported = None;
    search.associated_sources(
        AssociationPass::Unlisted,
        budget,
        &mut keys,
        &mut unreported,
    )?;
    Ok(keys)
}

/// Content keys to try, in order.
struct ContentKeyCandidates {
    keys: Vec<crate::provider::RecoveredContentKey>,
    /// Whether the policy admits sources whose list names only other objects
    /// and they were left out beside these keys.
    withheld: bool,
}

impl ContentKeyCandidates {
    /// These candidates without the keys `algorithm` cannot use.
    fn usable_for(mut self, algorithm: DataEncryptionAlgorithm) -> Result<Self, XmlEncError> {
        self.keys = compatible_decryption_key_candidates(algorithm, self.keys)?;
        validate_decryption_key_candidates(algorithm, self.keys.len())?;
        Ok(self)
    }
}

/// The key sources of one `EncryptedData` and what resolves them.
/// `recipients` are the `EncryptedKey` elements the operation consults.
struct ContentKeySearch<'a, 'doc> {
    provider: &'a dyn crate::provider::CryptoProvider,
    algorithm: DataEncryptionAlgorithm,
    encrypted: &'a EncryptedData,
    recipients: &'a [EncryptedKey],
    resolver: &'a dyn DecryptionKeyResolver,
    operation: &'a DecryptionExecution,
    document: Option<KeySourceDocument<'a, 'doc>>,
}

impl ContentKeySearch<'_, '_> {
    /// Keys of the sources that carry no `ReferenceList`: the resolver's own
    /// where the data declares no key establishment, encapsulations and
    /// agreements.
    fn unassociated_sources(
        &self,
        budget: &mut KeyCandidateBudget,
        last_error: &mut Option<XmlEncError>,
    ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
        let Self {
            provider,
            algorithm,
            encrypted,
            resolver,
            ..
        } = *self;
        let policy = self.operation.policy();
        let mut candidates = Vec::new();
        if encrypted.derived_keys.is_empty()
            && encrypted.agreement_methods.is_empty()
            && encrypted.encapsulation_methods.is_empty()
        {
            match resolve_candidates_with_budget(
                resolver, provider, algorithm, None, policy, budget,
            ) {
                Ok(keys) => candidates = keys,
                Err(error) => record_candidate_source_error_or_fail_operation(error, last_error)?,
            }
        }
        for descriptor in &encrypted.encapsulation_methods {
            policy
                .key_establishment
                .check_encapsulation(descriptor.algorithm)?;
            let remaining_before = budget.remaining();
            budget.require_available(1)?;
            let resolution = resolver.resolve_encapsulation_content_keys_with_policy(
                provider, algorithm, descriptor, policy, budget,
            );
            collect_candidates(
                resolution,
                remaining_before,
                budget,
                &mut candidates,
                last_error,
            )?;
        }
        for descriptor in &encrypted.agreement_methods {
            let remaining_before = budget.remaining();
            let resolution = resolver.resolve_agreement_content_keys_with_policy(
                provider, algorithm, descriptor, policy, budget,
            );
            collect_candidates(
                resolution,
                remaining_before,
                budget,
                &mut candidates,
                last_error,
            )?;
        }
        Ok(candidates)
    }

    /// Adds the keys of the `DerivedKey` and `EncryptedKey` elements `pass`
    /// takes.
    fn associated_sources(
        &self,
        pass: AssociationPass,
        budget: &mut KeyCandidateBudget,
        candidates: &mut Vec<crate::provider::RecoveredContentKey>,
        last_error: &mut Option<XmlEncError>,
    ) -> Result<(), XmlEncError> {
        let Self {
            provider,
            algorithm,
            encrypted,
            resolver,
            operation,
            mut document,
            ..
        } = *self;
        let policy = operation.policy();
        let target = ReferenceTarget::new(
            document,
            encrypted.id.as_deref(),
            policy.transforms.same_document_id_semantics,
        );
        for descriptor in &encrypted.derived_keys {
            if !pass.takes(
                descriptor.reference_list.as_ref(),
                target,
                ReferenceKind::Data,
            ) {
                continue;
            }
            let remaining_before = budget.remaining();
            let resolution = resolver.resolve_derived_content_keys_with_policy(
                provider, algorithm, descriptor, policy, budget,
            );
            collect_candidates(resolution, remaining_before, budget, candidates, last_error)?;
        }
        for encrypted_key in self.recipients {
            let source = KeySourceView {
                key: encrypted_key,
                document: take_key_document(&mut document, encrypted_key)?,
            };
            if !pass.takes(
                encrypted_key.reference_list.as_ref(),
                target,
                ReferenceKind::Data,
            ) || !encrypted.accepts_carried_key_name(encrypted_key)
            {
                continue;
            }
            if let Err(error) = admit_encrypted_key(operation, encrypted_key) {
                // Recipients are alternatives for different parties: ending
                // the operation here would let a method another party uses
                // keep this one from its own key. No work is done with the
                // refused key and the refusal is audited. A nested key is
                // part of the one path to its parent, so there it is fatal.
                *last_error = Some(error);
                continue;
            }
            match resolve_encrypted_key(provider, algorithm, source, resolver, operation, budget) {
                Ok(keys) => candidates.extend(keys),
                Err(error) => record_candidate_source_error_or_fail_operation(error, last_error)?,
            }
        }
        Ok(())
    }
}

/// Recover content keys from one applicable `EncryptedKey` the operation's
/// policy admitted, from the resolver directly or through the key's own nested
/// key sources.
fn resolve_encrypted_key(
    provider: &dyn crate::provider::CryptoProvider,
    algorithm: DataEncryptionAlgorithm,
    source: KeySourceView<'_, '_>,
    resolver: &dyn DecryptionKeyResolver,
    operation: &DecryptionExecution,
    budget: &mut KeyCandidateBudget,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    if source.key.sources.is_empty() {
        resolve_candidates_with_budget(
            resolver,
            provider,
            algorithm,
            Some(source.key),
            operation.policy(),
            budget,
        )
    } else {
        resolve_nested_key(
            provider,
            source,
            algorithm.key_len(),
            resolver,
            operation,
            budget,
            1,
        )
    }
}

pub(super) fn resolve_nested_cipher_references<'a>(
    keys: &mut [EncryptedKey],
    document: &crate::XmlDomDocument<'_>,
    origins: &mut core::slice::Iter<'_, Option<crate::NodeId>>,
    context: &super::cipher_reference::BoundCipherReferenceContext<'a, 'a>,
    parse: &XmlParseWorkBudget,
) -> Result<(), XmlEncError> {
    // The metadata pass already enforces the non-configurable key recursion
    // ceiling. Keep original nodes and one shared transform/resource context.
    for key in keys {
        let origin = origins
            .next()
            .ok_or_else(|| XmlEncError::OperationPlan("missing encrypted key origin".into()))?;
        if let super::CipherData::Reference { uri, transforms } = &key.cipher_data {
            let node = origin.and_then(|id| document.get_node(id)).ok_or_else(|| {
                XmlEncError::OperationPlan("unresolved foreign encrypted key origin".into())
            })?;
            let node = cipher_reference_node(node)?;
            // A listing discards the ciphertext: its reference is checked and
            // listed, its transforms are not run, and it stands empty, as a
            // missing resource does, so no later pass takes it up again.
            key.cipher_data = super::CipherData::Bytes(if context.lists() {
                context.check_parsed(node, uri, transforms)?;
                Vec::new()
            } else {
                context.resolve_parsed(node, uri, transforms, parse)?
            });
        }
        resolve_nested_cipher_references(
            &mut key.sources.encrypted_keys,
            document,
            origins,
            context,
            parse,
        )?;
    }
    Ok(())
}

/// The source document of an XML input: the caller's parsed view, or the
/// parse of its serialization.
fn source_document_view<'a>(
    input: DecryptionInput<'a>,
    parsed: Option<&'a (crate::XmlDomDocument<'a>, Option<crate::NodeId>)>,
) -> Option<(&'a crate::XmlDomDocument<'a>, Option<crate::NodeId>)> {
    match input {
        DecryptionInput::Document { document, node } => Some((document, Some(node))),
        #[cfg(feature = "xml-backend-xmloxide")]
        DecryptionInput::Held(held) => Some((held.document, Some(held.encrypted))),
        DecryptionInput::Xml { .. } | DecryptionInput::Parsed(_) => {
            parsed.map(|(document, node)| (document, *node))
        }
    }
}

/// The ciphertext of `encrypted`, which `input` holds or refers to. An XML
/// source comes with what resolves its references.
fn content_ciphertext<'a>(
    encrypted: &EncryptedData,
    input: DecryptionInput<'_>,
    source: Option<(
        (&crate::XmlDomDocument<'_>, Option<crate::NodeId>),
        &super::cipher_reference::BoundCipherReferenceContext<'a, 'a>,
    )>,
    parse: &XmlParseWorkBudget,
) -> Result<ContentOctets, XmlEncError> {
    if let super::CipherData::Reference { uri, transforms } = &encrypted.cipher_data
        && let Some(((document, start), references)) = source
    {
        let node = cipher_reference_node(selected_encrypted_node(document, start)?)?;
        return references
            .resolve_parsed(node, uri, transforms, parse)
            .map(ContentOctets::Held);
    }
    match input.held() {
        Some(held) => Ok(held.take_ciphertext()),
        None => Ok(ContentOctets::Held(
            encrypted.cipher_data.octets()?.into_owned(),
        )),
    }
}

/// The selected `EncryptedData` of an XML source, for key-source association.
fn key_source_document<'a, 'doc>(
    source: Option<(&crate::XmlDomDocument<'_>, Option<crate::NodeId>)>,
    references: Option<&'a super::cipher_reference::BoundCipherReferenceContext<'doc, 'doc>>,
    origins: &'a [Option<crate::NodeId>],
) -> Result<Option<KeySourceDocument<'a, 'doc>>, XmlEncError> {
    let (Some((document, selected)), Some(references)) = (source, references) else {
        return Ok(None);
    };
    Ok(Some(KeySourceDocument {
        references,
        target: selected_encrypted_node(document, selected)?.id(),
        origins,
    }))
}

/// Resolve every nested `CipherReference` of a key tree, consuming exactly
/// the tree's recorded origins.
fn resolve_key_cipher_references<'a>(
    keys: &mut [EncryptedKey],
    document: &crate::XmlDomDocument<'_>,
    origins: &[Option<crate::NodeId>],
    context: &super::cipher_reference::BoundCipherReferenceContext<'a, 'a>,
    parse: &XmlParseWorkBudget,
) -> Result<(), XmlEncError> {
    let mut origins = origins.iter();
    resolve_nested_cipher_references(keys, document, &mut origins, context, parse)?;
    if origins.next().is_some() {
        return Err(XmlEncError::OperationPlan(
            "unused encrypted key origin".into(),
        ));
    }
    Ok(())
}

/// Drops the content base64 of an `EncryptedData` this operation parsed. Its
/// decoded ciphertext and the checks before key resolution are its last
/// readers, so it goes before key resolution and the plaintext allocate
/// rather than sharing their peak. A caller's `EncryptedData` is left as is.
fn release_parsed_cipher_value(encrypted: &mut Cow<'_, EncryptedData>) {
    if let Cow::Owned(parsed) = encrypted
        && let super::CipherData::Value { value } = &mut parsed.cipher_data
    {
        drop(core::mem::take(value));
    }
}

/// Check typed values, content framing and the plaintext bound before any
/// key source is resolved.
fn validate_before_key_resolution(
    encrypted: &EncryptedData,
    algorithm: DataEncryptionAlgorithm,
    ciphertext: &ContentOctets,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<(), XmlEncError> {
    validate_typed_cipher_values(
        encrypted,
        algorithm,
        policy.resources.max_resident_plaintext_bytes(),
        policy.resources.max_xml_document_bytes,
    )?;
    validate_content_framing_before_resolution(
        algorithm,
        ciphertext.len(),
        &encrypted.encrypted_keys,
        policy,
    )?;
    validate_possible_plaintext_len(
        algorithm,
        ciphertext.len(),
        ciphertext.max_plaintext(&policy.resources),
    )
}

/// Unwrap `source`, whose method the caller already admitted and recorded,
/// with key-encryption keys from its own nested sources. Each nested
/// `EncryptedKey` is admitted and recorded here before any key work.
fn resolve_nested_key(
    provider: &dyn crate::provider::CryptoProvider,
    source: KeySourceView<'_, '_>,
    output_len: usize,
    key_resolver: &dyn DecryptionKeyResolver,
    operation: &DecryptionExecution,
    budget: &mut KeyCandidateBudget,
    depth: usize,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    let policy: &crate::policy::DecryptionPolicy = operation.policy();
    let key = source.key;
    let target = ReferenceTarget::new(
        source.document,
        key.id.as_deref(),
        policy.transforms.same_document_id_semantics,
    );
    policy.resources.validate_key_info_reference_depth(depth)?;
    let wrap = KeyWrapAlgorithm::from_uri(&key.encryption_method.algorithm)?;
    provider.require_capability(crate::provider::ProviderCapability::KeyUnwrap(wrap))?;
    let ciphertext = key.cipher_data.octets()?;
    let expected = wrap
        .wrapped_len(output_len)
        .ok_or_else(|| XmlEncError::UnsupportedAlgorithm(wrap.uri().into()))?;
    if ciphertext.len() != expected {
        return Err(XmlEncError::InvalidWrappedKeyLength {
            expected,
            actual: ciphertext.len(),
        });
    }
    let mut last_error = None;
    for pass in AssociationPass::of(policy.reference_list_association) {
        let mut keys = Vec::new();
        let mut pass_error = None;
        let mut resolve_source = |source| -> Result<(), XmlEncError> {
            budget.require_available(1)?;
            let remaining = budget.remaining();
            let resolution = key_resolver
                .resolve_key_encryption_keys_with_policy(provider, wrap, source, policy, budget);
            collect_candidates(resolution, remaining, budget, &mut keys, &mut pass_error)
        };
        // A mechanism and an agreement carry no list: the first pass tries them.
        if *pass == AssociationPass::Listed {
            for mechanism in &key.sources.encapsulation_methods {
                resolve_source(KeyEncryptionKeySource::Encapsulation(mechanism))?;
            }
            for agreement in &key.sources.agreement_methods {
                resolve_source(KeyEncryptionKeySource::Agreement(agreement))?;
            }
        }
        for derived in &key.sources.derived_keys {
            if pass.takes(derived.reference_list.as_ref(), target, ReferenceKind::Key) {
                resolve_source(KeyEncryptionKeySource::Derived(derived))?;
            }
        }
        // Each pass walks the recorded key origins from the first one.
        let mut document = source.document;
        for nested in &key.sources.encrypted_keys {
            let source = KeySourceView {
                key: nested,
                document: take_key_document(&mut document, nested)?,
            };
            if !pass.takes(nested.reference_list.as_ref(), target, ReferenceKind::Key) {
                continue;
            }
            match resolve_wrapping_key(
                provider,
                wrap,
                source,
                key_resolver,
                operation,
                budget,
                depth,
            ) {
                Ok(returned) => keys.extend(returned),
                // A refused nested method ends the operation, as any policy
                // failure below the content key does; a method this build
                // cannot run is one failed candidate, and the next nested key
                // is still tried.
                Err(error) => {
                    record_candidate_source_error_or_fail_operation(error, &mut pass_error)?;
                }
            }
        }
        // The unwrap authenticates the wrapped key, so a listed key that does
        // not unwrap it yields none and the next pass runs.
        match unwrap_with_keks(
            provider,
            wrap,
            keys,
            &ciphertext,
            output_len,
            budget,
            pass_error.take(),
        ) {
            Ok(outputs) => return Ok(outputs),
            Err(error) => record_candidate_source_error_or_fail_operation(error, &mut pass_error)?,
        }
        last_error = pass.failure(last_error, pass_error);
    }
    Err(last_error.unwrap_or(XmlEncError::KeyNotFound))
}

/// Key-encryption keys of `wrap` from the nested `EncryptedKey` of `source`,
/// admitted and recorded first: from the resolver directly, or through the
/// key's own sources one level below `depth`.
fn resolve_wrapping_key(
    provider: &dyn crate::provider::CryptoProvider,
    wrap: KeyWrapAlgorithm,
    source: KeySourceView<'_, '_>,
    key_resolver: &dyn DecryptionKeyResolver,
    operation: &DecryptionExecution,
    budget: &mut KeyCandidateBudget,
    depth: usize,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    admit_encrypted_key(operation, source.key)?;
    if !source.key.sources.is_empty() {
        return resolve_nested_key(
            provider,
            source,
            wrap.key_len(),
            key_resolver,
            operation,
            budget,
            depth + 1,
        );
    }
    budget.require_available(3)?;
    let remaining = budget.remaining();
    let returned = key_resolver.resolve_key_encryption_keys_with_policy(
        provider,
        wrap,
        KeyEncryptionKeySource::Encrypted(source.key),
        operation.policy(),
        budget,
    )?;
    budget.account_returned_candidates(remaining, returned.len())?;
    Ok(returned)
}

#[derive(Clone, Copy)]
struct KeySourceDocument<'a, 'doc> {
    references: &'a super::cipher_reference::BoundCipherReferenceContext<'doc, 'doc>,
    target: crate::NodeId,
    origins: &'a [Option<crate::NodeId>],
}

#[derive(Clone, Copy)]
struct KeySourceView<'a, 'doc> {
    key: &'a EncryptedKey,
    document: Option<KeySourceDocument<'a, 'doc>>,
}

fn key_origin_count(key: &EncryptedKey) -> usize {
    // Metadata validation has already bounded total candidates and recursion.
    // Each identity is counted at most once per bounded key-indirection level.
    1 + key
        .sources
        .encrypted_keys
        .iter()
        .map(key_origin_count)
        .sum::<usize>()
}

fn take_key_document<'a, 'doc>(
    document: &mut Option<KeySourceDocument<'a, 'doc>>,
    key: &EncryptedKey,
) -> Result<Option<KeySourceDocument<'a, 'doc>>, XmlEncError> {
    let Some(parent) = document else {
        return Ok(None);
    };
    let count = key_origin_count(key);
    if count > parent.origins.len() {
        return Err(XmlEncError::OperationPlan(
            "missing key association origin".into(),
        ));
    }
    let (subtree, remaining) = parent.origins.split_at(count);
    parent.origins = remaining;
    Ok(subtree[0].map(|target| KeySourceDocument {
        references: parent.references,
        target,
        origins: &subtree[1..],
    }))
}

#[derive(Clone, Copy)]
enum ReferenceTarget<'a, 'doc> {
    Document {
        references: &'a super::cipher_reference::BoundCipherReferenceContext<'doc, 'doc>,
        node: crate::NodeId,
    },
    TypedId {
        id: Option<&'a str>,
        semantics: crate::policy::SameDocumentIdSemantics,
    },
}

impl<'a, 'doc> ReferenceTarget<'a, 'doc> {
    fn new(
        document: Option<KeySourceDocument<'a, 'doc>>,
        id: Option<&'a str>,
        semantics: crate::policy::SameDocumentIdSemantics,
    ) -> Self {
        match document {
            Some(source) => Self::Document {
                references: source.references,
                node: source.target,
            },
            None => Self::TypedId { id, semantics },
        }
    }

    fn matches(self, uri: &str) -> bool {
        // XMLEnc 1.1 §3.6 references objects through URIs, not specifically the
        // lexical Id attribute. XML operations retain the original document's
        // registered IDs, ambiguity checks and configured fragment grammar.
        // Typed-only requests have no DOM and can use only their explicit Id.
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
        match self {
            Self::Document { references, node } => references
                .resolver()
                .same_document_reference_targets(uri, node),
            Self::TypedId { id, semantics } => {
                id.is_some_and(|id| reference_targets_id(uri, id, semantics))
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ReferenceKind {
    Data,
    Key,
}

/// One pass over key sources that may carry a `ReferenceList`, taking the
/// sources whose list allows the target, or those whose list names only
/// other objects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AssociationPass {
    Listed,
    Unlisted,
}

impl AssociationPass {
    /// The passes `association` admits, in order.
    fn of(association: crate::policy::ReferenceListAssociation) -> &'static [Self] {
        match association {
            crate::policy::ReferenceListAssociation::Required => &[Self::Listed],
            crate::policy::ReferenceListAssociation::Preferred => &[Self::Listed, Self::Unlisted],
        }
    }

    fn takes(
        self,
        references: Option<&super::ReferenceList>,
        target: ReferenceTarget<'_, '_>,
        kind: ReferenceKind,
    ) -> bool {
        reference_list_applies_to_target(references, target, kind) == (self == Self::Listed)
    }

    /// The failure to report once this pass ended with `current` after the
    /// sources before it failed with `earlier`. A key whose list names other
    /// objects does not hide what went wrong with one the lists allow, unless
    /// that was only that nobody holds it.
    fn failure(
        self,
        earlier: Option<XmlEncError>,
        current: Option<XmlEncError>,
    ) -> Option<XmlEncError> {
        match (self, earlier) {
            (Self::Unlisted, Some(earlier)) if !matches!(earlier, XmlEncError::KeyNotFound) => {
                Some(earlier)
            }
            (_, earlier) => current.or(earlier),
        }
    }
}

/// Account one key source's returned candidates, or record its
/// candidate-specific failure.
fn collect_candidates(
    resolution: Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError>,
    remaining_before: usize,
    budget: &mut KeyCandidateBudget,
    candidates: &mut Vec<crate::provider::RecoveredContentKey>,
    last_error: &mut Option<XmlEncError>,
) -> Result<(), XmlEncError> {
    match resolution {
        Ok(keys) => {
            budget.account_returned_candidates(remaining_before, keys.len())?;
            candidates.extend(keys);
            Ok(())
        }
        Err(error) => record_candidate_source_error_or_fail_operation(error, last_error),
    }
}

/// Unwrap `ciphertext` with each recovered key-encryption key of `wrap`.
fn unwrap_with_keks(
    provider: &dyn crate::provider::CryptoProvider,
    wrap: KeyWrapAlgorithm,
    keks: Vec<crate::provider::RecoveredContentKey>,
    ciphertext: &[u8],
    output_len: usize,
    budget: &mut KeyCandidateBudget,
    mut last_error: Option<XmlEncError>,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    let mut outputs = Vec::new();
    // XMLEnc §3.5.1 supplies recovered octets directly to the consuming
    // EncryptionMethod. No content-algorithm proxy or base64 round trip.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-EncryptedKey
    for kek in keks {
        if kek.key_len() != wrap.key_len() {
            last_error = Some(XmlEncError::InvalidKekSize {
                algorithm: wrap,
                expected: wrap.key_len(),
                actual: kek.key_len(),
            });
            continue;
        }
        budget.consume(1)?;
        match kek.unwrap_nested(provider, wrap, ciphertext, output_len) {
            Ok(result) if result.key_len() == output_len => outputs.push(result),
            Ok(result) => {
                last_error = Some(XmlEncError::InvalidWrappedKeyLength {
                    expected: output_len,
                    actual: result.key_len(),
                });
            }
            Err(error) => last_error = Some(XmlEncError::Provider(error)),
        }
    }
    if outputs.is_empty() {
        Err(last_error.unwrap_or(XmlEncError::KeyNotFound))
    } else {
        Ok(outputs)
    }
}

fn record_candidate_source_error_or_fail_operation(
    error: XmlEncError,
    last_error: &mut Option<XmlEncError>,
) -> Result<(), XmlEncError> {
    // Candidate-specific failures permit the next ordered key source. The
    // shared work ceiling is operation-wide and must never be recoverable by
    // advancing to another recipient, and neither is a resolver's abort.
    if matches!(
        &error,
        XmlEncError::Policy(_)
            | XmlEncError::KeyResolverAborted
            | XmlEncError::KeyEstablishment(
                crate::key_establishment::KeyEstablishmentError::Policy(_)
            )
    ) {
        return Err(error);
    }
    *last_error = Some(error);
    Ok(())
}

fn resolve_candidates_with_budget(
    resolver: &dyn DecryptionKeyResolver,
    provider: &dyn crate::provider::CryptoProvider,
    algorithm: DataEncryptionAlgorithm,
    encrypted_key: Option<&EncryptedKey>,
    policy: &crate::policy::DecryptionPolicy,
    budget: &mut KeyCandidateBudget,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    let remaining_before = budget.remaining();
    let keys = resolver.resolve_content_keys_with_policy(
        provider,
        algorithm,
        encrypted_key,
        policy,
        budget,
    )?;
    budget.account_returned_candidates(remaining_before, keys.len())?;
    Ok(keys)
}

pub(super) struct EncapsulationRecipient {
    key_path: [usize; crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING],
    depth: usize,
    method: usize,
}

impl EncapsulationRecipient {
    pub(super) fn mechanism<'a>(
        &self,
        data: &'a EncryptedData,
    ) -> &'a crate::key_establishment::EncapsulationMechanism {
        let mut methods = &data.encapsulation_methods;
        let mut keys = &data.encrypted_keys;
        for index in &self.key_path[..self.depth] {
            let sources = &keys[*index].sources;
            methods = &sources.encapsulation_methods;
            keys = &sources.encrypted_keys;
        }
        &methods[self.method]
    }
}

/// The search for the one KEM recipient key resolution would use.
struct EncapsulationSelection<'a> {
    data: &'a EncryptedData,
    semantics: crate::policy::SameDocumentIdSemantics,
    association: crate::policy::ReferenceListAssociation,
    path: [usize; crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING],
    depth: usize,
    selected: Option<EncapsulationRecipient>,
}

/// The sources that may hold a KEM recipient, of the data (`parent` absent) or
/// of one wrapped key.
struct KeySourceLevel<'a> {
    methods: &'a [crate::key_establishment::EncapsulationMechanism],
    keys: &'a [EncryptedKey],
    parent: Option<&'a EncryptedKey>,
}

impl EncapsulationSelection<'_> {
    fn visit(
        &mut self,
        level: &KeySourceLevel<'_>,
        document: Option<KeySourceDocument<'_, '_>>,
    ) -> Result<(), XmlEncError> {
        let selected_before = self.selected.is_some();
        for method in 0..level.methods.len() {
            if self.selected.is_some() {
                return Err(XmlEncError::InvalidStructure(
                    "multiple KEM recipients require explicit application key resolution".into(),
                ));
            }
            self.selected = Some(EncapsulationRecipient {
                key_path: self.path,
                depth: self.depth,
                method,
            });
        }
        // XMLEnc 1.1 §3.6: use the execution predicates for DataReference/CarriedKeyName
        // at the content-key boundary, KeyReference at wrapping-key boundaries.
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
        let (id, kind) = match level.parent {
            Some(parent) => (parent.id.as_deref(), ReferenceKind::Key),
            None => (self.data.id.as_deref(), ReferenceKind::Data),
        };
        let target = ReferenceTarget::new(document, id, self.semantics);
        for pass in AssociationPass::of(self.association) {
            // Selection holds no key to try. A source of another kind yields
            // the holder of a KEM key none, so execution goes on to the
            // excluded recipients; only a KEM recipient found here stops it.
            // Whether the caller holds that recipient's key is unknown here:
            // a caller with keys for several decrypts through a resolver,
            // which is offered the listed and then the excluded ones.
            if *pass == AssociationPass::Unlisted && !selected_before && self.selected.is_some() {
                break;
            }
            let mut document = document;
            for (index, key) in level.keys.iter().enumerate() {
                let source = take_key_document(&mut document, key)?;
                if !pass.takes(key.reference_list.as_ref(), target, kind)
                    || (level.parent.is_none() && !self.data.accepts_carried_key_name(key))
                    || !key.is_unwrapped_by_its_sources()
                {
                    continue;
                }
                // Parsing bounds every key-indirection path by this absolute
                // ceiling; selection needs no heap allocation or ciphertext copy.
                debug_assert!(self.depth < self.path.len());
                self.path[self.depth] = index;
                self.depth += 1;
                self.visit(
                    &KeySourceLevel {
                        methods: &key.sources.encapsulation_methods,
                        keys: &key.sources.encrypted_keys,
                        parent: Some(key),
                    },
                    source,
                )?;
                self.depth -= 1;
            }
        }
        Ok(())
    }
}

pub(super) fn select_encapsulation_recipient<'doc>(
    data: &EncryptedData,
    references: &super::cipher_reference::BoundCipherReferenceContext<'doc, 'doc>,
    target: crate::NodeId,
    origins: &[Option<crate::NodeId>],
    policy: &crate::policy::DecryptionPolicy,
) -> Result<Option<EncapsulationRecipient>, XmlEncError> {
    let mut selection = EncapsulationSelection {
        data,
        semantics: policy.transforms.same_document_id_semantics,
        association: policy.reference_list_association,
        path: [0; crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING],
        depth: 0,
        selected: None,
    };
    selection.visit(
        &KeySourceLevel {
            methods: &data.encapsulation_methods,
            keys: &data.encrypted_keys,
            parent: None,
        },
        Some(KeySourceDocument {
            references,
            target,
            origins,
        }),
    )?;
    Ok(selection.selected)
}

/// The names of the caller's symmetric keys that unwrapping the `EncryptedKey`
/// elements `keys` of the data asks for, in document order. Key resolution asks
/// for the wrapping key of a key without sources of its own, and otherwise only
/// for what those sources need; it skips a key no pass of the policy takes.
pub(super) fn requested_wrapping_key_names<'doc>(
    keys: Vec<EncryptedKey>,
    content_key_name: Option<&str>,
    references: &super::cipher_reference::BoundCipherReferenceContext<'doc, 'doc>,
    target: crate::NodeId,
    origins: &[Option<crate::NodeId>],
    policy: &crate::policy::DecryptionPolicy,
) -> Result<Vec<Option<String>>, XmlEncError> {
    let mut search = WrappingKeyNames {
        content_key_name,
        policy,
        names: Vec::new(),
    };
    let document = KeySourceDocument {
        references,
        target,
        origins,
    };
    search.visit(keys, ReferenceKind::Data, None, Some(document))?;
    Ok(search.names)
}

/// The walk of [`requested_wrapping_key_names`].
struct WrappingKeyNames<'a> {
    content_key_name: Option<&'a str>,
    policy: &'a crate::policy::DecryptionPolicy,
    names: Vec<Option<String>>,
}

impl WrappingKeyNames<'_> {
    /// Visits the `keys` of the data or of one wrapped key, as `kind` says;
    /// `id` is that key's `Id`, and `document` places the element. Parsing
    /// bounded the nesting.
    fn visit(
        &mut self,
        keys: Vec<EncryptedKey>,
        kind: ReferenceKind,
        id: Option<&str>,
        mut document: Option<KeySourceDocument<'_, '_>>,
    ) -> Result<(), XmlEncError> {
        let semantics = self.policy.transforms.same_document_id_semantics;
        let target = ReferenceTarget::new(document, id, semantics);
        let passes = AssociationPass::of(self.policy.reference_list_association);
        for key in keys {
            let source = take_key_document(&mut document, &key)?;
            if !passes
                .iter()
                .any(|pass| pass.takes(key.reference_list.as_ref(), target, kind))
                || (matches!(kind, ReferenceKind::Data)
                    && !key.carries_key_named(self.content_key_name))
                || !key.is_unwrapped_by_its_sources()
            {
                continue;
            }
            if key.sources.is_empty() {
                self.names.push(key.key_name);
            } else {
                self.visit(
                    key.sources.encrypted_keys,
                    ReferenceKind::Key,
                    key.id.as_deref(),
                    source,
                )?;
            }
        }
        Ok(())
    }
}

fn reference_list_applies_to_target(
    references: Option<&super::ReferenceList>,
    target: ReferenceTarget<'_, '_>,
    kind: ReferenceKind,
) -> bool {
    // A list that names nothing is refused before any key source is resolved.
    references.is_none_or(|references| {
        references
            .of_kind(kind)
            .iter()
            .any(|uri| target.matches(uri))
    })
}

impl super::ReferenceList {
    /// The references that may name an element of `kind`.
    fn of_kind(&self, kind: ReferenceKind) -> &[String] {
        // XMLEnc 1.1 §3.6: the list names the data and the keys encrypted
        // under the key, so one naming only the other kind excludes the
        // target.
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
        match kind {
            ReferenceKind::Data => &self.data_references,
            ReferenceKind::Key => &self.key_references,
        }
    }

    /// The list that binds the key the `EncryptedKey` or `DerivedKey` element
    /// `node` yields under `policy`, for a caller that recovers the key itself
    /// and then asks [`Self::admits`]; `None` when nothing binds it: the
    /// element carries no list, or the policy's
    /// [`ReferenceListAssociation`](crate::policy::ReferenceListAssociation)
    /// does not require one to name what the key opens. A list that cannot be
    /// read within the policy's limits names nothing.
    #[must_use]
    pub fn binding_key_source(
        node: crate::xml::dom::Node<'_, '_>,
        policy: &crate::policy::DecryptionPolicy,
    ) -> Option<Self> {
        if policy.reference_list_association != crate::policy::ReferenceListAssociation::Required {
            return None;
        }
        let list = node
            .children()
            .find(|child| child.has_tag_name((XMLENC_NS, "ReferenceList")))?;
        Some(
            super::parse::parse_reference_list_with_resources(list, &policy.resources).unwrap_or(
                Self {
                    data_references: Vec::new(),
                    key_references: Vec::new(),
                },
            ),
        )
    }

    /// Whether `policy` lets the key this list belongs to open `target`, an
    /// `EncryptedKey` or `EncryptedData` element of the document the
    /// references are resolved in: a `KeyReference` names the first, a
    /// `DataReference` the second. Always so when the policy does not require
    /// the association. `id_attributes` are the ID attributes the caller's
    /// decryption registers with [`DecryptContext::id_attributes`], so that a
    /// reference names the same element to both.
    ///
    /// ```
    /// use xml_sec::{IdAttributeRegistration, XmlDomDocument};
    /// use xml_sec::{policy::DecryptionPolicy, xmlenc::ReferenceList};
    ///
    /// let document = XmlDomDocument::parse(
    ///     r##"<r xmlns="http://www.w3.org/2001/04/xmlenc#"><EncryptedData Key="d"/>
    ///     <EncryptedKey><ReferenceList><DataReference URI="#d"/></ReferenceList></EncryptedKey></r>"##,
    /// )?;
    /// let mut elements = document.root_element().children().filter(|node| node.is_element());
    /// let (Some(data), Some(key)) = (elements.next(), elements.next()) else {
    ///     return Ok(());
    /// };
    /// let policy = DecryptionPolicy::default();
    /// let bound = ReferenceList::binding_key_source(key, &policy);
    /// let ids = [IdAttributeRegistration::global("Key")];
    /// assert!(bound.is_some_and(|list| list.admits(data, &policy, &ids)));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn admits<'doc>(
        &self,
        target: crate::xml::dom::Node<'doc, 'doc>,
        policy: &crate::policy::DecryptionPolicy,
        id_attributes: &[crate::IdAttributeRegistration],
    ) -> bool {
        if policy.reference_list_association != crate::policy::ReferenceListAssociation::Required {
            return true;
        }
        let kind = if target.has_tag_name((XMLENC_NS, "EncryptedKey")) {
            ReferenceKind::Key
        } else {
            ReferenceKind::Data
        };
        let semantics = policy.transforms.same_document_id_semantics;
        // A reference names the target by the value of one of its attributes
        // or, when empty, as the document element. The document's IDs are
        // indexed only for a list that may name it, not for every other key.
        let may_name = |uri: &String| {
            uri.is_empty()
                || target
                    .attributes()
                    .any(|attribute| reference_targets_id(uri, attribute.value(), semantics))
        };
        if !self.of_kind(kind).iter().any(may_name) {
            return false;
        }
        let resolver = crate::xmldsig::uri::UriReferenceResolver::with_id_registrations(
            target.document(),
            id_attributes,
        )
        .with_same_document_id_semantics(semantics);
        self.of_kind(kind)
            .iter()
            .any(|uri| resolver.same_document_reference_targets(uri, target.id()))
    }
}

fn reference_targets_id(
    uri: &str,
    id: &str,
    semantics: crate::policy::SameDocumentIdSemantics,
) -> bool {
    let Some(fragment) = uri.strip_prefix('#') else {
        return false;
    };
    // Share XMLDSig's XPointer grammar rather than treating every fragment as
    // an ID string; XMLEnc §3.6 uses URI references for both object classes.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
    let Ok(fragment) =
        crate::xmldsig::uri::UriReferenceResolver::normalize_fragment(fragment, None, semantics)
    else {
        return false;
    };
    crate::xmldsig::uri::UriReferenceResolver::id_fragment(&fragment, semantics)
        .is_some_and(|(target, _)| target == id)
}

fn compatible_decryption_key_candidates(
    algorithm: DataEncryptionAlgorithm,
    mut keys: Vec<crate::provider::RecoveredContentKey>,
) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
    let mut accepted = 0;
    let mut last_error = None;
    for index in 0..keys.len() {
        let key = &keys[index];
        match validate_content_key_len(algorithm, key.key_len()) {
            Ok(())
                if !keys[..accepted]
                    .iter()
                    .any(|existing| existing.same_candidate(key)) =>
            {
                // Accepted entries form a stable prefix. Swapping an earlier
                // rejected slot never moves an unvisited entry, and avoids a
                // second allocation without changing candidate precedence.
                keys.swap(accepted, index);
                accepted += 1;
            }
            Ok(()) => {}
            Err(error) => last_error = Some(error),
        }
    }
    keys.truncate(accepted);
    if keys.is_empty() {
        return Err(last_error.unwrap_or(XmlEncError::KeyNotFound));
    }
    Ok(keys)
}

fn validate_decryption_key_candidates(
    algorithm: DataEncryptionAlgorithm,
    actual: usize,
) -> Result<(), XmlEncError> {
    let maximum = crate::hard_limits::KEY_CANDIDATE_CEILING;
    if actual > maximum {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::KEY_CANDIDATES,
            maximum,
            actual,
        }
        .into());
    }
    if actual > 1 && !algorithm.is_authenticated() {
        return Err(XmlEncError::AmbiguousKeyCandidates { algorithm, actual });
    }
    Ok(())
}

/// The OAEP digest and MGF1 digest a key transport selected, defaults
/// included, once the policy admitted both.
#[derive(Debug, Clone, Copy)]
pub(super) struct AdmittedOaep {
    digest: OaepDigestAlgorithm,
    mgf_digest: OaepDigestAlgorithm,
}

fn validate_encrypted_key_policy(
    encrypted_key: &EncryptedKey,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<Option<AdmittedOaep>, XmlEncError> {
    validate_key_encryption_method_policy(&encrypted_key.encryption_method, policy)
}

/// Validate an RSA recovery key against the decryption `policy` and return
/// the width of the ciphertexts it recovers.
///
/// # Errors
/// Returns the policy's refusal of the key's modulus or exponent.
pub fn validate_key_recovery_key(
    key: &dyn crate::provider::KeyRecoveryKey,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<usize, XmlEncError> {
    Ok(policy.rsa_keys.validate_public_metadata(
        "decryption",
        key.rsa_modulus_bits(),
        key.rsa_public_exponent(),
    )?)
}

/// The RSA-OAEP parameters of the key transport `method`, defaults
/// included, once the decryption `policy` admitted the transport and its
/// digests; `None` for an admitted RSAES-PKCS1-v1_5 transport or key wrap.
///
/// # Errors
/// Returns an invalid or unsupported method, or the policy's refusal.
pub fn admit_key_transport_method(
    method: &super::EncryptionMethod,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<Option<RsaOaepParameters>, XmlEncError> {
    let Some(AdmittedOaep { digest, mgf_digest }) =
        validate_key_encryption_method_policy(method, policy)?
    else {
        return Ok(None);
    };
    Ok(Some(RsaOaepParameters {
        algorithm: KeyTransportAlgorithm::from_uri(&method.algorithm)?,
        digest,
        mgf_digest,
        label: method.oaep_params.clone().unwrap_or_default(),
    }))
}

/// Check a key transport or wrap method against `policy`; an RSA-OAEP
/// transport also returns the digests it admitted.
pub(super) fn validate_key_encryption_method_policy(
    method: &super::EncryptionMethod,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<Option<AdmittedOaep>, XmlEncError> {
    method.validate_structure()?;
    let uri = &method.algorithm;
    if let Ok(transport) = KeyTransportAlgorithm::from_uri(uri) {
        // The refusal names the URI the document carries.
        policy
            .check_key_transport_algorithm(transport)
            .map_err(|_| crate::policy::PolicyViolation::Algorithm {
                operation: "decryption",
                algorithm: uri.clone(),
            })?;
        #[cfg(feature = "legacy-algorithms")]
        if transport == KeyTransportAlgorithm::RsaPkcs1v15 {
            return Ok(None);
        }
        let digest = parse_oaep_digest(method.oaep_digest.as_deref())?;
        let mgf_digest = parse_oaep_mgf_digest(method.mgf_algorithm.as_deref())?;
        let selected_algorithms = [
            (
                digest,
                method.oaep_digest.as_deref().unwrap_or(digest.uri()),
            ),
            (
                mgf_digest,
                method
                    .mgf_algorithm
                    .as_deref()
                    .unwrap_or(mgf_digest.mgf_uri().ok_or_else(|| {
                        XmlEncError::InvalidStructure(
                            "OAEP mask digest has no XML Encryption identifier".into(),
                        )
                    })?),
            ),
        ];
        for (selected, wire_uri) in selected_algorithms {
            if selected.requires_explicit_permission()
                && !policy
                    .oaep_digests
                    .as_ref()
                    .is_some_and(|allowed| allowed.contains(&selected))
            {
                return Err(crate::policy::PolicyViolation::Algorithm {
                    operation: "decryption",
                    algorithm: wire_uri.to_owned(),
                }
                .into());
            }
            if policy
                .oaep_digests
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&selected))
            {
                return Err(crate::policy::PolicyViolation::Algorithm {
                    operation: "decryption",
                    algorithm: wire_uri.to_owned(),
                }
                .into());
            }
        }
        Ok(Some(AdmittedOaep { digest, mgf_digest }))
    } else {
        let wrap = KeyWrapAlgorithm::from_uri(uri)?;
        // The refusal names the URI the document carries.
        policy.check_key_wrap_algorithm(wrap).map_err(|_| {
            crate::policy::PolicyViolation::Algorithm {
                operation: "decryption",
                algorithm: uri.clone(),
            }
        })?;
        Ok(None)
    }
}

fn validate_content_framing_before_resolution(
    algorithm: DataEncryptionAlgorithm,
    ciphertext_len: usize,
    encrypted_keys: &[EncryptedKey],
    policy: &crate::policy::DecryptionPolicy,
) -> Result<(), XmlEncError> {
    let Err(framing_error) = validate_ciphertext_framing(algorithm, ciphertext_len) else {
        return Ok(());
    };

    // If no embedded key uses a supported transport, that envelope error is
    // more specific than content framing: the ciphertext cannot be interpreted
    // under any supported key path. This inspection performs no key resolution
    // and never dispatches malformed content to a cryptographic provider.
    if !encrypted_keys.is_empty() {
        let mut last_key_error = None;
        for encrypted_key in encrypted_keys {
            match validate_encrypted_key_policy(encrypted_key, policy) {
                Ok(_) => return Err(framing_error),
                Err(error) => last_key_error = Some(error),
            }
        }
        if let Some(error) = last_key_error {
            return Err(error);
        }
    }
    Err(framing_error)
}

fn validate_typed_cipher_values(
    encrypted: &EncryptedData,
    algorithm: DataEncryptionAlgorithm,
    maximum_plaintext: usize,
    maximum_cipher_values: usize,
) -> Result<(), XmlEncError> {
    let maximum_ciphertext = algorithm
        .ciphertext_len_for_plaintext(maximum_plaintext)
        .ok_or(XmlEncError::InvalidEncryptionConfig(
            "ciphertext size overflow".into(),
        ))?;
    let projected = validate_cipher_data_len(&encrypted.cipher_data, maximum_ciphertext)?;
    if projected > maximum_ciphertext {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_PLAINTEXT_BYTES,
            maximum: maximum_plaintext,
            actual: projected.saturating_sub(algorithm.minimum_ciphertext_len()),
        }
        .into());
    }

    let mut aggregate_encoded = cipher_data_storage_len(&encrypted.cipher_data);
    if aggregate_encoded > maximum_cipher_values {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
            maximum: maximum_cipher_values,
            actual: aggregate_encoded,
        }
        .into());
    }

    let maximum_wrapped_key = projected_decoded_len_for_encoded_len(MAX_CIPHER_VALUE_BASE64_LEN);
    validate_encapsulation_cipher_values(
        &encrypted.encapsulation_methods,
        maximum_cipher_values,
        &mut aggregate_encoded,
    )?;
    validate_wrapped_cipher_values(
        &encrypted.encrypted_keys,
        maximum_wrapped_key,
        maximum_cipher_values,
        &mut aggregate_encoded,
    )
}

fn validate_wrapped_cipher_values(
    keys: &[EncryptedKey],
    maximum_wrapped_key: usize,
    maximum_cipher_values: usize,
    aggregate_encoded: &mut usize,
) -> Result<(), XmlEncError> {
    for encrypted_key in keys {
        validate_cipher_data_len(&encrypted_key.cipher_data, maximum_wrapped_key)?;
        *aggregate_encoded =
            aggregate_encoded.saturating_add(cipher_data_storage_len(&encrypted_key.cipher_data));
        if *aggregate_encoded > maximum_cipher_values {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
                maximum: maximum_cipher_values,
                actual: *aggregate_encoded,
            }
            .into());
        }
        validate_encapsulation_cipher_values(
            &encrypted_key.sources.encapsulation_methods,
            maximum_cipher_values,
            aggregate_encoded,
        )?;
        validate_wrapped_cipher_values(
            &encrypted_key.sources.encrypted_keys,
            maximum_wrapped_key,
            maximum_cipher_values,
            aggregate_encoded,
        )?;
    }
    Ok(())
}

fn validate_encapsulation_cipher_values(
    methods: &[crate::key_establishment::EncapsulationMechanism],
    maximum: usize,
    aggregate: &mut usize,
) -> Result<(), XmlEncError> {
    for method in methods {
        // Match XML parsing's encoded CipherValue accounting, even though
        // typed descriptors retain decoded public ciphertext bytes.
        let encoded = method.ciphertext.len().div_ceil(3).checked_mul(4);
        let total = encoded.and_then(|encoded| aggregate.checked_add(encoded));
        let total = total.ok_or(crate::policy::PolicyViolation::ResourceLimitExceeded {
            resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
            maximum,
        })?;
        if total > maximum {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
                maximum,
                actual: total,
            }
            .into());
        }
        *aggregate = total;
    }
    Ok(())
}

fn cipher_data_storage_len(cipher: &super::CipherData) -> usize {
    match cipher {
        super::CipherData::Value { value } => value.len(),
        super::CipherData::Bytes(bytes) => bytes.len(),
        super::CipherData::Reference { .. } => 0,
    }
}

fn validate_cipher_data_len(
    cipher: &super::CipherData,
    maximum: usize,
) -> Result<usize, XmlEncError> {
    match cipher {
        super::CipherData::Value { value } => validate_cipher_value_len(value, maximum),
        super::CipherData::Bytes(bytes) if bytes.len() <= maximum => Ok(bytes.len()),
        super::CipherData::Bytes(bytes) => Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
            maximum,
            actual: bytes.len(),
        }
        .into()),
        super::CipherData::Reference { .. } => Ok(0),
    }
}

fn validate_cipher_value_len(value: &str, maximum_decoded: usize) -> Result<usize, XmlEncError> {
    if value.len() > MAX_CIPHER_VALUE_BASE64_LEN {
        return Err(XmlEncError::InvalidStructure(format!(
            "CipherValue exceeds {MAX_CIPHER_VALUE_BASE64_LEN}-byte limit"
        )));
    }
    Ok(projected_decoded_len(value).min(maximum_decoded.saturating_add(1)))
}

fn projected_decoded_len(value: &str) -> usize {
    let padding = value
        .as_bytes()
        .iter()
        .rev()
        .take(2)
        .take_while(|byte| **byte == b'=')
        .count();
    projected_decoded_len_for_encoded_len(value.len()).saturating_sub(padding)
}

fn projected_decoded_len_for_encoded_len(encoded_len: usize) -> usize {
    encoded_len
        .checked_add(3)
        .map(|length| length / 4)
        .and_then(|quanta| quanta.checked_mul(3))
        .unwrap_or(usize::MAX)
}

pub(crate) fn validate_key_len(
    algorithm: DataEncryptionAlgorithm,
    key: &[u8],
) -> Result<(), XmlEncError> {
    validate_content_key_len(algorithm, key.len())
}

fn validate_content_key_len(
    algorithm: DataEncryptionAlgorithm,
    actual: usize,
) -> Result<(), XmlEncError> {
    if actual == algorithm.key_len() {
        Ok(())
    } else {
        Err(XmlEncError::InvalidKeySize {
            algorithm,
            expected: algorithm.key_len(),
            actual,
        })
    }
}

fn validate_possible_plaintext_len(
    algorithm: DataEncryptionAlgorithm,
    ciphertext_len: usize,
    maximum: usize,
) -> Result<(), XmlEncError> {
    // CBC's minimum includes an IV and one padded block; using that
    // maximum-padding case yields the safe pre-decryption plaintext lower bound.
    let framing = algorithm.minimum_ciphertext_len();
    validate_plaintext_len(ciphertext_len.saturating_sub(framing), maximum)
}

fn validate_provider_plaintext_len(
    algorithm: DataEncryptionAlgorithm,
    ciphertext_len: usize,
    plaintext_len: usize,
) -> Result<(), XmlEncError> {
    use crate::provider::{ProviderError, ProviderOperation};

    match algorithm.cbc_block_len() {
        None => {
            let expected = ciphertext_len - algorithm.minimum_ciphertext_len();
            if plaintext_len != expected {
                return Err(ProviderError::InvalidOutputSize {
                    operation: ProviderOperation::Decrypt,
                    expected,
                    actual: plaintext_len,
                }
                .into());
            }
        }
        Some(block) => {
            let padded_len = ciphertext_len - block;
            let minimum = padded_len - block;
            let maximum = padded_len - 1;
            if !(minimum..=maximum).contains(&plaintext_len) {
                return Err(ProviderError::InvalidOutputSizeRange {
                    operation: ProviderOperation::Decrypt,
                    minimum,
                    maximum,
                    actual: plaintext_len,
                }
                .into());
            }
        }
    }
    Ok(())
}

fn validate_plaintext_len(actual: usize, maximum: usize) -> Result<(), XmlEncError> {
    if actual <= maximum {
        Ok(())
    } else {
        Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_PLAINTEXT_BYTES,
            maximum,
            actual,
        }
        .into())
    }
}

/// Why no candidate key yielded the content. The stage tells whether a key was
/// the content's; the error alone does not, since a provider fails in both.
enum CandidateFailure {
    /// No key decrypted the content.
    NotDecrypted(XmlEncError),
    /// A key decrypted the content and what it yielded was refused, or the
    /// operation cannot go on with any key.
    AfterDecryption(XmlEncError),
}

impl CandidateFailure {
    fn into_error(self) -> XmlEncError {
        match self {
            Self::NotDecrypted(error) | Self::AfterDecryption(error) => error,
        }
    }
}

fn map_data_decryption_error(
    algorithm: DataEncryptionAlgorithm,
    ciphertext_len: usize,
    error: crate::provider::ProviderError,
) -> XmlEncError {
    use crate::provider::ProviderError;

    match error {
        ProviderError::AuthenticationFailed if algorithm.is_authenticated() => {
            XmlEncError::AeadAuthenticationFailed
        }
        ProviderError::InvalidInput(crate::provider::ProviderInputError::AesGcmFraming)
            if algorithm.cbc_block_len().is_none() =>
        {
            XmlEncError::DataTooShort {
                algorithm: "AES-GCM",
                minimum: 28,
                actual: ciphertext_len,
            }
        }
        error @ ProviderError::InvalidInput(crate::provider::ProviderInputError::AesCbcFraming)
            if algorithm.cbc_block_len().is_some() =>
        {
            match super::types::validate_ciphertext_framing(algorithm, ciphertext_len) {
                Err(error) => error,
                Ok(()) => XmlEncError::Provider(error),
            }
        }
        ProviderError::InvalidInput(crate::provider::ProviderInputError::AesCbcCiphertext)
            if algorithm.cbc_block_len().is_some() =>
        {
            XmlEncError::InvalidPadding
        }
        error => XmlEncError::Provider(error),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the fixtures parse, encrypt and decrypt under their keys and policies; an unexpected outcome is the test's failure"
)]
mod tests {
    #[test]
    fn a_counted_decryption_refused_early_keeps_the_inherited_ending() {
        // A decryption refused before it reads anything (the node is no
        // EncryptedData) reports how the operation's reads had ended before
        // it, so a part continuing after it still sees that refusal.
        let document = crate::XmlDocument::parse("<root/>").expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let ended = crate::xmldsig::ReadsEnded {
            limit: Some((
                crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                10,
                11,
            )),
            #[cfg(feature = "xslt")]
            stylesheets: false,
        };
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let mut spent = crate::xmldsig::ChainUsage::default();
        let outcome = super::DecryptContext::new(&resolver)
            .reads_ended(ended)
            .decrypt_in_document_counting(&document, root, &mut spent);
        assert!(outcome.is_err(), "the root is no EncryptedData");
        assert_eq!(spent.reads_ended, ended);
    }

    #[test]
    fn a_listing_reports_an_inherited_refusal_rather_than_a_missing_resource() {
        // An earlier part's limit refusal ends every read of the operation:
        // a ciphertext the caller has not supplied is not offered for
        // fetching, since supplying it would be refused all the same.
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"/></xenc:CipherData></xenc:EncryptedData>"#;
        let document = crate::XmlDocument::parse(xml).expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let ended = crate::xmldsig::ReadsEnded {
            limit: Some((
                crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                10,
                11,
            )),
            #[cfg(feature = "xslt")]
            stylesheets: false,
        };
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let listed = super::DecryptContext::new(&resolver)
            .policy(policy)
            .reads_ended(ended)
            .needed_resources(&document, root);
        assert!(
            matches!(
                listed,
                Err(super::XmlEncError::Transform(
                    crate::xmldsig::TransformError::Policy(
                        crate::policy::PolicyViolation::ResourceLimit { .. }
                    )
                ))
            ),
            "{listed:?}"
        );
    }

    // The supplied resource a counted decryption reads leaves the operation's
    // shared reservation too: its octets are charged in the decryption's
    // count, so a later part neither reserves them again nor sees less room,
    // whether the build runs stylesheets or not.
    #[cfg(feature = "std")]
    #[test]
    fn a_counted_decryption_releases_what_it_read_from_the_shared_reservation() {
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"/></xenc:CipherData></xenc:EncryptedData>"#;
        let document = crate::XmlDocument::parse(xml).expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let resources = std::collections::BTreeMap::from([
            ("urn:cipher".to_owned(), vec![0; 32]),
            ("urn:other".to_owned(), vec![0; 4]),
        ]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let mut spent = crate::xmldsig::ChainUsage {
            supplied_reservation: crate::xmldsig::SuppliedReservation::reserving(&resources),
            ..crate::xmldsig::ChainUsage::default()
        };
        // The ciphertext is no valid one; the read happens all the same.
        let _ = super::DecryptContext::new(&resolver)
            .shared_policy(std::sync::Arc::new(policy))
            .external_resources(&resources)
            .decrypt_in_document_counting(&document, root, &mut spent);
        assert_eq!(spent.external_resource_bytes, 32);
        assert_eq!(spent.supplied_reservation.bytes(), 4);

        // The reservation handed in through the builder alone, with a fresh
        // report, is the one the decryption settles its reads in too.
        let reservation = crate::xmldsig::SuppliedReservation::reserving(&resources);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        let mut spent = crate::xmldsig::ChainUsage::default();
        let _ = super::DecryptContext::new(&resolver)
            .shared_policy(std::sync::Arc::new(policy))
            .external_resources(&resources)
            .supplied_read_in(&reservation)
            .decrypt_in_document_counting(&document, root, &mut spent);
        assert_eq!(spent.external_resource_bytes, 32);
        assert_eq!(reservation.bytes(), 4);
    }

    // A supplied ciphertext past the per-resource limit is refused, and the
    // refusal charges all its octets within the total: the report and the
    // operation's reservation agree, so the reservation holds it no longer.
    #[cfg(feature = "std")]
    #[test]
    fn a_counted_decryption_settles_a_refused_read_it_charged() {
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"/></xenc:CipherData></xenc:EncryptedData>"#;
        let document = crate::XmlDocument::parse(xml).expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let resources = std::collections::BTreeMap::from([("urn:cipher".to_owned(), vec![0; 9])]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        policy.resources.max_external_resource_bytes = 8;
        policy.resources.max_external_resource_total_bytes = 10;
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let mut spent = crate::xmldsig::ChainUsage {
            supplied_reservation: crate::xmldsig::SuppliedReservation::reserving(&resources),
            ..crate::xmldsig::ChainUsage::default()
        };
        let outcome = super::DecryptContext::new(&resolver)
            .shared_policy(std::sync::Arc::new(policy))
            .external_resources(&resources)
            .decrypt_in_document_counting(&document, root, &mut spent);
        assert!(
            outcome.is_err(),
            "the ciphertext passes the per-resource limit"
        );
        assert_eq!(spent.external_resource_bytes, 9);
        assert_eq!(spent.supplied_reservation.bytes(), 0);
        assert!(spent.supplied_reservation.was_read("urn:cipher"));
    }

    // A stylesheet source that panics after the ciphertext and an included
    // module were read unwinds the decryption; a caller that catches the
    // panic and goes on still finds those reads, and the parse and XSLT work
    // before them, in what the counted decryption reports.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_counted_decryption_a_stylesheet_source_unwinds_keeps_its_usage() {
        struct PanicsAfterModule;
        impl crate::xmldsig::StylesheetResources for PanicsAfterModule {
            fn read(
                &self,
                uri: &str,
                _: crate::xmldsig::StylesheetResourcePurpose,
                _: usize,
            ) -> Result<crate::xmldsig::StylesheetResource, crate::xmldsig::StylesheetResourceRefused>
            {
                assert_eq!(uri, "urn:module", "the source panics only after the module");
                Ok(crate::xmldsig::StylesheetResource::Found(
                    br#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template name="unused"/></xsl:stylesheet>"#.to_vec(),
                ))
            }
        }
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"><xenc:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="urn:module"/><xsl:template match="/"><xsl:value-of select="count(document('urn:panic'))"/></xsl:template></xsl:stylesheet></ds:Transform></xenc:Transforms></xenc:CipherReference></xenc:CipherData></xenc:EncryptedData>"#;
        let document = crate::XmlDocument::parse(xml).expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let resources =
            std::collections::BTreeMap::from([("urn:cipher".to_owned(), b"<c/>".to_vec())]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        policy.uris.stylesheet_resources = crate::xmldsig::UriTypeSet::ALL;
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let source: std::sync::Arc<dyn crate::xmldsig::StylesheetResources> =
            std::sync::Arc::new(PanicsAfterModule);
        let mut spent = crate::xmldsig::ChainUsage::default();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::DecryptContext::new(&resolver)
                .shared_policy(std::sync::Arc::new(policy))
                .external_resources(&resources)
                .stylesheet_resources(&source)
                .decrypt_in_document_counting(&document, root, &mut spent)
                .map(drop)
        }));
        let panic = unwound.expect_err("the source panics on urn:panic");
        assert!(
            panic
                .downcast_ref::<String>()
                .is_some_and(|message| message.contains("urn:panic")),
            "the panic is the source's"
        );
        // The ciphertext's four octets and the module's were transferred.
        assert!(spent.external_resource_bytes > 4, "{spent:?}");
        assert!(spent.xml_parse_work_bytes > 0, "{spent:?}");
    }

    // A counted decryption continues the XSLT work an earlier part of its
    // operation spent kind by kind: a kind that part used up refuses this
    // part's stylesheet when it needs that kind, one it did not touch leaves
    // the whole maximum, and the report holds this part's work alone.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_counted_decryption_continues_the_earlier_xslt_work_by_kind() {
        let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:cipher"><xenc:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><o/></xsl:template></xsl:stylesheet></ds:Transform></xenc:Transforms></xenc:CipherReference></xenc:CipherData></xenc:EncryptedData>"#;
        let document = crate::XmlDocument::parse(xml).expect("owned XML fixture parses");
        let root = document.with_view(|view| {
            view.identity_of(view.document().root_element())
                .expect("a node of the view")
        });
        let resources =
            std::collections::BTreeMap::from([("urn:cipher".to_owned(), b"<c/>".to_vec())]);
        let resolver = super::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
        let maximum = crate::policy::DecryptionPolicy::default()
            .resources
            .max_xslt_work;
        let run = |prior: crate::xmldsig::XsltUsage| {
            let mut policy = crate::policy::DecryptionPolicy::default();
            policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
            let mut spent = crate::xmldsig::ChainUsage {
                xslt: prior,
                ..crate::xmldsig::ChainUsage::default()
            };
            let outcome = super::DecryptContext::new(&resolver)
                .shared_policy(std::sync::Arc::new(policy))
                .external_resources(&resources)
                .decrypt_in_document_counting(&document, root, &mut spent);
            (outcome, spent.xslt)
        };
        // The template applications an earlier part used up refuse the
        // stylesheet, which applies one.
        let mut used_up = crate::xmldsig::XsltUsage::default();
        used_up.work[4] = maximum;
        let (refused, _) = run(used_up);
        assert!(
            matches!(
                refused,
                Err(super::XmlEncError::Transform(
                    crate::xmldsig::TransformError::Policy(
                        crate::policy::PolicyViolation::ResourceLimit { .. }
                    )
                ))
            ),
            "{refused:?}"
        );
        // Messages it never sends leave the stylesheet its whole maximum; the
        // ciphertext is no valid one, so the decryption fails after it ran,
        // and the report holds this part's work, not the earlier messages.
        let mut messages = crate::xmldsig::XsltUsage::default();
        messages.work[8] = maximum;
        let (_, reported) = run(messages);
        assert_eq!(reported.work[8], 0, "{reported:?}");
        assert!(reported.work[4] > 0, "the stylesheet ran: {reported:?}");
    }

    #[test]
    fn a_shared_key_is_offered_as_the_callers_own_object() {
        // A caller that keeps its key object, as an encryption method of the
        // C library does, has the core decrypt with that object: every
        // candidate offered is the same storage, and taking the octets out of
        // one leaves the caller's in place.
        use super::DecryptionKeyResolver;
        let key = std::sync::Arc::new(zeroize::Zeroizing::new(vec![0x63; 16]));
        let algorithm = super::DataEncryptionAlgorithm::Aes128Gcm;
        let resolver =
            super::SymmetricKeyDecryptor::shared(std::sync::Arc::clone(&key), algorithm.key_kind());
        let mut offered = resolver
            .resolve_content_keys_with_policy(
                crate::provider::default_provider(),
                algorithm,
                None,
                &crate::policy::DecryptionPolicy::default(),
                &mut super::KeyCandidateBudget::for_operation(),
            )
            .expect("the key is offered");
        let candidate = offered.pop().expect("one candidate");
        assert!(offered.is_empty());
        assert_eq!(candidate.bytes().as_ptr(), key.as_ptr());
        assert_eq!(candidate.key_len(), 16);
        assert_eq!(candidate.into_key().expect("octets"), [0x63; 16]);
        assert_eq!(key.as_slice(), [0x63; 16]);
    }

    #[test]
    fn owned_secret_wipe_reuses_storage_and_preserves_independent_clones() {
        // Ownership transfer and wiping must not introduce an extra secret copy.
        use zeroize::Zeroize;
        let bytes = vec![0x63; 32];
        let pointer = bytes.as_ptr();
        let capacity = bytes.capacity();
        let mut direct = super::SymmetricKeyDecryptor::new(bytes);
        assert_eq!(direct.key.as_ptr(), pointer);
        assert_eq!(direct.key.capacity(), capacity);
        let mut clone = direct.clone();
        assert_eq!(clone.key.as_ptr(), pointer);
        direct.zeroize();
        assert_eq!(direct.key.as_slice(), b"");
        assert_eq!(clone.key.as_slice(), [0x63; 32]);
        // The last holder wipes the storage itself.
        clone.zeroize();
        assert_eq!(clone.key.as_ptr(), pointer);
        assert_eq!(clone.key.as_slice(), b"");

        let bytes = vec![0x74; 32];
        let pointer = bytes.as_ptr();
        let mut owned = super::KekDecryptor::new(bytes);
        assert_eq!(owned.kek.as_ptr(), pointer);
        let clone = owned.clone();
        owned.zeroize();
        assert!(matches!(&owned.kek, std::borrow::Cow::Owned(bytes) if bytes.is_empty()));
        assert_eq!(clone.kek.as_ref(), &[0x74; 32]);

        let bytes = [0x85; 32];
        let mut borrowed = super::KekDecryptor::borrowed(&bytes);
        borrowed.zeroize();
        assert!(matches!(&borrowed.kek, std::borrow::Cow::Borrowed(_)));
        assert_eq!(borrowed.kek.as_ptr(), bytes.as_ptr());
        assert_eq!(borrowed.kek.as_ref(), &bytes);
    }

    #[test]
    fn raw_chacha_cannot_select_keys_or_confirm_kem_decapsulation() {
        // Successful stream decryption is not evidence that a key is correct.
        let algorithm = super::DataEncryptionAlgorithm::ChaCha20;
        assert!(matches!(
            super::validate_decryption_key_candidates(algorithm, 2),
            Err(super::XmlEncError::AmbiguousKeyCandidates { actual: 2, .. })
        ));
        assert!(
            crate::policy::KeyEstablishmentPolicy::default()
                .check_kem_content(algorithm)
                .is_err()
        );
        let externally_authenticated = crate::policy::KeyEstablishmentPolicy {
            kem_content_authentication:
                crate::policy::KemContentAuthentication::ExternalAuthenticated,
            ..Default::default()
        };
        assert!(
            externally_authenticated
                .check_kem_content(algorithm)
                .is_ok()
        );
        for authenticated in [
            super::DataEncryptionAlgorithm::Aes128Gcm,
            super::DataEncryptionAlgorithm::ChaCha20Poly1305,
        ] {
            assert!(super::validate_decryption_key_candidates(authenticated, 2).is_ok());
            assert!(
                crate::policy::KeyEstablishmentPolicy::default()
                    .check_kem_content(authenticated)
                    .is_ok()
            );
        }
    }

    #[test]
    fn raw_chacha_public_decryption_rejects_distinct_candidate_keys() {
        // A wrong key still produces bytes: the public boundary must reject
        // ambiguity rather than return the first candidate's arbitrary plaintext.
        let algorithm = DataEncryptionAlgorithm::ChaCha20;
        let encrypted = super::super::EncryptedDataBuilder::new(algorithm)
            .policy(crate::policy::EncryptionPolicy {
                data_algorithms: Some([algorithm].into()),
                ..Default::default()
            })
            .chacha_parameters(super::super::ChaChaParameters {
                nonce: Some([1; 12]),
                counter: Some(1_u32.to_le_bytes()),
                aad: None,
            })
            .direct_key([7; 32])
            .encrypt_binary(b"payload")
            .expect("explicitly permitted raw ChaCha encryption");
        let resolver = CandidateResolver {
            keys: vec![vec![1; 32], vec![7; 32]],
        };
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(crate::policy::DecryptionPolicy {
                    data_algorithms: Some([algorithm].into()),
                    ..Default::default()
                })
                .decrypt(&encrypted.encrypted_data_xml),
            Err(XmlEncError::AmbiguousKeyCandidates { actual: 2, .. })
        ));
    }

    #[test]
    fn typed_reference_association_obeys_id_semantics() {
        // A typed decryption input must not bypass the URI policy enforced by
        // the retained-document path, including escaping and Visa3D opt-in.
        use crate::policy::SameDocumentIdSemantics as Semantics;
        for semantics in [
            Semantics::Specification,
            Semantics::XmlSecBarename,
            Semantics::XmlSecVisa3d,
        ] {
            assert!(!super::reference_targets_id("#", "", semantics));
        }
        assert!(super::reference_targets_id(
            "#tar%67et",
            "target",
            Semantics::Specification
        ));
        assert!(super::reference_targets_id(
            "#xpointer(id('target'))",
            "target",
            Semantics::Specification
        ));
        assert!(!super::reference_targets_id(
            "#123",
            "123",
            Semantics::Specification
        ));
        assert!(super::reference_targets_id(
            "#123",
            "123",
            Semantics::XmlSecVisa3d
        ));
        assert!(!super::reference_targets_id(
            "#xpointer(id('a' or 'b'))",
            "a' or 'b",
            Semantics::Specification
        ));
    }
    #[cfg(feature = "legacy-algorithms")]
    #[test]
    fn legacy_cbc_rejects_ambiguous_candidates_before_decryption() {
        // CBC has no authentication tag: selecting a candidate by padding
        // success is unsafe for DES and AES-192 just as for existing AES modes.
        for algorithm in [
            super::DataEncryptionAlgorithm::TripleDesCbc,
            super::DataEncryptionAlgorithm::Aes192Cbc,
        ] {
            assert!(matches!(
                super::validate_decryption_key_candidates(algorithm, 2),
                Err(super::XmlEncError::AmbiguousKeyCandidates { actual: 2, .. })
            ));
        }
    }
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::rsa_encoding::RsaPrivateKeyEncoding as _;
    use aes_gcm::{
        Aes128Gcm,
        aead::{AeadInOut, KeyInit},
    };
    use aes_kw::KwAes128;
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use rsa::{Oaep, PublicKey as RsaPublicKey};
    use sha1::Sha1;
    use sha2::{Sha256, Sha384};

    use super::*;
    use crate::xmlenc::{CipherData, EncryptionMethod};

    // Late-bound view lifetimes, as `with_view` requires of its callback.
    fn view_node_count(view: crate::document::DocumentView<'_>) -> usize {
        view.node_count()
    }

    fn view_max_depth(view: crate::document::DocumentView<'_>) -> usize {
        view.max_depth()
    }

    /// An `EncryptionMethod` naming only `algorithm`.
    fn method(algorithm: &str) -> EncryptionMethod {
        EncryptionMethod {
            chacha: None,
            algorithm: algorithm.into(),
            key_size_bits: None,
            oaep_digest: None,
            mgf_algorithm: None,
            oaep_params: None,
        }
    }

    /// Typed `EncryptedData` holding only inline `ciphertext` for `algorithm`.
    fn inline_data(algorithm: DataEncryptionAlgorithm, ciphertext: &[u8]) -> EncryptedData {
        EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: method(algorithm.uri()),
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(ciphertext),
            },
        }
    }

    struct RecipientKeyResolver {
        recipient: &'static str,
        key: Vec<u8>,
    }

    struct CountingResolver {
        candidate_calls: Cell<usize>,
        key: Vec<u8>,
    }

    struct AllCallsResolver {
        calls: Cell<usize>,
        key: Vec<u8>,
    }

    struct CandidateResolver {
        keys: Vec<Vec<u8>>,
    }

    #[test]
    fn policy_unaware_recipient_resolver_is_not_dispatched() {
        // An already-recovered AES key cannot prove that its RSA source met
        // the operation's minimum. Reject the legacy recipient path before
        // lookup, while keeping direct symmetric resolution available.
        struct LegacyRecipient {
            recipient_calls: Cell<usize>,
            key: Vec<u8>,
        }
        impl DecryptionKeyResolver for LegacyRecipient {
            fn resolve_key(
                &self,
                _provider: &dyn crate::provider::CryptoProvider,
                _algorithm: DataEncryptionAlgorithm,
                encrypted_key: Option<&EncryptedKey>,
            ) -> Result<Vec<u8>, XmlEncError> {
                if encrypted_key.is_none() {
                    return Err(XmlEncError::KeyNotFound);
                }
                self.recipient_calls.set(self.recipient_calls.get() + 1);
                Ok(self.key.clone())
            }
        }
        let resolver = LegacyRecipient {
            recipient_calls: Cell::new(0),
            key: vec![0x63; 16],
        };
        let encrypted = encrypted_data_with_recipients(
            &resolver.key,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );
        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::KeyNotFound)
        ));
        assert_eq!(resolver.recipient_calls.get(), 0);

        let direct = SymmetricKeyDecryptor::new(resolver.key.clone());
        let mut budget = KeyCandidateBudget::with_limit(1);
        assert!(matches!(
            resolver.resolve_key_candidates_with_policy(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                encrypted.encrypted_keys.first(),
                &crate::policy::DecryptionPolicy::default(),
                &mut budget,
            ),
            Err(XmlEncError::KeyNotFound)
        ));
        assert_eq!(budget.remaining(), 1, "no recipient work was performed");
        assert_eq!(
            DecryptContext::new(&direct)
                .decrypt_data(&encrypted)
                .expect("direct AES does not require RSA metadata")
                .output,
            DecryptedContent::Bytes(b"payload".to_vec())
        );
    }

    #[test]
    fn document_decryption_initial_parse_uses_the_policy_work_budget() {
        // Candidate retries and replacement validation must inherit the same
        // allowance consumed by the caller document's initial parse.
        let xml = "<root/>";
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_parse_work_bytes: 0,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        let resolver = SymmetricKeyDecryptor::new([0_u8; 16]);

        let error = DecryptContext::new(&resolver)
            .policy(policy)
            .decrypt_document(xml, None)
            .expect_err("a zero parse-work budget must reject the input parse");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_PARSE_WORK_BYTES,
                maximum: 0,
                actual,
            }) if actual == xml.len()
        ));
    }

    struct AggregateRecipientResolver {
        attempts: Cell<usize>,
        key: Vec<u8>,
    }

    struct AssociationRecordingResolver {
        visited: RefCell<Vec<String>>,
        key: Vec<u8>,
    }

    struct OrderedRecipientResolver {
        wrong: Vec<u8>,
        correct: Vec<u8>,
    }

    struct DirectAndRecipientResolver {
        direct: Vec<u8>,
        recipient: Vec<u8>,
    }

    struct FailingDirectResolver {
        recipient: Vec<u8>,
    }

    struct PolicyRejectingDirectResolver {
        recipient: Vec<u8>,
    }

    struct MislabelledExhaustionResolver {
        direct: Vec<u8>,
    }

    impl DecryptionKeyResolver for DirectAndRecipientResolver {
        fn resolve_key_candidates_with_policy(
            &self,
            provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys simulate source ordering, not RSA recovery.
            policy.validate()?;
            self.resolve_key_candidates(provider, algorithm, encrypted_key, budget)
        }

        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Ok(if encrypted_key.is_some() {
                self.recipient.clone()
            } else {
                self.direct.clone()
            })
        }
    }

    impl DecryptionKeyResolver for FailingDirectResolver {
        fn resolve_key_candidates_with_policy(
            &self,
            provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys simulate lookup errors, not RSA recovery.
            policy.validate()?;
            self.resolve_key_candidates(provider, algorithm, encrypted_key, budget)
        }

        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            if encrypted_key.is_some() {
                Ok(self.recipient.clone())
            } else {
                Err(XmlEncError::InvalidKeySize {
                    algorithm,
                    expected: 16,
                    actual: 8,
                })
            }
        }
    }

    impl DecryptionKeyResolver for PolicyRejectingDirectResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            if encrypted_key.is_some() {
                Ok(self.recipient.clone())
            } else {
                Err(crate::policy::PolicyViolation::KeyTrust {
                    reason: "test resolver rejected the operation",
                }
                .into())
            }
        }
    }

    impl DecryptionKeyResolver for MislabelledExhaustionResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_key_candidates_with_policy(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys exercise operation-wide candidate accounting.
            policy.validate()?;
            if encrypted_key.is_none() {
                budget.consume(1)?;
                return Ok(vec![self.direct.clone()]);
            }
            budget.consume(budget.remaining().saturating_add(1))?;
            unreachable!("candidate budget exhaustion must return first")
        }
    }

    impl DecryptionKeyResolver for OrderedRecipientResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_key_candidates_with_policy(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys simulate authenticated candidate ordering.
            policy.validate()?;
            budget.consume(1)?;
            match encrypted_key.and_then(|key| key.id.as_deref()) {
                Some("first") => Ok(vec![self.wrong.clone()]),
                Some("second") => Ok(vec![self.correct.clone()]),
                _ => Err(XmlEncError::KeyNotFound),
            }
        }
    }

    impl DecryptionKeyResolver for CandidateResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_key_candidates(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            if encrypted_key.is_none() {
                budget.consume(self.keys.len())?;
                Ok(self.keys.clone())
            } else {
                Err(XmlEncError::KeyNotFound)
            }
        }
    }

    impl DecryptionKeyResolver for AggregateRecipientResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_key_candidates_with_policy(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys isolate aggregate work from RSA primitives.
            policy.validate()?;
            let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
            let attempts = budget.remaining();
            if attempts == 0 {
                budget.consume(1)?;
            }
            budget.consume(attempts)?;
            self.attempts.set(self.attempts.get() + attempts);
            if encrypted_key.id.as_deref() == Some("first") {
                Err(XmlEncError::KeyNotFound)
            } else {
                Ok(vec![self.key.clone()])
            }
        }
    }

    impl DecryptionKeyResolver for AssociationRecordingResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_key_candidates_with_policy(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys isolate XMLEnc association selection.
            policy.validate()?;
            let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
            budget.consume(1)?;
            self.visited
                .borrow_mut()
                .push(encrypted_key.id.clone().unwrap_or_default());
            Ok(vec![self.key.clone()])
        }
    }

    fn associated_encrypted_key(
        id: &str,
        data_reference: Option<&str>,
        carried_key_name: Option<&str>,
    ) -> EncryptedKey {
        EncryptedKey {
            id: Some(id.into()),
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: KeyTransportAlgorithm::RsaOaep11.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&[0_u8; 256]),
            },
            reference_list: data_reference.map(|uri| crate::xmlenc::ReferenceList {
                data_references: vec![uri.into()],
                key_references: Vec::new(),
            }),
            carried_key_name: carried_key_name.map(str::to_owned),
        }
    }

    fn encrypted_data_with_recipients(
        key: &[u8],
        encrypted_keys: Vec<EncryptedKey>,
        key_name: Option<&str>,
    ) -> EncryptedData {
        EncryptedData {
            encapsulation_methods: Vec::new(),
            id: Some("target".into()),
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: key_name.map(str::to_owned),
            encrypted_keys,
            cipher_data: CipherData::Value {
                value: crate::base64::encode(
                    &crate::provider::default_provider()
                        .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, key, b"payload")
                        .expect("test encryption must succeed"),
                ),
            },
        }
    }

    #[derive(Debug, Default)]
    struct PermissiveUnwrapProvider {
        decrypt_calls: AtomicUsize,
        unwrap_calls: AtomicUsize,
        recover_calls: AtomicUsize,
        plaintext: Vec<u8>,
        candidate_plaintexts: Vec<Vec<u8>>,
    }

    struct OpaqueRecoveryKey;

    impl crate::provider::KeyRecoveryKey for OpaqueRecoveryKey {
        fn rsa_modulus_bits(&self) -> usize {
            2048
        }
        fn rsa_public_exponent(&self) -> Option<u64> {
            Some(65537)
        }
        fn ciphertext_len(&self) -> usize {
            256
        }

        fn recover_with_provider(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _parameters: &RsaOaepParameters,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            panic!("custom provider must own recovery for its opaque key")
        }
    }

    impl crate::provider::CryptoProvider for PermissiveUnwrapProvider {
        #[cfg(feature = "legacy-algorithms")]
        fn recover_pkcs1v15(
            &self,
            key: &dyn crate::provider::KeyRecoveryKey,
            ciphertext: &[u8],
            key_len: usize,
            memory: &structured_asn1::memory::Memory,
        ) -> Result<crate::provider::RecoveredContentKey, crate::provider::ProviderError> {
            key.recover_pkcs1v15(self, ciphertext, key_len, memory)
        }
        fn name(&self) -> &'static str {
            "permissive-unwrap-test"
        }

        fn supports(&self, capability: crate::provider::ProviderCapability<'_>) -> bool {
            crate::provider::CryptoProvider::supports(
                &crate::provider::RustCryptoProvider,
                capability,
            )
        }

        fn fill_random(&self, output: &mut [u8]) -> Result<(), crate::provider::ProviderError> {
            crate::provider::CryptoProvider::fill_random(
                &crate::provider::RustCryptoProvider,
                output,
            )
        }

        fn derive_key(
            &self,
            parameters: &crate::provider::KdfParameters<'_>,
            secret: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            crate::provider::RustCryptoProvider.derive_key(parameters, secret)
        }

        #[cfg(feature = "xmldsig")]
        fn begin_digest(
            &self,
            algorithm: crate::xmldsig::DigestAlgorithm,
            memory: &structured_asn1::memory::Memory,
        ) -> Result<Box<dyn crate::provider::DigestState + '_>, crate::provider::ProviderError>
        {
            crate::provider::default_provider().begin_digest(algorithm, memory)
        }

        #[cfg(feature = "xmldsig")]
        fn sign(
            &self,
            key: &dyn crate::xmldsig::SigningKey,
            algorithm: crate::xmldsig::SignatureAlgorithm,
            data: &[u8],
        ) -> Result<Vec<u8>, crate::xmldsig::SigningKeyError> {
            crate::provider::CryptoProvider::sign(
                &crate::provider::RustCryptoProvider,
                key,
                algorithm,
                data,
            )
        }

        #[cfg(feature = "xmldsig")]
        fn verify(
            &self,
            key: &dyn crate::xmldsig::VerifyingKey,
            algorithm: crate::xmldsig::SignatureAlgorithm,
            data: &[u8],
            signature: &[u8],
        ) -> Result<bool, crate::xmldsig::DsigError> {
            crate::provider::CryptoProvider::verify(
                &crate::provider::RustCryptoProvider,
                key,
                algorithm,
                data,
                signature,
            )
        }

        fn encrypt_data(
            &self,
            algorithm: DataEncryptionAlgorithm,
            key: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            crate::provider::CryptoProvider::encrypt_data(
                &crate::provider::RustCryptoProvider,
                algorithm,
                key,
                plaintext,
            )
        }

        fn decrypt_data(
            &self,
            _algorithm: DataEncryptionAlgorithm,
            _key: &[u8],
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            let index = self.decrypt_calls.fetch_add(1, Ordering::Relaxed);
            Ok(self
                .candidate_plaintexts
                .get(index)
                .unwrap_or(&self.plaintext)
                .clone())
        }

        fn decrypt_content_key(
            &self,
            algorithm: DataEncryptionAlgorithm,
            key: &dyn crate::provider::ContentDecryptionKey,
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            key.decrypt_with_provider(self, algorithm, ciphertext)
        }

        fn wrap_key(
            &self,
            algorithm: KeyWrapAlgorithm,
            kek: &[u8],
            key: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            crate::provider::CryptoProvider::wrap_key(
                &crate::provider::RustCryptoProvider,
                algorithm,
                kek,
                key,
            )
        }

        fn unwrap_key(
            &self,
            _algorithm: KeyWrapAlgorithm,
            _kek: &[u8],
            _wrapped: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            self.unwrap_calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![0_u8; 16])
        }

        fn transport_key(
            &self,
            key: &dyn crate::provider::KeyTransportKey,
            parameters: &RsaOaepParameters,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            crate::provider::CryptoProvider::transport_key(
                &crate::provider::RustCryptoProvider,
                key,
                parameters,
                plaintext,
            )
        }

        fn recover_key(
            &self,
            _key: &dyn crate::provider::KeyRecoveryKey,
            _parameters: &RsaOaepParameters,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            self.recover_calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![0_u8; 16])
        }
    }

    impl DecryptionKeyResolver for CountingResolver {
        fn resolve_encapsulation_content_keys_with_policy(
            &self,
            _: &dyn crate::provider::CryptoProvider,
            _: DataEncryptionAlgorithm,
            _: &crate::key_establishment::EncapsulationMechanism,
            _: &crate::policy::DecryptionPolicy,
            _: &mut KeyCandidateBudget,
        ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
            self.candidate_calls.set(self.candidate_calls.get() + 1);
            Ok(vec![crate::provider::RecoveredContentKey::confirmed(
                self.key.clone(),
            )])
        }

        fn resolve_key_candidates_with_policy(
            &self,
            provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys isolate validation-before-lookup ordering.
            policy.validate()?;
            self.resolve_key_candidates(provider, algorithm, encrypted_key, budget)
        }

        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            if encrypted_key.is_some() {
                self.candidate_calls.set(self.candidate_calls.get() + 1);
                Ok(self.key.clone())
            } else {
                Err(XmlEncError::KeyNotFound)
            }
        }
    }

    impl DecryptionKeyResolver for AllCallsResolver {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            self.calls.set(self.calls.get() + 1);
            Ok(self.key.clone())
        }
    }

    impl DecryptionKeyResolver for RecipientKeyResolver {
        fn resolve_key_candidates_with_policy(
            &self,
            provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            // Prepared test keys simulate recipient labels, not RSA recovery.
            policy.validate()?;
            self.resolve_key_candidates(provider, algorithm, encrypted_key, budget)
        }

        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            if encrypted_key.and_then(|key| key.recipient.as_deref()) == Some(self.recipient) {
                Ok(self.key.clone())
            } else {
                Err(XmlEncError::KeyNotFound)
            }
        }
    }

    #[test]
    fn decrypts_gcm_and_rejects_tampering() {
        // Authentication must cover the complete ciphertext and tag before plaintext returns.
        let key = [7_u8; 16];
        let nonce = [9_u8; 12];
        let mut ciphertext = b"<Assertion>trusted</Assertion>".to_vec();
        Aes128Gcm::new_from_slice(&key)
            .expect("fixed key length")
            .encrypt_in_place(&nonce.into(), b"", &mut ciphertext)
            .expect("test encryption must succeed");
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ciphertext);
        let xml = format!(
            "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>",
            crate::base64::encode(&wire)
        );
        let decrypted = decrypt(&xml, &SymmetricKeyDecryptor::new(key))
            .expect("valid AES-GCM XML must decrypt")
            .output;
        assert_eq!(
            decrypted,
            DecryptedContent::Xml("<Assertion>trusted</Assertion>".into())
        );
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let tampered = xml.replace(
            &crate::base64::encode(&ciphertext),
            &crate::base64::encode(&wire[12..]),
        );
        assert!(matches!(
            decrypt(&tampered, &SymmetricKeyDecryptor::new(key)),
            Err(XmlEncError::AeadAuthenticationFailed)
        ));
    }

    #[test]
    fn candidate_keys_retry_only_authenticated_decryption() {
        // Candidate selection belongs inside one prepared decryption operation:
        // structural validation and ciphertext decoding must not be repeated.
        let key = [7_u8; 16];
        let nonce = [9_u8; 12];
        let mut ciphertext = b"candidate plaintext".to_vec();
        Aes128Gcm::new_from_slice(&key)
            .expect("fixed key length")
            .encrypt_in_place(&nonce.into(), b"", &mut ciphertext)
            .expect("test encryption must succeed");
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ciphertext);
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&wire),
            },
        };
        let resolver = CandidateResolver {
            keys: vec![vec![1_u8; 16], key.to_vec()],
        };

        let decrypted = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("a later authenticated candidate must decrypt")
            .output;

        assert_eq!(
            decrypted,
            DecryptedContent::Bytes(b"candidate plaintext".to_vec())
        );
    }

    #[test]
    fn standalone_decryption_stops_after_first_successful_candidate() {
        // A successful authenticated candidate is the final standalone result;
        // later keys must not cause redundant decryptions or retained plaintexts.
        let provider = PermissiveUnwrapProvider {
            plaintext: b"accepted".to_vec(),
            ..PermissiveUnwrapProvider::default()
        };
        let resolver = CandidateResolver {
            keys: vec![vec![1_u8; 16], vec![2_u8; 16], vec![3_u8; 16]],
        };
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&[0_u8; 36]),
            },
        };

        let result = DecryptContext::new(&resolver)
            .provider(&provider)
            .decrypt_data(&encrypted)
            .expect("the first successful candidate must be returned")
            .output;

        assert_eq!(result, DecryptedContent::Bytes(b"accepted".to_vec()));
        assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn document_decryption_discards_rejected_plaintext_before_next_candidate() {
        // Replacement validation may reject authenticated plaintext. The next
        // key is then tried, but candidates after the first valid XML stay unused.
        let provider = PermissiveUnwrapProvider {
            candidate_plaintexts: vec![b"<bad".to_vec(), b"<x/>".to_vec(), b"<u/>".to_vec()],
            ..PermissiveUnwrapProvider::default()
        };
        let resolver = CandidateResolver {
            keys: vec![vec![1_u8; 16], vec![2_u8; 16], vec![3_u8; 16]],
        };
        let encrypted = format!(
            "<xenc:EncryptedData xmlns:xenc=\"{XMLENC_NS}\" Type=\"{XMLENC_NS}Element\"><xenc:EncryptionMethod Algorithm=\"{}\"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>",
            DataEncryptionAlgorithm::Aes128Gcm.uri(),
            crate::base64::encode(&[0_u8; 32]),
        );

        let result = DecryptContext::new(&resolver)
            .provider(&provider)
            .decrypt_document(&encrypted, None)
            .expect("a later candidate with valid replacement XML must succeed")
            .output;

        assert_eq!(result, "<x/>");
        assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn cbc_rejects_multiple_unordered_key_candidates() {
        // CBC padding cannot authenticate which candidate key is correct. A
        // resolver must select one key from trusted metadata before decryption.
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Cbc.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(
                    &crate::provider::default_provider()
                        .encrypt_data(
                            DataEncryptionAlgorithm::Aes128Cbc,
                            &[7_u8; 16],
                            b"opaque plaintext",
                        )
                        .expect("test encryption must succeed"),
                ),
            },
        };
        let resolver = CandidateResolver {
            keys: vec![vec![1_u8; 16], vec![7_u8; 16]],
        };

        let error = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("unauthenticated CBC must not guess among candidate keys");

        assert!(matches!(
            error,
            XmlEncError::AmbiguousKeyCandidates {
                algorithm: DataEncryptionAlgorithm::Aes128Cbc,
                actual: 2,
            }
        ));
    }

    #[test]
    fn cbc_accepts_duplicate_copies_of_one_key_identity() {
        // Repeated sources containing the same key do not create the ambiguity
        // that unauthenticated CBC must reject between distinct key identities.
        let key = vec![0x27_u8; 16];
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Cbc.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(
                    &crate::provider::default_provider()
                        .encrypt_data(
                            DataEncryptionAlgorithm::Aes128Cbc,
                            &key,
                            b"duplicate identity",
                        )
                        .expect("test encryption must succeed"),
                ),
            },
        };
        let resolver = CandidateResolver {
            keys: vec![key.clone(), key],
        };

        assert_eq!(
            DecryptContext::new(&resolver)
                .decrypt_data(&encrypted)
                .expect("one distinct CBC key identity must decrypt")
                .output,
            DecryptedContent::Bytes(b"duplicate identity".to_vec())
        );
    }

    #[test]
    fn candidate_keys_are_bounded_before_cryptographic_processing() {
        // A resolver is caller-controlled; its result cannot multiply one
        // prepared operation beyond the implementation safety ceiling.
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&[0_u8; 28]),
            },
        };
        let actual = crate::hard_limits::KEY_CANDIDATE_CEILING + 1;
        let resolver = CandidateResolver {
            keys: vec![vec![0_u8; 16]; actual],
        };

        let error = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("oversized candidate sets must fail before decryption");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::KEY_CANDIDATES,
                maximum: crate::hard_limits::KEY_CANDIDATE_CEILING,
                actual: observed,
            }) if observed == actual
        ));
    }

    #[test]
    fn operation_policy_controls_candidate_budget() {
        // A deployment-selected ceiling must reach resolver accounting; the
        // hard implementation ceiling is not the effective runtime policy.
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&[0_u8; 28]),
            },
        };
        let resolver = CandidateResolver {
            keys: vec![vec![0_u8; 16]; 3],
        };
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.resources.max_key_candidates = 2;

        let error = DecryptContext::new(&resolver)
            .policy(policy)
            .decrypt_data(&encrypted)
            .expect_err("candidate accounting must use the operation policy ceiling");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::KEY_CANDIDATES,
                maximum: 2,
                actual: 3,
            })
        ));
    }

    #[test]
    fn candidate_work_ceiling_is_shared_across_recipients() {
        // The candidate ceiling bounds the complete decryption operation, not
        // each EncryptedKey independently.
        let key = vec![0x39_u8; 16];
        let resolver = AggregateRecipientResolver {
            attempts: Cell::new(0),
            key: key.clone(),
        };
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![
                associated_encrypted_key("first", None, None),
                associated_encrypted_key("second", None, None),
            ],
            None,
        );

        DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("a second recipient must not receive a fresh candidate allowance");
        assert_eq!(
            resolver.attempts.get(),
            crate::hard_limits::KEY_CANDIDATE_CEILING
        );
    }

    #[test]
    fn candidate_budget_exhaustion_is_fatal_after_a_key_was_found() {
        // Candidate exhaustion must remain terminal even when it occurs in a
        // resolver path dedicated to one particular key family.
        let key = vec![0x49_u8; 16];
        let resolver = MislabelledExhaustionResolver {
            direct: key.clone(),
        };
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );

        let error = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("candidate exhaustion must override an earlier usable key");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: "key candidates",
                maximum: crate::hard_limits::KEY_CANDIDATE_CEILING,
                actual,
            }) if actual == crate::hard_limits::KEY_CANDIDATE_CEILING + 1
        ));
    }

    #[test]
    fn authenticated_decryption_continues_after_wrong_unwrapped_recipient_key() {
        // A same-width key can unwrap successfully yet fail GCM authentication;
        // later applicable recipients must remain available to the data cipher.
        let correct = vec![0x53_u8; 16];
        let encrypted = encrypted_data_with_recipients(
            &correct,
            vec![
                associated_encrypted_key("first", None, None),
                associated_encrypted_key("second", None, None),
            ],
            None,
        );
        let resolver = OrderedRecipientResolver {
            wrong: vec![0x11_u8; 16],
            correct,
        };

        let plaintext = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("the second recipient key must authenticate")
            .output;
        assert_eq!(plaintext, DecryptedContent::Bytes(b"payload".to_vec()));
    }

    #[test]
    fn authenticated_decryption_continues_from_direct_key_to_recipient() {
        // Direct candidates and embedded recipients are one ordered lookup
        // space; a wrong direct GCM key must not hide a valid wrapped key.
        let correct = vec![0x63_u8; 16];
        let encrypted = encrypted_data_with_recipients(
            &correct,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );
        let resolver = DirectAndRecipientResolver {
            direct: vec![0x19_u8; 16],
            recipient: correct,
        };

        let plaintext = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("the embedded recipient must remain available after a direct candidate")
            .output;

        assert_eq!(plaintext, DecryptedContent::Bytes(b"payload".to_vec()));
    }

    #[test]
    fn authenticated_decryption_continues_after_direct_lookup_error() {
        // A candidate-local direct lookup failure must not suppress a valid
        // embedded recipient from the same ordered key-resolution operation.
        let correct = vec![0x64_u8; 16];
        let encrypted = encrypted_data_with_recipients(
            &correct,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );
        let resolver = FailingDirectResolver { recipient: correct };

        let plaintext = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("recipient lookup must follow a candidate-local direct error")
            .output;

        assert_eq!(plaintext, DecryptedContent::Bytes(b"payload".to_vec()));
    }

    #[test]
    fn resolver_policy_rejection_stops_before_later_recipient() {
        // A custom resolver's typed policy rejection is operation-wide; trying
        // a later recipient after it would allow key-source policy bypass.
        let correct = vec![0x65_u8; 16];
        let encrypted = encrypted_data_with_recipients(
            &correct,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );
        let resolver = PolicyRejectingDirectResolver { recipient: correct };

        let error = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("operation policy rejection must be fatal");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::KeyTrust {
                reason: "test resolver rejected the operation",
            })
        ));
    }

    #[test]
    fn cbc_rejects_distinct_direct_and_recipient_candidates() {
        // Combining lookup sources must not make unauthenticated CBC choose the
        // direct key merely because it was resolved before the recipient key.
        let recipient = vec![0x73_u8; 16];
        let mut encrypted = encrypted_data_with_recipients(
            &recipient,
            vec![associated_encrypted_key("recipient", None, None)],
            None,
        );
        encrypted.encryption_method.algorithm = DataEncryptionAlgorithm::Aes128Cbc.uri().into();
        *encrypted
            .cipher_data
            .inline_value_mut()
            .expect("inline ciphertext") = crate::base64::encode(
            &crate::provider::default_provider()
                .encrypt_data(DataEncryptionAlgorithm::Aes128Cbc, &recipient, b"payload")
                .expect("test encryption must succeed"),
        );
        let resolver = DirectAndRecipientResolver {
            direct: vec![0x29_u8; 16],
            recipient,
        };

        let error = DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect_err("CBC must not guess between direct and recipient keys");

        assert!(matches!(
            error,
            XmlEncError::AmbiguousKeyCandidates {
                algorithm: DataEncryptionAlgorithm::Aes128Cbc,
                actual: 2,
            }
        ));
    }

    #[test]
    fn cbc_ambiguity_ignores_algorithm_incompatible_key_widths() {
        // A wrong-width key cannot reach AES-CBC and therefore cannot make one
        // width-compatible candidate ambiguous.
        let key = vec![0x47_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Cbc, &key, b"payload")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            encryption_method: EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Cbc.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            key_name: None,
            encrypted_keys: Vec::new(),
            cipher_data: CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let resolver = CandidateResolver {
            keys: vec![vec![0_u8; 32], key],
        };

        assert_eq!(
            DecryptContext::new(&resolver)
                .decrypt_data(&encrypted)
                .expect("the sole width-compatible CBC key must be selected")
                .output,
            DecryptedContent::Bytes(b"payload".to_vec())
        );
    }

    #[test]
    fn data_reference_selects_the_associated_encrypted_key() {
        // An explicit DataReference to another object contradicts this
        // EncryptedData even when that recipient can be unwrapped.
        let key = vec![0x51_u8; 16];
        let resolver = AssociationRecordingResolver {
            visited: RefCell::new(Vec::new()),
            key: key.clone(),
        };
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![
                associated_encrypted_key("unrelated", Some("#other"), None),
                associated_encrypted_key("matching", Some("#target"), None),
            ],
            None,
        );

        DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("the associated recipient must decrypt");
        assert_eq!(resolver.visited.into_inner(), ["matching"]);
    }

    #[test]
    fn carried_key_name_selects_the_named_content_key() {
        // CarriedKeyName identifies the transported key named by the enclosing
        // EncryptedData KeyInfo; a contradictory label must be skipped.
        let key = vec![0x52_u8; 16];
        let resolver = AssociationRecordingResolver {
            visited: RefCell::new(Vec::new()),
            key: key.clone(),
        };
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![
                associated_encrypted_key("unrelated", None, Some("other")),
                associated_encrypted_key("matching", None, Some("wanted")),
            ],
            Some("wanted"),
        );

        DecryptContext::new(&resolver)
            .decrypt_data(&encrypted)
            .expect("the matching carried key name must decrypt");
        assert_eq!(resolver.visited.into_inner(), ["matching"]);
    }

    #[test]
    fn contradictory_encrypted_key_associations_fail_closed() {
        // Association metadata is authoritative when present. The resolver must
        // not see a recipient that explicitly names another encrypted object.
        let key = vec![0x53_u8; 16];
        let resolver = AssociationRecordingResolver {
            visited: RefCell::new(Vec::new()),
            key: key.clone(),
        };
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![associated_encrypted_key("unrelated", Some("#other"), None)],
            None,
        );

        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::KeyNotFound)
        ));
        assert_eq!(resolver.visited.into_inner(), Vec::<String>::new());
    }

    fn preferring_policy() -> crate::policy::DecryptionPolicy {
        crate::policy::DecryptionPolicy {
            reference_list_association: crate::policy::ReferenceListAssociation::Preferred,
            ..crate::policy::DecryptionPolicy::default()
        }
    }

    #[test]
    fn a_recovered_key_opens_only_what_its_list_names() {
        // A caller that recovers the key itself asks the list: a
        // DataReference names data and a KeyReference a wrapped key, an
        // element without a list binds nothing, a list that cannot be read
        // names nothing, and a policy that prefers lists binds no key.
        let required = crate::policy::DecryptionPolicy::default();
        for (list, data, key) in [
            ("", true, true),
            (
                r##"<ReferenceList><DataReference URI="#data"/></ReferenceList>"##,
                true,
                false,
            ),
            (
                r##"<ReferenceList><KeyReference URI="#key"/></ReferenceList>"##,
                false,
                true,
            ),
            (
                r##"<ReferenceList><DataReference URI="#key"/><KeyReference URI="#data"/></ReferenceList>"##,
                false,
                false,
            ),
            ("<ReferenceList/>", false, false),
            (
                "<ReferenceList><DataReference/></ReferenceList>",
                false,
                false,
            ),
        ] {
            let xml = format!(
                r#"<r xmlns="{XMLENC_NS}"><EncryptedData Id="data"/><EncryptedKey Id="key"/><EncryptedKey Id="source">{list}</EncryptedKey></r>"#
            );
            let document = Document::parse(&xml).expect("well-formed");
            let element = |id| {
                document
                    .descendants()
                    .find(|node| node.attribute("Id") == Some(id))
                    .expect("the element")
            };
            let source = element("source");
            let bound = crate::xmlenc::ReferenceList::binding_key_source(source, &required);
            assert_eq!(bound.is_none(), list.is_empty(), "{list}");
            for (id, admitted) in [("data", data), ("key", key)] {
                assert_eq!(
                    bound
                        .as_ref()
                        .is_none_or(|bound| bound.admits(element(id), &required, &[])),
                    admitted,
                    "{list} for {id}"
                );
                assert!(
                    bound.as_ref().is_none_or(|bound| bound.admits(
                        element(id),
                        &preferring_policy(),
                        &[]
                    )),
                    "{list} for {id}"
                );
            }
            assert_eq!(
                crate::xmlenc::ReferenceList::binding_key_source(source, &preferring_policy()),
                None
            );
        }
    }

    #[test]
    fn a_recovered_key_opens_data_named_by_a_registered_id() {
        // A caller that registers an ID attribute for its decryption asks the
        // list with the same registrations: the reference names the data
        // there too, and nothing without them.
        let policy = crate::policy::DecryptionPolicy::default();
        let xml = format!(
            r##"<r xmlns="{XMLENC_NS}"><EncryptedData ExternalId="data"/><EncryptedKey><ReferenceList><DataReference URI="#data"/></ReferenceList></EncryptedKey></r>"##
        );
        let document = Document::parse(&xml).expect("well-formed");
        let element = |name| {
            document
                .descendants()
                .find(|node| node.has_tag_name((XMLENC_NS, name)))
                .expect("the element")
        };
        let bound =
            crate::xmlenc::ReferenceList::binding_key_source(element("EncryptedKey"), &policy)
                .expect("the key carries a list");
        let registered = [crate::IdAttributeRegistration::global("ExternalId")];
        assert!(bound.admits(element("EncryptedData"), &policy, &registered));
        assert!(!bound.admits(element("EncryptedData"), &policy, &[]));
    }

    #[test]
    fn a_key_listed_for_other_data_decrypts_only_when_lists_are_preferred() {
        // libxmlsec1 skips the ReferenceList. The value that follows it takes
        // the key the default refuses, and still refuses a contradictory
        // CarriedKeyName, which is a separate association.
        let key = vec![0x54_u8; 16];
        for (carried, expected) in [(None, true), (Some("other"), false)] {
            let resolver = AssociationRecordingResolver {
                visited: RefCell::new(Vec::new()),
                key: key.clone(),
            };
            let encrypted = encrypted_data_with_recipients(
                &key,
                vec![associated_encrypted_key(
                    "unlisted",
                    Some("#other"),
                    carried,
                )],
                Some("wanted"),
            );
            let result = DecryptContext::new(&resolver)
                .policy(preferring_policy())
                .decrypt_data(&encrypted);
            if expected {
                assert_eq!(
                    result.expect("the unlisted key decrypts").output,
                    DecryptedContent::Bytes(b"payload".to_vec())
                );
                assert_eq!(resolver.visited.into_inner(), ["unlisted"]);
            } else {
                assert!(matches!(result, Err(XmlEncError::KeyNotFound)));
                assert_eq!(resolver.visited.into_inner(), Vec::<String>::new());
            }
        }
    }

    #[test]
    fn a_listed_key_keeps_an_unlisted_one_from_being_tried() {
        // One key per recipient: were the unlisted key a candidate beside the
        // listed one, unauthenticated content would have ambiguous keys. The
        // order of the recipients does not matter.
        let key = vec![0x55_u8; 16];
        for reversed in [false, true] {
            let resolver = AssociationRecordingResolver {
                visited: RefCell::new(Vec::new()),
                key: key.clone(),
            };
            let mut recipients = vec![
                associated_encrypted_key("unlisted", Some("#other"), None),
                associated_encrypted_key("listed", Some("#target"), None),
            ];
            if reversed {
                recipients.reverse();
            }
            let encrypted = encrypted_data_with_recipients(&key, recipients, None);
            DecryptContext::new(&resolver)
                .policy(preferring_policy())
                .decrypt_data(&encrypted)
                .expect("the listed key decrypts");
            assert_eq!(resolver.visited.into_inner(), ["listed"]);
        }
    }

    #[test]
    fn an_unlisted_key_follows_a_listed_one_that_yields_none() {
        // The listed recipient is another party's: the resolver holds no key
        // for it, so the unlisted key is used.
        let correct = vec![0x56_u8; 16];
        let encrypted = encrypted_data_with_recipients(
            &correct,
            vec![
                associated_encrypted_key("another party", Some("#target"), None),
                associated_encrypted_key("second", Some("#other"), None),
            ],
            None,
        );
        let resolver = OrderedRecipientResolver {
            wrong: vec![0x57; 16],
            correct,
        };
        assert_eq!(
            DecryptContext::new(&resolver)
                .policy(preferring_policy())
                .decrypt_data(&encrypted)
                .expect("the unlisted key decrypts")
                .output,
            DecryptedContent::Bytes(b"payload".to_vec())
        );
        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::KeyNotFound)
        ));
    }

    #[test]
    fn a_wrong_listed_key_admits_an_unlisted_one_for_authenticated_content_only() {
        // An implicitly rejected recovery yields a key, not an error, so a
        // listed recipient of another party ends no search by itself: the
        // content work does. Unauthenticated content cannot tell the two keys
        // apart and is tried with the listed one alone.
        let correct = vec![0x56_u8; 16];
        let resolver = OrderedRecipientResolver {
            wrong: vec![0x57; 16],
            correct: correct.clone(),
        };
        for (algorithm, decrypts) in [
            (DataEncryptionAlgorithm::Aes128Gcm, true),
            (DataEncryptionAlgorithm::Aes128Cbc, false),
        ] {
            let mut encrypted = encrypted_data_with_recipients(
                &correct,
                vec![
                    associated_encrypted_key("second", Some("#other"), None),
                    associated_encrypted_key("first", Some("#target"), None),
                ],
                None,
            );
            encrypted.encryption_method.algorithm = algorithm.uri().into();
            encrypted.cipher_data = CipherData::Value {
                value: crate::base64::encode(
                    &crate::provider::default_provider()
                        .encrypt_data(algorithm, &correct, b"payload")
                        .expect("test encryption must succeed"),
                ),
            };
            let result = DecryptContext::new(&resolver)
                .policy(crate::policy::DecryptionPolicy {
                    data_algorithms: Some([algorithm].into()),
                    ..preferring_policy()
                })
                .decrypt_data(&encrypted);
            assert!(
                !matches!(result, Err(XmlEncError::AmbiguousKeyCandidates { .. })),
                "{result:?}"
            );
            let payload = DecryptedContent::Bytes(b"payload".to_vec());
            assert_eq!(
                result.is_ok_and(|content| content.output == payload),
                decrypts,
                "{algorithm:?}"
            );
        }
    }

    #[cfg(feature = "legacy-algorithms")]
    #[test]
    fn a_listed_rsa_1_5_key_of_another_party_does_not_hide_an_unlisted_one() {
        // The resolver's key does not open the listed ciphertext, which yields
        // the implicit-rejection substitute.
        let key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("valid RSA fixture");
        let content_key = [0x58_u8; 16];
        let transported = crate::provider::default_provider()
            .transport_pkcs1v15(
                &crate::provider::RustCryptoRsaPublicKey::new(key.to_public_key()),
                &content_key,
            )
            .expect("RSA-1.5 transport");
        let mut recipients = vec![
            associated_encrypted_key("another party", Some("#target"), None),
            associated_encrypted_key("own", Some("#other"), None),
        ];
        for (recipient, ciphertext) in recipients.iter_mut().zip([vec![0; 256], transported]) {
            recipient.encryption_method.algorithm = KeyTransportAlgorithm::RsaPkcs1v15.uri().into();
            recipient.cipher_data = CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            };
        }
        let encrypted = encrypted_data_with_recipients(&content_key, recipients, None);
        let output = DecryptContext::new(&PrivateKeyDecryptor::new(key))
            .policy(crate::policy::DecryptionPolicy {
                key_transport_algorithms: Some([KeyTransportAlgorithm::RsaPkcs1v15].into()),
                ..preferring_policy()
            })
            .decrypt_data(&encrypted)
            .expect("the unlisted key decrypts")
            .output;
        assert_eq!(output, DecryptedContent::Bytes(b"payload".to_vec()));
    }

    /// Answers the recipients "listed" and "unlisted" with a fixed outcome.
    struct FixedOutcomes {
        listed: fn() -> Result<Vec<u8>, XmlEncError>,
        unlisted: fn() -> Result<Vec<u8>, XmlEncError>,
    }

    impl DecryptionKeyResolver for FixedOutcomes {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            match encrypted_key.and_then(|key| key.id.as_deref()) {
                Some("listed") => (self.listed)(),
                Some("unlisted") => (self.unlisted)(),
                _ => Err(XmlEncError::KeyNotFound),
            }
        }

        fn resolve_key_candidates_with_policy(
            &self,
            provider: &dyn crate::provider::CryptoProvider,
            algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<Vec<u8>>, XmlEncError> {
            policy.validate()?;
            budget.consume(1)?;
            Ok(vec![self.resolve_key(
                provider,
                algorithm,
                encrypted_key,
            )?])
        }
    }

    #[test]
    fn the_failure_of_a_listed_key_outlives_the_attempt_of_an_unlisted_one() {
        // The error names what went wrong with the key meant for the data. A
        // listed recipient the resolver simply holds no key for says nothing,
        // so there the unlisted key's own failure is reported.
        let width = |actual| XmlEncError::InvalidWrappedKeyLength {
            expected: 256,
            actual,
        };
        let encrypted = encrypted_data_with_recipients(
            &[0x59; 16],
            vec![
                associated_encrypted_key("listed", Some("#target"), None),
                associated_encrypted_key("unlisted", Some("#other"), None),
            ],
            None,
        );
        let unlisted = || {
            Err(XmlEncError::InvalidWrappedKeyLength {
                expected: 256,
                actual: 2,
            })
        };
        let failure = |listed| {
            DecryptContext::new(&FixedOutcomes { listed, unlisted })
                .policy(preferring_policy())
                .decrypt_data(&encrypted)
                .expect_err("no key decrypts")
                .to_string()
        };
        assert_eq!(
            failure(|| {
                Err(XmlEncError::InvalidWrappedKeyLength {
                    expected: 256,
                    actual: 1,
                })
            }),
            width(1).to_string()
        );
        assert_eq!(
            failure(|| Err(XmlEncError::KeyNotFound)),
            width(2).to_string()
        );
        // A listed key that does not decrypt the content.
        let wrong_key = failure(|| Ok(vec![0x5a; 16]));
        assert_ne!(wrong_key, width(2).to_string());
        assert_ne!(wrong_key, XmlEncError::KeyNotFound.to_string());
    }

    /// What the execution domain of a content key answers to the work.
    type ContentWork = fn() -> Result<Vec<u8>, crate::provider::ProviderError>;

    /// A content key with a fixed answer.
    struct FixedContentKey {
        binding: crate::provider::ProviderBinding,
        work: ContentWork,
    }

    impl crate::provider::ContentDecryptionKey for FixedContentKey {
        fn provider_binding(&self) -> &crate::provider::ProviderBinding {
            &self.binding
        }

        fn key_len(&self) -> usize {
            16
        }

        fn decrypt_with_provider(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, crate::provider::ProviderError> {
            (self.work)()
        }
    }

    /// Holds for a recipient the key its `Id` describes: "wrong" does not
    /// authenticate the content, "refusing" cannot run, "truncating" decrypts
    /// it but returns too little, and "right" decrypts it.
    struct NamedContentKeys;

    impl DecryptionKeyResolver for NamedContentKeys {
        fn resolve_key(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _encrypted_key: Option<&EncryptedKey>,
        ) -> Result<Vec<u8>, XmlEncError> {
            Err(XmlEncError::KeyNotFound)
        }

        fn resolve_content_keys_with_policy(
            &self,
            _provider: &dyn crate::provider::CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            encrypted_key: Option<&EncryptedKey>,
            policy: &crate::policy::DecryptionPolicy,
            budget: &mut KeyCandidateBudget,
        ) -> Result<Vec<crate::provider::RecoveredContentKey>, XmlEncError> {
            policy.validate()?;
            let encrypted_key = encrypted_key.ok_or(XmlEncError::KeyNotFound)?;
            budget.consume(1)?;
            let work: ContentWork = match encrypted_key.id.as_deref() {
                Some("wrong") => || Err(crate::provider::ProviderError::AuthenticationFailed),
                Some("refusing") => || Err(crate::provider::ProviderError::KeyNotExportable),
                Some("truncating") => || Ok(Vec::new()),
                Some("right") => || Ok(b"payload".to_vec()),
                _ => return Err(XmlEncError::KeyNotFound),
            };
            Ok(vec![crate::provider::RecoveredContentKey::opaque(
                Arc::new(FixedContentKey {
                    binding: crate::provider::ProviderBinding::default(),
                    work,
                }),
            )])
        }
    }

    /// What content with `recipients`, each an `Id` and the URI its list
    /// names, decrypts to under [`NamedContentKeys`].
    fn decrypted_by_recipients(
        recipients: &[(&str, &str)],
    ) -> Result<Audited<DecryptedContent>, XmlEncError> {
        content_by_recipients(DataEncryptionAlgorithm::Aes128Gcm, recipients)
    }

    /// As [`decrypted_by_recipients`], for content of `algorithm`.
    fn content_by_recipients(
        algorithm: DataEncryptionAlgorithm,
        recipients: &[(&str, &str)],
    ) -> Result<Audited<DecryptedContent>, XmlEncError> {
        let recipients = recipients
            .iter()
            .map(|(id, uri)| associated_encrypted_key(id, Some(uri), None))
            .collect();
        let mut data = encrypted_data_with_recipients(&[0x59; 16], recipients, None);
        data.encryption_method.algorithm = algorithm.uri().into();
        data.cipher_data = CipherData::Value {
            value: crate::base64::encode(
                &crate::provider::default_provider()
                    .encrypt_data(algorithm, &[0x59; 16], b"payload")
                    .expect("test encryption must succeed"),
            ),
        };
        DecryptContext::new(&NamedContentKeys)
            .provider(&PermissiveUnwrapProvider::default())
            .policy(preferring_policy())
            .decrypt_data(&data)
    }

    /// The failure of content whose `recipients` all fail.
    fn failure_of_recipients(recipients: &[(&str, &str)]) -> XmlEncError {
        decrypted_by_recipients(recipients).expect_err("no recipient yields the content")
    }

    #[test]
    fn an_unlisted_key_is_tried_whatever_order_the_listed_keys_failed_in() {
        // One listed key failed to authenticate the content and the other
        // could not run: the content still failed under a listed key, so the
        // key listed for other objects is tried in either order.
        for listed in [["wrong", "refusing"], ["refusing", "wrong"]] {
            let decrypted = decrypted_by_recipients(&[
                (listed[0], "#target"),
                (listed[1], "#target"),
                ("right", "#other"),
            ]);
            assert_eq!(
                decrypted.expect("the unlisted key decrypts").output,
                DecryptedContent::Bytes(b"payload".to_vec()),
                "{listed:?}"
            );
        }
    }

    #[test]
    fn an_unlisted_key_is_tried_when_the_only_listed_key_cannot_run() {
        // A listed key of the right width whose provider refuses to use it
        // decrypts nothing, as one that fails to authenticate the content:
        // the key listed for other objects still opens it. Its own failure
        // leaves the listed key's to report.
        let decrypted = decrypted_by_recipients(&[("refusing", "#target"), ("right", "#other")]);
        assert_eq!(
            decrypted.expect("the unlisted key decrypts").output,
            DecryptedContent::Bytes(b"payload".to_vec())
        );
        let error = failure_of_recipients(&[("refusing", "#target"), ("wrong", "#other")]);
        assert!(
            matches!(
                error,
                XmlEncError::Provider(crate::provider::ProviderError::KeyNotExportable)
            ),
            "{error:?}"
        );
        // AES-CBC content does not tell a wrong key, so beside a listed key
        // no other is taken on chance.
        let error = content_by_recipients(
            DataEncryptionAlgorithm::Aes128Cbc,
            &[("refusing", "#target"), ("right", "#other")],
        )
        .expect_err("the unlisted key is not tried");
        assert!(
            matches!(
                error,
                XmlEncError::Provider(crate::provider::ProviderError::KeyNotExportable)
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_provider_failure_under_an_unlisted_key_does_not_replace_the_listed_failure() {
        // The key meant for the data failed to authenticate it; that a key
        // listed for other objects could not run says nothing about this data.
        assert!(matches!(
            failure_of_recipients(&[("refusing", "#other")]),
            XmlEncError::Provider(crate::provider::ProviderError::KeyNotExportable)
        ));
        let error = failure_of_recipients(&[("wrong", "#target"), ("refusing", "#other")]);
        assert!(
            matches!(error, XmlEncError::AeadAuthenticationFailed),
            "{error:?}"
        );
    }

    #[test]
    fn a_failure_after_decryption_outlives_the_keys_that_do_not_decrypt() {
        // The truncating key is the content's: what its provider returned for
        // it is the fault, whichever pass offered it and whichever key that
        // does not decrypt was tried before or after.
        for recipients in [
            &[("wrong", "#target"), ("truncating", "#other")][..],
            &[
                ("wrong", "#target"),
                ("truncating", "#other"),
                ("refusing", "#other"),
            ],
            &[("truncating", "#target"), ("wrong", "#target")],
            &[
                ("truncating", "#target"),
                ("wrong", "#target"),
                ("refusing", "#other"),
            ],
        ] {
            let error = failure_of_recipients(recipients);
            assert!(
                matches!(
                    error,
                    XmlEncError::Provider(crate::provider::ProviderError::InvalidOutputSize { .. })
                ),
                "{recipients:?}: {error:?}"
            );
        }
    }

    #[test]
    fn a_list_naming_only_keys_does_not_offer_its_key_for_data() {
        // XML Encryption 1.1 section 3.6: the list names what is encrypted
        // under the key. One naming only keys excludes the data, so its key is
        // no candidate beside the valid one, which would make AES-CBC
        // ambiguous.
        let correct = vec![0x5b_u8; 16];
        let resolver = OrderedRecipientResolver {
            wrong: vec![0x5c; 16],
            correct: correct.clone(),
        };
        let algorithm = DataEncryptionAlgorithm::Aes128Cbc;
        let mut keys_only = associated_encrypted_key("first", None, None);
        keys_only.reference_list = Some(crate::xmlenc::ReferenceList {
            data_references: Vec::new(),
            key_references: vec!["#wrapped".into()],
        });
        let mut encrypted = encrypted_data_with_recipients(
            &correct,
            vec![
                keys_only,
                associated_encrypted_key("second", Some("#target"), None),
            ],
            None,
        );
        encrypted.encryption_method.algorithm = algorithm.uri().into();
        encrypted.cipher_data = CipherData::Value {
            value: crate::base64::encode(
                &crate::provider::default_provider()
                    .encrypt_data(algorithm, &correct, b"payload")
                    .expect("test encryption must succeed"),
            ),
        };
        for policy in [
            crate::policy::DecryptionPolicy::default(),
            preferring_policy(),
        ] {
            assert_eq!(
                DecryptContext::new(&resolver)
                    .policy(policy)
                    .decrypt_data(&encrypted)
                    .expect("the key listed for the data decrypts")
                    .output,
                DecryptedContent::Bytes(b"payload".to_vec())
            );
        }
    }

    #[test]
    fn a_recipient_the_policy_refuses_does_not_block_a_permitted_one() {
        // Recipients are alternatives for different parties. The refused one
        // is recorded and its key never worked with.
        let key = vec![0x5b_u8; 16];
        let mut refused = associated_encrypted_key("refused", None, None);
        refused.encryption_method.algorithm = KeyTransportAlgorithm::RsaOaepMgf1p.uri().into();
        let encrypted = encrypted_data_with_recipients(
            &key,
            vec![refused, associated_encrypted_key("permitted", None, None)],
            None,
        );
        let resolver = AssociationRecordingResolver {
            visited: RefCell::new(Vec::new()),
            key,
        };
        let decrypted = DecryptContext::new(&resolver)
            .policy(crate::policy::DecryptionPolicy {
                key_transport_algorithms: Some([KeyTransportAlgorithm::RsaOaep11].into()),
                ..crate::policy::DecryptionPolicy::default()
            })
            .decrypt_data(&encrypted)
            .expect("the permitted recipient decrypts");
        assert_eq!(
            decrypted.output,
            DecryptedContent::Bytes(b"payload".to_vec())
        );
        assert_eq!(resolver.visited.into_inner(), ["permitted"]);
        assert!(
            decrypted.policy.decisions.iter().any(|decision| matches!(
                decision,
                crate::policy::PolicyDecision::Rejected(
                    crate::policy::PolicyViolation::Algorithm { algorithm, .. }
                ) if algorithm == KeyTransportAlgorithm::RsaOaepMgf1p.uri()
            )),
            "{:?}",
            decrypted.policy
        );
    }

    #[test]
    fn direct_symmetric_key_ignores_embedded_key_hints() {
        // A caller-supplied content key is authoritative for this resolver;
        // unrelated recipient hints must not disable direct-key decryption.
        let key = [0x28_u8; 16];
        let unrelated = EncryptedKey {
            sources: crate::xmlenc::EncryptionKeySources::default(),
            id: None,
            recipient: Some("other-recipient".into()),
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "urn:unrelated:key-transport".into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 24]),
            },
            reference_list: None,
            carried_key_name: None,
        };

        assert_eq!(
            SymmetricKeyDecryptor::new(key)
                .resolve_key(
                    crate::provider::default_provider(),
                    DataEncryptionAlgorithm::Aes128Gcm,
                    Some(&unrelated)
                )
                .expect("direct key must ignore unrelated embedded hints"),
            key
        );
    }

    #[test]
    fn decrypts_with_the_matching_recipient_key() {
        // Multi-recipient KeyInfo must retain document order and continue after a
        // malformed unrelated key before accepting the intended one.
        let key = [0x29_u8; 16];
        let plaintext = "recipient-specific plaintext";
        let encrypted = encrypted_gcm_element("", plaintext, None, true, &key);
        let recipient_key = |recipient: &str, method: &str| {
            format!(
                "<xenc:EncryptedKey Recipient=\"{recipient}\"><xenc:EncryptionMethod Algorithm=\"{method}\">{}</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>",
                if recipient == "alice" {
                    "<ds:DigestMethod Algorithm=\"urn:unsupported:digest\"/>"
                } else {
                    ""
                }
            )
        };
        let key_info = format!(
            "<ds:KeyInfo xmlns:ds=\"{}\">{}{}</ds:KeyInfo>",
            crate::xmlenc::types::XMLDSIG_NS,
            recipient_key("alice", KeyTransportAlgorithm::RsaOaep11.uri()),
            recipient_key("bob", KeyWrapAlgorithm::AesKw128.uri())
        );
        let xml = encrypted.replacen(
            "<xenc:CipherData>",
            &format!("{key_info}<xenc:CipherData>"),
            1,
        );
        let resolver = RecipientKeyResolver {
            recipient: "bob",
            key: key.to_vec(),
        };

        assert_eq!(
            decrypt(&xml, &resolver)
                .expect("second recipient key must be tried")
                .output,
            DecryptedContent::Bytes(plaintext.as_bytes().to_vec())
        );
    }

    #[test]
    fn decryption_policy_bounds_recipients_before_key_resolution() {
        // Both XML parsing and caller-constructed typed input must reject an
        // oversized recipient set before any resolver can inspect candidates.
        let key = [0x29_u8; 16];
        let encrypted = encrypted_gcm_element("", "bounded recipients", None, true, &key);
        let recipient_key = |recipient: &str| {
            format!(
                "<xenc:EncryptedKey Recipient=\"{recipient}\"><xenc:EncryptionMethod Algorithm=\"urn:test:key\"/><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>"
            )
        };
        let key_info = format!(
            "<ds:KeyInfo xmlns:ds=\"{}\">{}{}</ds:KeyInfo>",
            crate::xmlenc::types::XMLDSIG_NS,
            recipient_key("alice"),
            recipient_key("bob")
        );
        let xml = encrypted.replacen(
            "<xenc:CipherData>",
            &format!("{key_info}<xenc:CipherData>"),
            1,
        );
        let parsed = parse_encrypted_data(&xml).expect("default parser accepts two recipients");
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_recipients: 1,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        let resolver = SymmetricKeyDecryptor::new(key);
        let context = DecryptContext::new(&resolver).policy(policy);

        for error in [
            context
                .decrypt(&xml)
                .expect_err("XML recipient collection must be bounded"),
            context
                .decrypt_data(&parsed)
                .expect_err("typed recipient collection must be bounded"),
        ] {
            assert!(matches!(
                error,
                XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
                    maximum: 1,
                    actual: 2,
                })
            ));
        }
    }

    #[test]
    fn decrypts_session_key_wrapped_with_aes_kw() {
        // RFC 3394 unwrap must recover exactly the content algorithm's key length.
        let kek = [3_u8; 16];
        let session_key = [4_u8; 16];
        let mut wrapped = [0_u8; 24];
        KwAes128::new_from_slice(&kek)
            .expect("fixed KEK length")
            .wrap_key(&session_key, &mut wrapped)
            .expect("RFC 3394 test wrapping must succeed");
        let encrypted_key = EncryptedKey {
            id: None,
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes128".into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&wrapped),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let resolved = KekDecryptor::new(kek)
            .resolve_key(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key),
            )
            .expect("wrapped session key must resolve");
        assert_eq!(resolved, session_key);
    }

    #[test]
    fn rejects_invalid_kek_before_custom_provider_dispatch() {
        // KEK length is part of the XMLEnc algorithm contract, not a provider
        // preference. A permissive provider must not bypass facade validation.
        let encrypted_key = EncryptedKey {
            id: None,
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: KeyWrapAlgorithm::AesKw128.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 24]),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let provider = PermissiveUnwrapProvider::default();

        assert!(matches!(
            KekDecryptor::new([0_u8; 32]).resolve_key(
                &provider,
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key),
            ),
            Err(XmlEncError::InvalidKekSize {
                algorithm: KeyWrapAlgorithm::AesKw128,
                expected: 16,
                actual: 32,
            })
        ));
        assert_eq!(provider.unwrap_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn rejects_content_ciphertext_framing_before_resolution_or_provider_dispatch() {
        // Algorithm framing belongs to the XMLEnc facade. A permissive provider
        // and resolver must never observe malformed standard CipherValue bytes.
        for (algorithm, ciphertext_len) in [
            (DataEncryptionAlgorithm::Aes128Gcm, 27),
            (DataEncryptionAlgorithm::Aes128Cbc, 33),
        ] {
            let resolver = AllCallsResolver {
                calls: Cell::new(0),
                key: vec![0_u8; algorithm.key_len()],
            };
            let provider = PermissiveUnwrapProvider::default();
            let encrypted = EncryptedData {
                encapsulation_methods: Vec::new(),
                id: None,
                derived_keys: Vec::new(),
                agreement_methods: Vec::new(),
                encrypted_type: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: algorithm.uri().into(),
                    key_size_bits: None,
                    oaep_digest: None,
                    mgf_algorithm: None,
                    oaep_params: None,
                },
                encrypted_keys: Vec::new(),
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&vec![0_u8; ciphertext_len]),
                },
            };

            assert!(
                DecryptContext::new(&resolver)
                    .provider(&provider)
                    .decrypt_data(&encrypted)
                    .is_err()
            );
            assert_eq!(resolver.calls.get(), 0);
            assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn rejects_custom_provider_plaintext_outside_algorithm_bounds() {
        // A provider success result is still untrusted: GCM fixes the plaintext
        // length exactly, while CBC padding permits only one block-sized range.
        for (algorithm, ciphertext_len, plaintext_len) in [
            (DataEncryptionAlgorithm::Aes128Gcm, 32, 5),
            (DataEncryptionAlgorithm::Aes128Cbc, 32, 16),
        ] {
            let resolver = AllCallsResolver {
                calls: Cell::new(0),
                key: vec![0_u8; algorithm.key_len()],
            };
            let provider = PermissiveUnwrapProvider {
                plaintext: vec![0_u8; plaintext_len],
                ..PermissiveUnwrapProvider::default()
            };
            let encrypted = EncryptedData {
                encapsulation_methods: Vec::new(),
                id: None,
                derived_keys: Vec::new(),
                agreement_methods: Vec::new(),
                encrypted_type: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: algorithm.uri().into(),
                    key_size_bits: None,
                    oaep_digest: None,
                    mgf_algorithm: None,
                    oaep_params: None,
                },
                encrypted_keys: Vec::new(),
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&vec![0_u8; ciphertext_len]),
                },
            };

            let error = DecryptContext::new(&resolver)
                .provider(&provider)
                .decrypt_data(&encrypted)
                .expect_err("impossible provider output length must fail");
            match algorithm {
                DataEncryptionAlgorithm::Aes128Gcm => assert!(matches!(
                    error,
                    XmlEncError::Provider(crate::provider::ProviderError::InvalidOutputSize {
                        operation: crate::provider::ProviderOperation::Decrypt,
                        expected: 4,
                        actual: 5,
                    })
                )),
                DataEncryptionAlgorithm::Aes128Cbc => assert!(matches!(
                    error,
                    XmlEncError::Provider(crate::provider::ProviderError::InvalidOutputSizeRange {
                        operation: crate::provider::ProviderOperation::Decrypt,
                        minimum: 0,
                        maximum: 15,
                        actual: 16,
                    })
                )),
                _ => unreachable!("the regression table covers one GCM and one CBC algorithm"),
            }
            assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn rejects_malformed_aes_kw_before_custom_provider_dispatch() {
        // RFC 3394 adds exactly eight bytes to the transported content key;
        // permissive custom providers must not redefine that wire contract.
        let provider = PermissiveUnwrapProvider::default();
        for actual in [0, 23, 25] {
            let encrypted_key = EncryptedKey {
                sources: crate::xmlenc::EncryptionKeySources::default(),
                id: None,
                recipient: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: KeyWrapAlgorithm::AesKw128.uri().into(),
                    key_size_bits: None,
                    oaep_digest: None,
                    mgf_algorithm: None,
                    oaep_params: None,
                },
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&vec![0_u8; actual]),
                },
                reference_list: None,
                carried_key_name: None,
            };
            assert!(matches!(
                KekDecryptor::new([0_u8; 16]).resolve_key(
                    &provider,
                    DataEncryptionAlgorithm::Aes128Gcm,
                    Some(&encrypted_key),
                ),
                Err(XmlEncError::InvalidWrappedKeyLength {
                    expected: 24,
                    actual: output_len,
                }) if output_len == actual
            ));
        }
        assert_eq!(provider.unwrap_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn rejects_malformed_rsa_oaep_before_custom_provider_dispatch() {
        // RSA ciphertext width is the private modulus width, so malformed
        // transport bytes must be rejected before provider-owned recovery.
        let private_key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("RSA donor private key must parse");
        let provider = PermissiveUnwrapProvider::default();
        for actual in [0, 255, 257] {
            assert!(matches!(
                recover_rsa_oaep(
                    &provider,
                    &private_key,
                    &RsaOaepParameters::default(),
                    &vec![0_u8; actual],
                    DataEncryptionAlgorithm::Aes128Gcm,
                ),
                Err(XmlEncError::InvalidWrappedKeyLength {
                    expected: 256,
                    actual: output_len,
                }) if output_len == actual
            ));
        }
        assert_eq!(provider.recover_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "legacy-algorithms")]
    #[test]
    fn an_rsa_recovery_is_decided_by_its_content_work_alone() {
        // A rejected RSAES-PKCS1-v1_5 padding yields a substitute key and
        // nothing consults the padding afterwards: what the content work
        // yields under the key is the outcome, as for an accepted padding,
        // or content encrypted under the substitute would decrypt only when
        // the padding was valid and tell the two apart. The provider accepts
        // every content decryption here, so the outcome is its plaintext.
        let key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("valid RSA fixture");
        let resolver = PrivateKeyDecryptor::new(key);
        for algorithm in [
            DataEncryptionAlgorithm::Aes128Cbc,
            DataEncryptionAlgorithm::Aes192Cbc,
            DataEncryptionAlgorithm::Aes256Cbc,
            DataEncryptionAlgorithm::TripleDesCbc,
            DataEncryptionAlgorithm::Aes128Gcm,
        ] {
            let provider = PermissiveUnwrapProvider {
                plaintext: b"accepted CBC plaintext".to_vec(),
                ..PermissiveUnwrapProvider::default()
            };
            let mut encrypted = encrypted_data_with_recipients(
                &[0; 16],
                vec![associated_encrypted_key("recipient", None, None)],
                None,
            );
            encrypted.encryption_method.algorithm = algorithm.uri().into();
            *encrypted
                .cipher_data
                .inline_value_mut()
                .expect("inline ciphertext") =
                crate::base64::encode(&vec![
                    0;
                    algorithm
                        .ciphertext_len_for_plaintext(provider.plaintext.len())
                        .expect("bounded test frame")
                ]);
            encrypted.encrypted_keys[0].encryption_method.algorithm =
                KeyTransportAlgorithm::RsaPkcs1v15.uri().into();
            *encrypted.encrypted_keys[0]
                .cipher_data
                .inline_value_mut()
                .expect("inline wrapped key") = crate::base64::encode(&[0; 256]);
            let result = DecryptContext::new(&resolver)
                .provider(&provider)
                .policy(crate::policy::DecryptionPolicy {
                    data_algorithms: Some([algorithm].into()),
                    key_transport_algorithms: Some([KeyTransportAlgorithm::RsaPkcs1v15].into()),
                    ..crate::policy::DecryptionPolicy::default()
                })
                .decrypt_data(&encrypted);
            assert_eq!(
                result.expect("the content work decides").output,
                DecryptedContent::Bytes(provider.plaintext.clone()),
                "{algorithm:?}"
            );
            assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn candidate_filter_reuses_storage_and_preserves_precedence() {
        // Compact invalid widths and non-adjacent duplicates in place without
        // reordering distinct candidates or allocating a second candidate list.
        let keys = [
            vec![0; 8],
            vec![2; 16],
            vec![3; 16],
            vec![2; 16],
            vec![4; 32],
            vec![5; 16],
        ]
        .into_iter()
        .map(crate::provider::RecoveredContentKey::confirmed)
        .collect::<Vec<_>>();
        let allocation = keys.as_ptr();
        let keys = compatible_decryption_key_candidates(DataEncryptionAlgorithm::Aes128Gcm, keys)
            .expect("compatible candidates survive");
        assert_eq!(keys.as_ptr(), allocation);
        assert_eq!(keys.len(), 3);
        for (key, expected) in keys.iter().zip([2, 3, 5]) {
            assert_eq!(key.bytes(), &[expected; 16]);
        }
    }

    #[test]
    fn custom_provider_recovers_with_an_opaque_private_key() {
        // The resolver knows only the public ciphertext width; private key
        // material remains entirely behind the provider/key-handle boundary.
        let encrypted_key = EncryptedKey {
            id: None,
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: KeyTransportAlgorithm::RsaOaep11.uri().into(),
                key_size_bits: None,
                oaep_digest: Some(OaepDigestAlgorithm::Sha256.uri().into()),
                mgf_algorithm: Some(
                    OaepDigestAlgorithm::Sha256
                        .mgf_uri()
                        .expect("MGF1-SHA256 URI")
                        .into(),
                ),
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&vec![0x5a; 256]),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let provider = PermissiveUnwrapProvider::default();
        let decryptor = PrivateKeyDecryptor::provider_key(Arc::new(OpaqueRecoveryKey));

        let key = decryptor
            .resolve_key(
                &provider,
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key),
            )
            .expect("custom provider must recover through its opaque private key");

        assert_eq!(key, vec![0_u8; 16]);
        assert_eq!(provider.recover_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn rejects_truncated_gcm_and_invalid_wrapped_key() {
        // Framing and key-wrap integrity failures must occur before content is exposed.
        assert!(matches!(
            crate::provider::default_provider().decrypt_data(
                DataEncryptionAlgorithm::Aes128Gcm,
                &[0_u8; 16],
                &[0_u8; 27],
            ),
            Err(crate::provider::ProviderError::InvalidInput(
                crate::provider::ProviderInputError::AesGcmFraming
            ))
        ));
        let truncated = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: Vec::new(),
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 27]),
            },
        };
        assert!(matches!(
            DecryptContext::new(&SymmetricKeyDecryptor::new([0_u8; 16])).decrypt_data(&truncated),
            Err(XmlEncError::DataTooShort {
                algorithm: "AES-GCM",
                actual: 27,
                ..
            })
        ));
        let encrypted_key = EncryptedKey {
            id: None,
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes128".into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 24]),
            },
            reference_list: None,
            carried_key_name: None,
        };
        assert!(matches!(
            KekDecryptor::new([0_u8; 16]).resolve_key(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key)
            ),
            Err(XmlEncError::KeyWrapIntegrity)
        ));
        assert!(matches!(
            KekDecryptor::new([0_u8; 32]).resolve_key(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key)
            ),
            Err(XmlEncError::InvalidKekSize {
                algorithm: KeyWrapAlgorithm::AesKw128,
                expected: 16,
                actual: 32
            })
        ));
    }

    #[test]
    fn decrypts_oaep11_with_independent_digest_and_mgf() {
        // XMLEnc 1.1 permits the OAEP digest and MGF1 digest to differ.
        let private_key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("RSA donor private key must parse");
        let public_key = RsaPublicKey::from(&private_key);
        let session_key = [6_u8; 16];
        let label = b"xmlenc-label".to_vec();
        let wrapped = public_key
            .encrypt(
                &mut ChaCha20Rng::from_seed([17_u8; 32]),
                Oaep::<Sha256, Sha384>::new_with_mgf_hash_and_label(label.clone()),
                &session_key,
            )
            .expect("OAEP test wrapping must succeed");
        let encrypted_key = EncryptedKey {
            id: Some("wrapped-key".into()),
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: Some("recipient-a".into()),
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "http://www.w3.org/2009/xmlenc11#rsa-oaep".into(),
                key_size_bits: None,
                oaep_digest: Some("http://www.w3.org/2001/04/xmlenc#sha256".into()),
                mgf_algorithm: Some("http://www.w3.org/2009/xmlenc11#mgf1sha384".into()),
                oaep_params: Some(label),
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&wrapped),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let resolved = PrivateKeyDecryptor::new(private_key)
            .resolve_key(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key),
            )
            .expect("OAEP 1.1 wrapped key must resolve");
        assert_eq!(resolved, session_key);
    }

    #[test]
    fn decrypts_legacy_oaep_uri_with_sha256_digest() {
        // The legacy URI defaults MGF1 to SHA-1 when no xenc11:MGF child is present.
        let private_key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("RSA donor private key must parse");
        let public_key = RsaPublicKey::from(&private_key);
        let session_key = [8_u8; 16];
        let wrapped = public_key
            .encrypt(
                &mut ChaCha20Rng::from_seed([19_u8; 32]),
                Oaep::<Sha256, Sha1>::new_with_mgf_hash(),
                &session_key,
            )
            .expect("legacy OAEP URI test wrapping must succeed");
        let encrypted_key = EncryptedKey {
            id: None,
            sources: crate::xmlenc::EncryptionKeySources::default(),
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p".into(),
                key_size_bits: None,
                oaep_digest: Some("http://www.w3.org/2001/04/xmlenc#sha256".into()),
                mgf_algorithm: None,
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&wrapped),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let resolved = PrivateKeyDecryptor::new(private_key)
            .resolve_key(
                crate::provider::default_provider(),
                DataEncryptionAlgorithm::Aes128Gcm,
                Some(&encrypted_key),
            )
            .expect("legacy OAEP URI with SHA-256 must resolve");
        assert_eq!(resolved, session_key);
    }

    #[test]
    fn decrypts_sha384_oaep_with_the_xmlenc_digest_uri() {
        // XML Encryption 1.1 reserves xmlenc#sha384 for SHA-384. Exercise both
        // OAEP algorithm URIs with their absent/explicit MGF1-SHA1 forms.
        let private_key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("RSA donor private key must parse");
        let public_key = RsaPublicKey::from(&private_key);
        let session_key = [9_u8; 16];
        let digest = "http://www.w3.org/2001/04/xmlenc#sha384";

        for (algorithm, mgf_algorithm) in [
            ("http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", None),
            (
                "http://www.w3.org/2009/xmlenc11#rsa-oaep",
                Some("http://www.w3.org/2009/xmlenc11#mgf1sha1"),
            ),
        ] {
            let wrapped = public_key
                .encrypt(
                    &mut ChaCha20Rng::from_seed([23_u8; 32]),
                    Oaep::<Sha384, Sha1>::new_with_mgf_hash(),
                    &session_key,
                )
                .expect("SHA-384 OAEP test wrapping must succeed");
            let encrypted_key = EncryptedKey {
                id: None,
                sources: crate::xmlenc::EncryptionKeySources::default(),
                recipient: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: algorithm.into(),
                    key_size_bits: None,
                    oaep_digest: Some(digest.into()),
                    mgf_algorithm: mgf_algorithm.map(str::to_owned),
                    oaep_params: None,
                },
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&wrapped),
                },
                reference_list: None,
                carried_key_name: None,
            };
            let resolved = PrivateKeyDecryptor::new(private_key.clone())
                .resolve_key(
                    crate::provider::default_provider(),
                    DataEncryptionAlgorithm::Aes128Gcm,
                    Some(&encrypted_key),
                )
                .expect("official XMLENC SHA-384 URI must resolve");
            assert_eq!(resolved, session_key);
        }
    }

    #[test]
    fn rejects_unknown_oaep_digest_and_mgf_as_unsupported() {
        // Unknown algorithm URIs are declaration errors, not generic RSA failures.
        let private_key = RsaPrivateKey::from_pkcs8_pem(include_str!(
            "../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
        ))
        .expect("RSA donor private key must parse");
        let decryptor = PrivateKeyDecryptor::new(private_key);
        let mut encrypted_key = EncryptedKey {
            sources: crate::xmlenc::EncryptionKeySources::default(),
            id: None,
            recipient: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: "http://www.w3.org/2009/xmlenc11#rsa-oaep".into(),
                key_size_bits: None,
                oaep_digest: Some("urn:unsupported:digest".into()),
                mgf_algorithm: Some("http://www.w3.org/2009/xmlenc11#mgf1sha1".into()),
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 256]),
            },
            reference_list: None,
            carried_key_name: None,
        };
        assert!(matches!(
            decryptor.resolve_key(crate::provider::default_provider(), DataEncryptionAlgorithm::Aes128Gcm, Some(&encrypted_key)),
            Err(XmlEncError::UnsupportedAlgorithm(uri)) if uri == "urn:unsupported:digest"
        ));

        encrypted_key.encryption_method.oaep_digest = None;
        encrypted_key.encryption_method.mgf_algorithm = Some("urn:unsupported:mgf".into());
        assert!(matches!(
            decryptor.resolve_key(crate::provider::default_provider(), DataEncryptionAlgorithm::Aes128Gcm, Some(&encrypted_key)),
            Err(XmlEncError::UnsupportedAlgorithm(uri)) if uri == "urn:unsupported:mgf"
        ));
    }

    #[test]
    fn decryption_policy_enforces_oaep_digest_and_plaintext_limits() {
        // Algorithm and allocation policies are checked before key resolution
        // or plaintext materialization, including the document-declared MGF.
        let encrypted_key = EncryptedKey {
            id: None,
            recipient: Some("selected".into()),
            sources: crate::xmlenc::EncryptionKeySources::default(),
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: KeyTransportAlgorithm::RsaOaepMgf1p.uri().into(),
                key_size_bits: None,
                oaep_digest: Some(OaepDigestAlgorithm::Sha256.uri().into()),
                mgf_algorithm: Some(
                    OaepDigestAlgorithm::Sha384
                        .mgf_uri()
                        .expect("MGF1-SHA384 URI")
                        .into(),
                ),
                oaep_params: None,
            },
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&[0_u8; 256]),
            },
            reference_list: None,
            carried_key_name: None,
        };
        let encrypted = EncryptedData {
            encrypted_keys: vec![encrypted_key],
            ..inline_data(DataEncryptionAlgorithm::Aes128Gcm, &[0_u8; 28])
        };
        let policy = crate::policy::DecryptionPolicy {
            oaep_digests: Some(std::collections::BTreeSet::from([
                OaepDigestAlgorithm::Sha256,
            ])),
            ..crate::policy::DecryptionPolicy::default()
        };
        assert!(matches!(
            DecryptContext::new(&RecipientKeyResolver {
                recipient: "selected",
                key: vec![0_u8; 16],
            })
            .policy(policy)
            .decrypt_data(&encrypted),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::Algorithm { algorithm, .. }
            )) if algorithm == OaepDigestAlgorithm::Sha384.mgf_uri().expect("MGF1-SHA384 URI")
        ));

        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &[0_u8; 16], b"four")
            .expect("test encryption must succeed");
        let bounded = inline_data(DataEncryptionAlgorithm::Aes128Gcm, &ciphertext);
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_plaintext_bytes: 3,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        assert!(matches!(
            DecryptContext::new(&SymmetricKeyDecryptor::new([0_u8; 16]))
                .policy(policy)
                .decrypt_data(&bounded),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_PLAINTEXT_BYTES,
                    maximum: 3,
                    actual: 4
                }
            ))
        ));

        let cbc_ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Cbc, &[0_u8; 16], b"four")
            .expect("test CBC encryption must succeed");
        let bounded_cbc = inline_data(DataEncryptionAlgorithm::Aes128Cbc, &cbc_ciphertext);
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_plaintext_bytes: 4,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        assert_eq!(
            DecryptContext::new(&SymmetricKeyDecryptor::new([0_u8; 16]))
                .policy(policy)
                .decrypt_data(&bounded_cbc)
                .expect("CBC plaintext at the configured limit must decrypt")
                .output,
            DecryptedContent::Bytes(b"four".to_vec())
        );
    }

    #[test]
    fn typed_decryption_input_cannot_bypass_metadata_policy() {
        // Callers may construct EncryptedData directly instead of using the XML
        // parser, so the operation boundary must enforce the same metadata cap.
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &[0_u8; 16], b"data")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: Some("oversized".into()),
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: Vec::new(),
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_metadata_bytes: 8,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };

        let resolver = AllCallsResolver {
            calls: Cell::new(0),
            key: vec![0_u8; 16],
        };
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt_data(&encrypted),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
                    maximum: 8,
                    actual: 9,
                }
            ))
        ));
        assert_eq!(
            resolver.calls.get(),
            0,
            "metadata preflight must gate resolver-controlled work"
        );
    }

    #[test]
    fn typed_cipher_values_are_bounded_before_decode_or_resolution() {
        // Public typed input bypasses the XML parser, so the decryption boundary
        // must re-establish both content and recipient CipherValue size invariants.
        let key = [0x41_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &key, b"data")
            .expect("test encryption must succeed");
        let mut encrypted = inline_data(DataEncryptionAlgorithm::Aes128Gcm, &ciphertext);
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_plaintext_bytes: 4,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        *encrypted
            .cipher_data
            .inline_value_mut()
            .expect("inline ciphertext") = "A".repeat(48);
        assert!(matches!(
            DecryptContext::new(&SymmetricKeyDecryptor::new(key))
                .policy(policy)
                .decrypt_data(&encrypted),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_PLAINTEXT_BYTES,
                    ..
                }
            ))
        ));

        *encrypted
            .cipher_data
            .inline_value_mut()
            .expect("inline ciphertext") = crate::base64::encode(&[0_u8; 28]);
        encrypted.encrypted_keys.push(EncryptedKey {
            sources: crate::xmlenc::EncryptionKeySources::default(),
            id: None,
            recipient: None,
            key_name: None,
            encryption_method: method(KeyWrapAlgorithm::AesKw128.uri()),
            cipher_data: super::super::CipherData::Value {
                value: "A".repeat(MAX_CIPHER_VALUE_BASE64_LEN + 4),
            },
            reference_list: None,
            carried_key_name: None,
        });
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: key.to_vec(),
        };
        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::InvalidStructure(_))
        ));
        assert_eq!(resolver.candidate_calls.get(), 0);

        *encrypted.encrypted_keys[0]
            .cipher_data
            .inline_value_mut()
            .expect("inline wrapped key") = "AAAA".into();
        let aggregate_encoded_len = encrypted
            .cipher_data
            .inline_value()
            .expect("inline ciphertext")
            .len()
            + encrypted.encrypted_keys[0]
                .cipher_data
                .inline_value()
                .expect("inline wrapped key")
                .len();
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_plaintext_bytes: 4,
                max_xml_document_bytes: aggregate_encoded_len - 1,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: key.to_vec(),
        };
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt_data(&encrypted),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource:
                        crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
                    maximum,
                    actual,
                }
            )) if maximum == aggregate_encoded_len - 1 && actual == aggregate_encoded_len
        ));
        assert_eq!(resolver.candidate_calls.get(), 0);
    }

    #[cfg(feature = "experimental-pq")]
    #[test]
    fn typed_kem_width_is_checked_before_any_resolver_dispatch() {
        // Exercise the existing facade preflight with a permissive custom
        // resolver, including nested KEKs, rather than built-in KEM recovery.
        let document = crate::XmlDomDocument::parse(include_str!(
            "../../tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml"
        ))
        .expect("valid donor XML");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((crate::xmlenc::types::XMLENC_NS, "EncryptedData")))
            .expect("donor EncryptedData");
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(crate::provider::KeyEncapsulationAlgorithm::MlKem512);
        let data = super::super::parse_encrypted_data_node_with_policy(node, &policy)
            .expect("valid donor encryption metadata");
        for width in [0, 767, 769] {
            for nested in [false, true] {
                let mut encrypted = data.clone();
                encrypted.encapsulation_methods[0]
                    .ciphertext
                    .resize(width, 0);
                if nested {
                    encrypted.encrypted_keys.push(EncryptedKey {
                        sources: super::super::EncryptionKeySources {
                            encapsulation_methods: std::mem::take(
                                &mut encrypted.encapsulation_methods,
                            ),
                            ..Default::default()
                        },
                        id: None,
                        recipient: None,
                        key_name: None,
                        encryption_method: super::super::EncryptionMethod {
                            chacha: None,
                            algorithm: KeyWrapAlgorithm::AesKw128.uri().into(),
                            key_size_bits: None,
                            oaep_digest: None,
                            mgf_algorithm: None,
                            oaep_params: None,
                        },
                        cipher_data: super::super::CipherData::Bytes(vec![0; 24]),
                        reference_list: None,
                        carried_key_name: None,
                    });
                }
                let resolver = CountingResolver {
                    candidate_calls: Cell::new(0),
                    key: vec![0; 16],
                };
                let error = DecryptContext::new(&resolver)
                    .policy(policy.clone())
                    .decrypt_data(&encrypted)
                    .expect_err("malformed typed KEM width rejected");
                assert!(
                    error
                        .to_string()
                        .contains("ciphertext size does not match Algorithm"),
                    "{error}"
                );
                assert_eq!(resolver.candidate_calls.get(), 0);
            }
        }
        // A custom resolver cannot bypass the facade's default KEM/CBC gate.
        let mut encrypted = data;
        encrypted.encryption_method.algorithm = DataEncryptionAlgorithm::Aes256Cbc.uri().into();
        encrypted.cipher_data = super::super::CipherData::Bytes(vec![0; 32]);
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: vec![0; 32],
        };
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt_data(&encrypted),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::Algorithm {
                    operation: "direct KEM content without external authentication",
                    ..
                }
            ))
        ));
        assert_eq!(resolver.candidate_calls.get(), 0);
    }

    #[cfg(feature = "experimental-pq")]
    #[test]
    fn kem_encrypted_keys_are_not_counted_as_wrapped_recipients() {
        // The recipient limit counts wrapped or transported keys; an ML-KEM
        // EncryptedKey carries a KEM ciphertext bounded by the key-source and
        // cipher-value budgets instead. The KeyInfo pre-count must agree with
        // the per-key checks, so a limit of zero still admits it.
        let document = crate::XmlDomDocument::parse(include_str!(
            "../../tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml"
        ))
        .expect("valid donor XML");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((crate::xmlenc::types::XMLENC_NS, "EncryptedData")))
            .expect("donor EncryptedData");
        let mut policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_recipients: 0,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(crate::provider::KeyEncapsulationAlgorithm::MlKem512);
        let data = super::super::parse_encrypted_data_node_with_policy(node, &policy)
            .expect("an ML-KEM EncryptedKey is not a wrapped recipient");
        assert_eq!(data.encapsulation_methods.len(), 1);
        assert_eq!(data.encrypted_keys.len(), 0);
    }

    #[cfg(feature = "experimental-pq")]
    #[test]
    fn typed_kem_ciphertext_shares_aggregate_cipher_value_budget() {
        // Typed input must charge the same base64-projected KEM ciphertext as
        // XML input, including descriptors nested under an EncryptedKey.
        let xml = include_str!(
            "../../tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml"
        );
        let document = crate::XmlDomDocument::parse(xml).expect("donor XML parses");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((crate::xmlenc::types::XMLENC_NS, "EncryptedData")))
            .expect("donor EncryptedData");
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(crate::provider::KeyEncapsulationAlgorithm::MlKem512);
        let mut encrypted = super::super::parse_encrypted_data_node_with_policy(node, &policy)
            .expect("permitted donor recipient");
        let content = cipher_data_storage_len(&encrypted.cipher_data);
        let kem_encoded = 4 * encrypted.encapsulation_methods[0]
            .ciphertext
            .len()
            .div_ceil(3);
        assert!(
            validate_typed_cipher_values(
                &encrypted,
                DataEncryptionAlgorithm::Aes128Gcm,
                usize::MAX / 2,
                content + kem_encoded
            )
            .is_ok()
        );
        for nested in [false, true] {
            if nested {
                encrypted.encrypted_keys.push(EncryptedKey {
                    sources: super::super::EncryptionKeySources {
                        encapsulation_methods: std::mem::take(&mut encrypted.encapsulation_methods),
                        ..Default::default()
                    },
                    id: None,
                    recipient: None,
                    key_name: None,
                    encryption_method: super::super::EncryptionMethod {
                        chacha: None,
                        algorithm: KeyWrapAlgorithm::AesKw128.uri().into(),
                        key_size_bits: None,
                        oaep_digest: None,
                        mgf_algorithm: None,
                        oaep_params: None,
                    },
                    cipher_data: super::super::CipherData::Bytes(vec![0; 24]),
                    reference_list: None,
                    carried_key_name: None,
                });
            }
            let total = content + kem_encoded + if nested { 24 } else { 0 };
            policy.resources.max_xml_document_bytes = total - 1;
            let resolver = CountingResolver {
                candidate_calls: Cell::new(0),
                key: vec![0; 16],
            };
            assert!(
                matches!(DecryptContext::new(&resolver).policy(policy.clone()).decrypt_data(&encrypted), Err(XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit { resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES, maximum, actual })) if maximum == total - 1 && actual == total)
            );
            assert_eq!(resolver.candidate_calls.get(), 0);
        }
    }

    #[test]
    fn typed_legacy_oaep_accepts_explicit_mgf() {
        // The legacy URI defaults to MGF1-SHA1 when MGF is absent, but
        // libxmlsec1 also accepts the XMLEnc 1.1 child explicitly.
        let key = [0x43_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &key, b"data")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: vec![EncryptedKey {
                sources: crate::xmlenc::EncryptionKeySources::default(),
                id: None,
                recipient: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: KeyTransportAlgorithm::RsaOaepMgf1p.uri().into(),
                    key_size_bits: None,
                    oaep_digest: Some(OaepDigestAlgorithm::Sha256.uri().into()),
                    mgf_algorithm: Some(
                        OaepDigestAlgorithm::Sha384
                            .mgf_uri()
                            .expect("MGF1-SHA384 URI")
                            .into(),
                    ),
                    oaep_params: None,
                },
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&[0_u8; 256]),
                },
                reference_list: None,
                carried_key_name: None,
            }],
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: key.to_vec(),
        };

        assert_eq!(
            DecryptContext::new(&resolver)
                .decrypt_data(&encrypted)
                .expect("explicit legacy OAEP MGF must reach key resolution")
                .output,
            DecryptedContent::Bytes(b"data".to_vec())
        );
        assert_eq!(resolver.candidate_calls.get(), 1);
    }

    #[test]
    fn typed_zero_key_size_is_rejected_before_key_resolution() {
        // Parsed KeySize values are positive. Caller-constructed values must
        // preserve the same invariant for algorithms without a fixed AES width.
        let key = [0x45_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &key, b"data")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: vec![EncryptedKey {
                id: None,
                sources: crate::xmlenc::EncryptionKeySources::default(),
                recipient: None,
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: KeyTransportAlgorithm::RsaOaep11.uri().into(),
                    key_size_bits: Some(0),
                    oaep_digest: Some(OaepDigestAlgorithm::Sha256.uri().into()),
                    mgf_algorithm: Some(
                        OaepDigestAlgorithm::Sha256
                            .mgf_uri()
                            .expect("MGF1-SHA256 URI")
                            .into(),
                    ),
                    oaep_params: None,
                },
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&[0_u8; 256]),
                },
                reference_list: None,
                carried_key_name: None,
            }],
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: key.to_vec(),
        };

        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::InvalidStructure(message))
                if message == "KeySize must be a positive integer"
        ));
        assert_eq!(resolver.candidate_calls.get(), 0);
    }

    #[test]
    fn typed_content_method_is_validated_before_key_resolution() {
        // Caller-constructed values bypass XML parsing, so a fixed-size AES
        // KeySize mismatch must fail at the operation boundary.
        let key = [0x44_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &key, b"data")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: Some(256),
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: Vec::new(),
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let resolver = AllCallsResolver {
            calls: Cell::new(0),
            key: key.to_vec(),
        };

        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::InvalidStructure(message))
                if message.contains("requires KeySize 128, got 256")
        ));
        assert_eq!(resolver.calls.get(), 0);
    }

    #[test]
    fn unknown_encrypted_key_algorithm_never_reaches_resolver() {
        // Extension URIs cannot bypass transport/wrap allowlists by relying on
        // an application resolver that happens to return usable key bytes.
        let key = [0x42_u8; 16];
        let ciphertext = crate::provider::default_provider()
            .encrypt_data(DataEncryptionAlgorithm::Aes128Gcm, &key, b"data")
            .expect("test encryption must succeed");
        let encrypted = EncryptedData {
            encapsulation_methods: Vec::new(),
            id: None,
            derived_keys: Vec::new(),
            agreement_methods: Vec::new(),
            encrypted_type: None,
            key_name: None,
            encryption_method: super::super::EncryptionMethod {
                chacha: None,
                algorithm: DataEncryptionAlgorithm::Aes128Gcm.uri().into(),
                key_size_bits: None,
                oaep_digest: None,
                mgf_algorithm: None,
                oaep_params: None,
            },
            encrypted_keys: vec![EncryptedKey {
                id: None,
                recipient: None,
                sources: crate::xmlenc::EncryptionKeySources::default(),
                key_name: None,
                encryption_method: super::super::EncryptionMethod {
                    chacha: None,
                    algorithm: "urn:example:unknown-key-algorithm".into(),
                    key_size_bits: None,
                    oaep_digest: None,
                    mgf_algorithm: None,
                    oaep_params: None,
                },
                cipher_data: super::super::CipherData::Value {
                    value: crate::base64::encode(&[0_u8; 24]),
                },
                reference_list: None,
                carried_key_name: None,
            }],
            cipher_data: super::super::CipherData::Value {
                value: crate::base64::encode(&ciphertext),
            },
        };
        let resolver = CountingResolver {
            candidate_calls: Cell::new(0),
            key: key.to_vec(),
        };

        assert!(matches!(
            DecryptContext::new(&resolver).decrypt_data(&encrypted),
            Err(XmlEncError::UnsupportedAlgorithm(_))
        ));
        assert_eq!(resolver.candidate_calls.get(), 0);
    }

    #[test]
    fn cbc_padding_errors_do_not_expose_decrypted_octets() {
        // The error contract hides padding details, but callers still need an
        // authenticated envelope or a policy that rejects unauthenticated CBC.
        let error = map_data_decryption_error(
            DataEncryptionAlgorithm::Aes128Cbc,
            32,
            crate::provider::ProviderError::InvalidInput(
                crate::provider::ProviderInputError::AesCbcCiphertext,
            ),
        );

        assert_eq!(error.to_string(), "invalid XMLEnc padding");
    }

    #[test]
    fn replaces_element_and_content_in_caller_owned_documents() {
        // Element plaintext replaces the encrypted node itself, while Content
        // plaintext becomes children of the existing parent element.
        let key = [0x31_u8; 16];
        let element = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Element",
            "<secret id=\"visible\">value</secret>",
            None,
            true,
            &key,
        );
        assert_eq!(
            decrypt_document(&element, None, &SymmetricKeyDecryptor::new(key))
                .expect("root Element replacement must succeed")
                .output,
            "<secret id=\"visible\">value</secret>"
        );

        let content = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "before<child/>after",
            None,
            false,
            &key,
        );
        let document =
            format!("<root xmlns:xenc=\"{XMLENC_NS}\"><prefix/>{content}<suffix/></root>");
        let replaced = decrypt_document(&document, None, &SymmetricKeyDecryptor::new(key))
            .expect("nested Content replacement must succeed")
            .output;
        assert_eq!(
            replaced,
            format!(
                "<root xmlns:xenc=\"{XMLENC_NS}\"><prefix/>before<child/>after<suffix/></root>"
            )
        );
    }

    #[test]
    fn accepts_whitespace_and_comments_around_element_plaintext() {
        // Element serialization may carry harmless boundary whitespace/comments;
        // they must be preserved while the fragment still contains one element.
        let key = [0x34_u8; 16];
        let plaintext = "\n<!--before--><secret/><!--after-->\n";
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Element",
            plaintext,
            None,
            true,
            &key,
        );

        assert_eq!(
            decrypt_document(&encrypted, None, &SymmetricKeyDecryptor::new(key))
                .expect("one element with boundary trivia must be accepted")
                .output,
            plaintext
        );
    }

    #[test]
    fn decrypts_unknown_and_empty_type_hints_as_opaque_bytes() {
        // Type is an application hint, not an algorithm constraint. Unknown and
        // empty values must not prevent decryption of otherwise valid binary data.
        let key = [0x35_u8; 16];
        let plaintext = "\0opaque\u{ff}bytes";
        let unknown = encrypted_gcm_element("urn:example:binary", plaintext, None, true, &key);
        let empty = encrypted_gcm_element("", plaintext, None, true, &key).replacen(
            "<xenc:EncryptedData",
            "<xenc:EncryptedData Type=\"\"",
            1,
        );

        let parsed = parse_encrypted_data(&unknown).expect("unknown Type must remain parseable");
        assert_eq!(
            parsed.encrypted_type,
            Some(EncryptedDataType::Other("urn:example:binary".into()))
        );
        assert!(matches!(
            decrypt_document(&unknown, None, &SymmetricKeyDecryptor::new(key)),
            Err(XmlEncError::ReplacementRequiresXml)
        ));

        for encrypted in [unknown, empty] {
            assert_eq!(
                decrypt(&encrypted, &SymmetricKeyDecryptor::new(key))
                    .expect("opaque Type hints must not block decryption")
                    .output,
                DecryptedContent::Bytes(plaintext.as_bytes().to_vec())
            );
        }
    }

    #[test]
    fn selects_document_encrypted_data_by_id_and_rejects_ambiguity() {
        // Selection must never decrypt an arbitrary first match when a document
        // contains multiple encrypted regions.
        let key = [0x32_u8; 16];
        let first = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "first",
            Some("first"),
            false,
            &key,
        );
        let second = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "second",
            Some("second"),
            false,
            &key,
        );
        let document = format!("<root xmlns:xenc=\"{XMLENC_NS}\">{first}{second}</root>");
        let resolver = SymmetricKeyDecryptor::new(key);
        assert!(matches!(
            decrypt_document(&document, None, &resolver),
            Err(XmlEncError::AmbiguousEncryptedData)
        ));
        let replaced = decrypt_document(&document, Some("second"), &resolver)
            .expect("Id selection must choose exactly one encrypted region")
            .output;
        assert!(replaced.contains("second"));
        assert!(replaced.contains("Id=\"first\""));
        assert!(matches!(
            decrypt_document(&document, Some("missing"), &resolver),
            Err(XmlEncError::EncryptedDataNotFound)
        ));
    }

    #[test]
    fn selects_encrypted_data_below_a_unique_operation_start_node() {
        // CLI-compatible selection starts at an arbitrary ID-bearing ancestor;
        // missing/duplicate IDs and multiple encrypted descendants fail closed.
        let key = [0x42_u8; 16];
        let first = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "first",
            None,
            false,
            &key,
        );
        let second = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "second",
            None,
            false,
            &key,
        );
        let document = format!(
            "<root xmlns:xenc=\"{XMLENC_NS}\"><scope Id=\"first\">{first}</scope><scope Id=\"second\">{second}</scope></root>"
        );
        let resolver = SymmetricKeyDecryptor::new(key);
        let context = DecryptContext::new(&resolver);
        let replaced = context
            .decrypt_document_from_start_node(&document, Some("second"))
            .expect("ancestor ID must select its encrypted descendant")
            .output;
        assert!(replaced.contains("<scope Id=\"second\">second</scope>"));
        assert!(replaced.contains("<scope Id=\"first\"><xenc:EncryptedData"));

        assert!(matches!(
            context.decrypt_document_from_start_node(&document, Some("missing")),
            Err(XmlEncError::SelectedNodeUnavailable { id }) if id == "missing"
        ));
        let duplicate = document.replace("Id=\"second\"", "Id=\"first\"");
        assert!(matches!(
            context.decrypt_document_from_start_node(&duplicate, Some("first")),
            Err(XmlEncError::SelectedNodeUnavailable { id }) if id == "first"
        ));
        let ambiguous = format!(
            "<root xmlns:xenc=\"{XMLENC_NS}\"><scope Id=\"selected\">{first}{second}</scope></root>"
        );
        assert!(matches!(
            context.decrypt_document_from_start_node(&ambiguous, Some("selected")),
            Err(XmlEncError::AmbiguousEncryptedData)
        ));

        let first_replaced = context
            .decrypt_first_document_from_start_node(&ambiguous, Some("selected"))
            .expect("first-match selection must leave later encrypted descendants untouched")
            .output;
        assert!(first_replaced.contains("<scope Id=\"selected\">first<xenc:EncryptedData"));
        let replaced_document =
            Document::parse(&first_replaced).expect("first-match output must remain valid XML");
        assert_eq!(
            replaced_document
                .descendants()
                .filter(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
                .count(),
            1
        );
    }

    #[test]
    fn rejects_non_xml_or_malformed_document_replacement_plaintext() {
        // The document API must not expose binary content or return a document
        // made malformed by unauthenticated structure assumptions.
        let key = [0x33_u8; 16];
        let binary = encrypted_gcm_element("", "binary", None, true, &key);
        assert!(matches!(
            decrypt_document(&binary, None, &SymmetricKeyDecryptor::new(key)),
            Err(XmlEncError::ReplacementRequiresXml)
        ));

        let malformed = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Element",
            "<unclosed>",
            None,
            true,
            &key,
        );
        assert!(matches!(
            decrypt_document(&malformed, None, &SymmetricKeyDecryptor::new(key)),
            Err(XmlEncError::XmlParse(_))
        ));

        for invalid_element in ["text-only", "<first/><second/>"] {
            let encrypted = encrypted_gcm_element(
                "http://www.w3.org/2001/04/xmlenc#Element",
                invalid_element,
                None,
                false,
                &key,
            );
            let document = format!("<root xmlns:xenc=\"{XMLENC_NS}\">{encrypted}</root>");
            assert!(
                decrypt_document(&document, None, &SymmetricKeyDecryptor::new(key)).is_err(),
                "Element plaintext must contain exactly one element: {invalid_element}"
            );
        }

        let content = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "plaintext",
            None,
            false,
            &key,
        );
        let with_dtd = format!(
            "<!DOCTYPE root [<!ATTLIST root Id ID #IMPLIED>]><root xmlns:xenc=\"{XMLENC_NS}\">{content}</root>"
        );
        assert!(matches!(
            decrypt_document(&with_dtd, None, &SymmetricKeyDecryptor::new(key)),
            Err(XmlEncError::XmlParse(
                crate::xml::dom::ParseError::DtdDetected
            ))
        ));
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.xml.allow_internal_dtd = true;
        assert!(
            DecryptContext::new(&SymmetricKeyDecryptor::new(key))
                .policy(policy)
                .decrypt_document(&with_dtd, None)
                .expect("explicit internal-DTD opt-in must decrypt")
                .output
                .contains("plaintext")
        );
    }

    #[test]
    fn rejects_plaintext_markup_that_crosses_the_encrypted_region() {
        // Parsing only after raw splicing is insufficient: balanced close/reopen
        // tags can keep the document valid while moving attacker nodes outside the
        // element whose encrypted child is being replaced.
        let key = [0x36_u8; 16];
        let crossing_markup = "</parent><attacker/><parent>";
        for type_uri in [
            "http://www.w3.org/2001/04/xmlenc#Content",
            "http://www.w3.org/2001/04/xmlenc#Element",
        ] {
            let encrypted = encrypted_gcm_element(type_uri, crossing_markup, None, false, &key);
            let document =
                format!("<outer xmlns:xenc=\"{XMLENC_NS}\"><parent>{encrypted}</parent></outer>");
            assert!(
                decrypt_document(&document, None, &SymmetricKeyDecryptor::new(key)).is_err(),
                "{type_uri} plaintext must not escape its replacement boundary"
            );
        }
    }

    #[test]
    fn document_decryption_applies_byte_and_node_policy_before_parsing() {
        // Caller-owned XML must meet the compiled resource policy before the
        // initial DOM allocation; reparsed output uses the same node ceiling.
        let key = [0x38_u8; 16];
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "plaintext",
            None,
            false,
            &key,
        );
        let document = format!("<root xmlns:xenc=\"{XMLENC_NS}\"><a/>{encrypted}</root>");
        let byte_policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_document_bytes: document.len() - 1,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        assert!(matches!(
            DecryptContext::new(&SymmetricKeyDecryptor::new(key))
                .policy(byte_policy)
                .decrypt_document(&document, None),
            Err(XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DOCUMENT,
                maximum,
                actual,
            })) if maximum == document.len() - 1 && actual == document.len()
        ));

        let node_policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_nodes: 3,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        assert!(matches!(
            DecryptContext::new(&SymmetricKeyDecryptor::new(key))
                .policy(node_policy)
                .decrypt_document(&document, None),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_NODES,
                    maximum: 3,
                    actual: 4,
                }
            ))
        ));
    }

    #[test]
    fn decryption_entry_points_enforce_policy_depth() {
        // Depth validation precedes EncryptedData selection for both borrowed
        // and retained documents, including inputs parsed under wider defaults.
        let xml = "<root><child><leaf/></child></root>";
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_depth: 2,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        let resolver = SymmetricKeyDecryptor::new([0_u8; 16]);
        let mut document = XmlDocument::parse(xml).expect("wide retained fixture must parse");

        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy.clone())
                .decrypt_document(xml, None),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_DEPTH,
                    maximum: 2,
                    actual: 3,
                }
            ))
        ));
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt_owned_document(&mut document, None),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_DEPTH,
                    maximum: 2,
                    actual: 3,
                }
            ))
        ));
    }

    #[test]
    fn fragment_validation_does_not_charge_its_internal_wrapper_node() {
        // The caller's node ceiling applies to input and output XML, not the
        // implementation-only element used to prove replacement boundaries.
        let key = [0x39_u8; 16];
        let plaintext = "<item/>".repeat(20);
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            &plaintext,
            None,
            false,
            &key,
        );
        let document = format!("<root xmlns:xenc=\"{XMLENC_NS}\">{encrypted}</root>");
        let resolver = SymmetricKeyDecryptor::new(key);
        let expected = decrypt_document(&document, None, &resolver)
            .expect("unbounded setup decryption must succeed")
            .output;
        let exact_output_nodes = Document::parse(&expected)
            .expect("decrypted output must parse")
            .descendants()
            .count();
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_nodes: exact_output_nodes,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };

        assert_eq!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt_document(&document, None)
                .expect("temporary wrapper must not consume caller node budget")
                .output,
            expected
        );
    }

    #[test]
    fn owned_decryption_rejects_projected_node_limit_atomically() {
        // The owned document may have been parsed under a broader ceiling than
        // this operation; expanded plaintext must be bounded before mutation.
        let key = [0x3a_u8; 16];
        let plaintext = "<item/>".repeat(64);
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            &plaintext,
            None,
            false,
            &key,
        );
        let mut document = XmlDocument::parse(format!(
            "<root xmlns:xenc=\"{XMLENC_NS}\">{encrypted}</root>"
        ))
        .expect("owned encrypted fixture must parse");
        let input_nodes = document.with_view(view_node_count);
        let before = document.as_xml().to_owned();
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_nodes: input_nodes,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };

        let error = DecryptContext::new(&SymmetricKeyDecryptor::new(key))
            .policy(policy)
            .decrypt_owned_document(&mut document, None)
            .expect_err("expanded plaintext must exceed the operation node ceiling");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_NODES,
                maximum,
                ..
            }) if maximum == input_nodes
        ));
        assert_eq!(document.as_xml(), before);
        assert_eq!(document.generation(), 0);
    }

    #[test]
    fn owned_decryption_reports_decrypted_depth_as_policy() {
        // The encrypted envelope can satisfy the active depth policy while its
        // plaintext replacement exceeds it. That rejection must retain the
        // typed policy contract and leave the owned document untouched.
        let key = [0x3b_u8; 16];
        let plaintext = format!("{}value{}", "<nested>".repeat(32), "</nested>".repeat(32));
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Element",
            &plaintext,
            None,
            false,
            &key,
        );
        let mut document = XmlDocument::parse(format!(
            "<root xmlns:xenc=\"{XMLENC_NS}\">{encrypted}</root>"
        ))
        .expect("encrypted fixture must parse");
        let input_depth = document.with_view(view_max_depth);
        let before = document.as_xml().to_owned();
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_xml_depth: input_depth,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };

        let error = DecryptContext::new(&SymmetricKeyDecryptor::new(key))
            .policy(policy)
            .decrypt_owned_document(&mut document, None)
            .expect_err("deep plaintext must exceed the active depth policy");

        assert!(matches!(
            error,
            XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DEPTH,
                maximum,
                actual,
            }) if maximum == input_depth && actual > maximum
        ));
        assert_eq!(document.as_xml(), before);
        assert_eq!(document.generation(), 0);
    }

    #[test]
    fn validates_replacement_plaintext_in_its_namespace_context() {
        // Decrypted fragments inherit namespaces from the encrypted node's
        // ancestors, so boundary validation must occur inside the source document.
        let key = [0x37_u8; 16];
        let encrypted = encrypted_gcm_element(
            "http://www.w3.org/2001/04/xmlenc#Content",
            "<shared:child/>",
            None,
            false,
            &key,
        );
        let document = format!(
            "<root xmlns:xenc=\"{XMLENC_NS}\" xmlns:shared=\"urn:shared\">{encrypted}</root>"
        );
        let decrypted = decrypt_document(&document, None, &SymmetricKeyDecryptor::new(key))
            .expect("inherited namespace prefixes must remain valid");
        assert_eq!(
            decrypted.output,
            format!(
                "<root xmlns:xenc=\"{XMLENC_NS}\" xmlns:shared=\"urn:shared\"><shared:child/></root>"
            )
        );
    }

    fn encrypted_gcm_element(
        type_uri: &str,
        plaintext: &str,
        id: Option<&str>,
        declare_namespace: bool,
        key: &[u8; 16],
    ) -> String {
        let nonce = [0x44_u8; 12];
        let mut ciphertext = plaintext.as_bytes().to_vec();
        Aes128Gcm::new_from_slice(key)
            .expect("fixed content key length")
            .encrypt_in_place(&nonce.into(), b"", &mut ciphertext)
            .expect("test encryption must succeed");
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ciphertext);
        let namespace = declare_namespace
            .then_some(format!(" xmlns:xenc=\"{XMLENC_NS}\""))
            .unwrap_or_default();
        let data_type = (!type_uri.is_empty())
            .then_some(format!(" Type=\"{type_uri}\""))
            .unwrap_or_default();
        let id = id
            .map(|value| format!(" Id=\"{value}\""))
            .unwrap_or_default();
        format!(
            "<xenc:EncryptedData{namespace}{data_type}{id}><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>",
            crate::base64::encode(&wire)
        )
    }
}
