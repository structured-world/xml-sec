//! Signing-side `XMLDSig` digest computation.
//!
//! This pass fills `<DigestValue>` elements before `<SignedInfo>` is
//! canonicalized and signed. It intentionally uses a signing-template parser
//! instead of [`crate::xmldsig::parse::parse_signed_info`], because verification
//! must continue to reject empty or malformed stored digest values.

// Our codec calls are qualified: a consumer enabling `rsa`'s own codecs puts
// same-named `pkcs8`/`spki` trait methods on these key types.
use crate::rsa_encoding::{RsaPrivateKeyEncoding, RsaPublicKeyEncoding};
use crate::xml::dom::{Document, Node, NodeId};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use p521::ecdsa::{
    Signature as P521Signature, SigningKey as P521SigningKey, VerifyingKey as P521VerifyingKey,
};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1v15::Signature as RsaPkcs1v15Signature;
use rsa::pkcs1v15::SigningKey as RsaPkcs1v15SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use signature::hazmat::{PrehashSigner, RandomizedPrehashSigner};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    ops::Range,
    sync::Arc,
};
use zeroize::Zeroizing;

use crate::operation::{
    OperationExecutionContext, OperationNodeId, OperationNodeKind, OperationPlanError,
    OperationStage,
};

use super::builder::{SignatureBuilder, SignatureBuilderError};
use super::digest::DigestAlgorithm;
use super::mutation::{
    XmlMutationError, fill_signed_info_digest_values_at_index_with_budget,
    merge_key_info_source_in_document, padded_base64_len_for_xml,
};
use super::parse::{
    EC_P256_OID, EC_P384_OID, EC_P521_OID, MAX_REFERENCES_PER_SIGNATURE, SignatureAlgorithm,
    XMLDSIG_NS, parse_signed_info_with_pending_digests,
};
use super::signature::{encode_ecdsa_signature_as_der, maximum_ecdsa_der_signature_len};
use super::signing_key::{SigningKey, SigningKeyError, SigningPublicKeyInfo};
use super::transforms::{
    BASE64_TRANSFORM_URI, ENVELOPED_SIGNATURE_URI, MAX_TRANSFORMS_PER_REFERENCE, Transform,
    TransformExecutionBudget, TransformOptions, XPATH_FILTER2_TRANSFORM_URI, XPATH_TRANSFORM_URI,
    XPathHereSemantics, XPathSignatureParseBudget, execute_transforms_with_dependency_nodes,
    map_c14n_resource_policy_violation, parse_transforms_with_budget,
    validate_signing_transform_policy,
};
use super::types::TransformError;
use super::uri::{
    ExternalResourceContext, ExternalResourceMapError, UriReferenceResolver,
    validate_external_resource_map, validate_signing_reference_request,
    validate_signing_reference_uri,
};
use super::verify::parse_signature_children;
use crate::document::{
    DocumentParseSettings, SplicedElement, XmlDocument, XmlDocumentError, XmlParseWorkBudget,
};

/// Result for one computed signing-template reference digest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "use the computed digest value to fill the corresponding <DigestValue>"]
pub struct ComputedReferenceDigest {
    /// Zero-based reference index in `<SignedInfo>` document order.
    pub index: usize,
    /// Reference URI used for same-document dereference.
    pub uri: String,
    /// Digest algorithm declared by `<DigestMethod>`.
    pub digest_method: DigestAlgorithm,
    /// Base64-encoded digest value ready for `<DigestValue>`.
    pub digest_value: String,
}

/// Errors returned by the `XMLDSig` signing digest pass.
#[derive(Debug, thiserror::Error)]
pub enum SigningDigestError {
    /// The selected provider could not compute a reference digest.
    #[error("cryptographic provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    /// The compiled signing policy rejected input while processing References.
    ///
    /// The lower-level digest APIs return this variant directly. The full
    /// signing pipeline promotes every policy failure to [`SigningError::Policy`].
    #[error("signing policy violation: {0}")]
    Policy(#[from] crate::policy::PolicyViolation),

    /// The input XML document is not well-formed.
    #[error("XML parse error: {0}")]
    XmlParse(#[from] crate::xml::dom::ParseError),

    /// The owned document boundary rejected a signing mutation.
    #[error("XML document error: {0}")]
    Document(#[from] XmlDocumentError),

    /// Required `XMLDSig` element is missing.
    #[error("missing required element: <{element}>")]
    MissingElement {
        /// Required element name.
        element: &'static str,
    },

    /// `XMLDSig` template structure is invalid.
    #[error("invalid signing template: {0}")]
    InvalidStructure(String),

    /// Digest algorithm URI is not supported.
    #[error("unsupported digest algorithm: {uri}")]
    UnsupportedAlgorithm {
        /// Unrecognized algorithm URI.
        uri: String,
    },

    /// Digest algorithm is supported for verification but disabled for signing.
    #[error("digest algorithm is disabled for signing: {uri}")]
    SigningAlgorithmDisabled {
        /// Algorithm URI rejected for new signatures.
        uri: &'static str,
    },

    /// URI dereference or transform execution failed.
    #[error("reference processing error: {0}")]
    Transform(#[from] TransformError),

    /// Writing computed digest values back into XML failed.
    #[error("XML mutation error: {0}")]
    XmlMutation(#[from] XmlMutationError),
}

impl From<OperationPlanError> for SigningDigestError {
    fn from(error: OperationPlanError) -> Self {
        Self::InvalidStructure(error.to_string())
    }
}

/// Errors returned by the full `XMLDSig` signing pipeline.
#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    /// Key establishment failed before the consuming HMAC operation.
    #[error(transparent)]
    KeyEstablishment(#[from] crate::key_establishment::KeyEstablishmentError),
    /// The compiled signing policy rejected input outside the Reference digest stage.
    #[error("signing policy violation: {0}")]
    Policy(#[from] crate::policy::PolicyViolation),

    /// Reference digest computation failed.
    #[error("signing digest pass failed: {0}")]
    Digest(SigningDigestError),

    /// Parsing `<SignedInfo>` or its methods failed during template validation.
    #[error("failed to parse SignedInfo: {0}")]
    ParseSignedInfo(super::parse::ParseError),

    /// `SignedInfo` canonicalization failed.
    #[error("SignedInfo canonicalization failed: {0}")]
    Canonicalization(#[from] crate::c14n::C14nError),

    /// Signing key preparation or signing failed.
    #[error("signing key error: {0}")]
    Key(#[from] SigningKeyError),

    /// A signing provider returned bytes that cannot encode this key's signature.
    #[error("signature output must be {expected} bytes, got {actual}")]
    InvalidSignatureOutputLength {
        /// Exact `XMLDSig` wire length implied by the signing public key.
        expected: usize,
        /// Actual provider output length.
        actual: usize,
    },

    /// Writing `<SignatureValue>` failed.
    #[error("XML mutation error: {0}")]
    XmlMutation(XmlMutationError),

    /// Writing `<KeyInfo>` failed.
    #[error("KeyInfo writer error: {0}")]
    KeyInfo(#[from] KeyInfoWriteError),

    /// The owned XML document boundary rejected an identity or mutation.
    #[error("XML document error: {0}")]
    Document(#[from] XmlDocumentError),

    /// Signature template generation failed.
    #[error("signature template error: {0}")]
    Template(SignatureBuilderError),

    /// The document or the signature needs the document's tree; an operation
    /// on the whole document can sign it.
    #[error("not processed while reading the document: {0}")]
    NotStreamable(#[from] super::NotStreamable),

    /// The source of a streamed document failed.
    #[error("reading the document failed: {0}")]
    Source(#[source] super::SourceError),

    /// The sink of a streamed document failed. It may have taken a part of the
    /// signed document.
    #[error("writing the document failed: {0}")]
    Destination(#[source] super::SinkError),

    /// Two reads of a streamed document returned different bytes.
    #[error("the document changed between two reads of its source")]
    SourceChanged,

    /// The document has more bytes after its signature than were held, and the
    /// source cannot be read again.
    #[error(
        "the document has more than the {maximum} bytes held after its signature, and its source is read once"
    )]
    SourceReadOnce {
        /// Effective `max_streamed_prefix_bytes` of the policy.
        maximum: usize,
    },
}

impl From<OperationPlanError> for SigningError {
    fn from(error: OperationPlanError) -> Self {
        SigningDigestError::from(error).into()
    }
}

impl From<SigningDigestError> for SigningError {
    fn from(error: SigningDigestError) -> Self {
        match error {
            SigningDigestError::XmlMutation(XmlMutationError::Policy(error))
            | SigningDigestError::Policy(error)
            | SigningDigestError::Transform(TransformError::Policy(error)) => Self::Policy(error),
            SigningDigestError::Document(error) => Self::Document(error),
            error => Self::Digest(error),
        }
    }
}

impl From<super::parse::ParseError> for SigningError {
    fn from(error: super::parse::ParseError) -> Self {
        match error {
            super::parse::ParseError::Policy(error)
            | super::parse::ParseError::Transform(TransformError::Policy(error)) => {
                Self::Policy(error)
            }
            error => Self::ParseSignedInfo(error),
        }
    }
}

impl From<XmlMutationError> for SigningError {
    fn from(error: XmlMutationError) -> Self {
        match error {
            XmlMutationError::Policy(error) => Self::Policy(error),
            error => Self::XmlMutation(error),
        }
    }
}

impl From<SignatureBuilderError> for SigningError {
    fn from(error: SignatureBuilderError) -> Self {
        match error {
            SignatureBuilderError::Policy(error) => Self::Policy(error),
            error => Self::Template(error),
        }
    }
}

/// Validate that a key can produce the requested algorithm under `policy`.
///
/// Key registries can use this preflight before selecting a candidate, ensuring
/// lax ordered searches skip keys that the signing operation would reject.
///
/// # Errors
/// Returns candidate-budget or algorithm-policy refusal, invalid key metadata,
/// an unsupported key/method pairing, or the key's metadata callback failure.
pub fn validate_signing_key(
    key: &dyn SigningKey,
    algorithm: SignatureAlgorithm,
    policy: &crate::policy::SigningPolicy,
) -> Result<(), SigningError> {
    policy.resources.validate_key_candidates(1)?;
    policy.check_signature_algorithm(algorithm)?;
    expected_signature_output_len(key, algorithm, policy, None).map(|_| ())
}

#[expect(
    clippy::expect_used,
    reason = "the DSA arm matched a DSA algorithm, which has a component length"
)]
fn expected_signature_output_len(
    key: &dyn SigningKey,
    algorithm: SignatureAlgorithm,
    policy: &crate::policy::SigningPolicy,
    hmac_output_length_bits: Option<usize>,
) -> Result<usize, SigningError> {
    // Method parameters are untrusted; reject them before external key callbacks.
    if let Some(full_bits) = algorithm.hmac_output_bits() {
        policy
            .hmac
            .validate_output(algorithm, hmac_output_length_bits.unwrap_or(full_bits))?;
    }
    let public_key = key.public_key_info()?;
    let expected = match (algorithm, public_key) {
        (
            SignatureAlgorithm::PostQuantum(algorithm),
            SigningPublicKeyInfo::PostQuantum {
                algorithm: key_algorithm,
                ..
            },
        ) if algorithm == key_algorithm => algorithm.signature_len(),
        (
            algorithm,
            SigningPublicKeyInfo::EdDsa {
                algorithm: key_algorithm,
                ..
            },
        ) if algorithm.eddsa_key_algorithm() == Some(key_algorithm) => algorithm
            .eddsa_signature_len()
            .ok_or(SigningKeyError::InvalidPublicKeyInfo)?,
        (
            method,
            SigningPublicKeyInfo::Rsa {
                modulus, exponent, ..
            },
        ) if method.is_rsa() => expected_rsa_signature_len(method, &modulus, &exponent, policy)?,
        (method, SigningPublicKeyInfo::Ec { public_key, .. })
            if method.ecdsa_digest().is_some()
                && public_key.first() == Some(&0x04)
                && public_key.len() > 1
                && (public_key.len() - 1).is_multiple_of(2) =>
        {
            // XMLDSig serializes ECDSA as fixed-width r || s. An uncompressed
            // SEC1 public point is 0x04 || x || y with the same field width.
            public_key.len() - 1
        }
        (
            algorithm @ (SignatureAlgorithm::DsaSha1 | SignatureAlgorithm::DsaSha256),
            SigningPublicKeyInfo::Dsa {
                modulus_bits,
                component_len,
                ..
            },
        ) => {
            policy.dsa_keys.validate_modulus_bits(modulus_bits)?;
            let required_component_len = algorithm
                .dsa_component_len()
                .expect("DSA algorithm matched above");
            if component_len != required_component_len {
                return Err(SigningKeyError::UnsupportedAlgorithm {
                    uri: algorithm.uri().to_owned(),
                }
                .into());
            }
            component_len.saturating_mul(2)
        }
        (method, SigningPublicKeyInfo::Hmac { key_bits })
            if method.hmac_output_bits().is_some() =>
        {
            policy.hmac.validate_key_bits(key_bits)?;
            let output_bits = hmac_output_length_bits.unwrap_or(
                algorithm
                    .hmac_output_bits()
                    .ok_or(SigningKeyError::InvalidPublicKeyInfo)?,
            );
            output_bits / 8
        }
        (
            SignatureAlgorithm::RsaSha1
            | SignatureAlgorithm::RsaSha224
            | SignatureAlgorithm::RsaSha256
            | SignatureAlgorithm::RsaSha384
            | SignatureAlgorithm::RsaSha512,
            SigningPublicKeyInfo::Ec { .. }
            | SigningPublicKeyInfo::Dsa { .. }
            | SigningPublicKeyInfo::Hmac { .. },
        )
        | (
            SignatureAlgorithm::EcdsaSha1
            | SignatureAlgorithm::EcdsaSha224
            | SignatureAlgorithm::EcdsaSha256
            | SignatureAlgorithm::EcdsaSha384
            | SignatureAlgorithm::EcdsaSha512
            | SignatureAlgorithm::EcdsaSha3_224
            | SignatureAlgorithm::EcdsaSha3_256
            | SignatureAlgorithm::EcdsaSha3_384
            | SignatureAlgorithm::EcdsaSha3_512,
            SigningPublicKeyInfo::Rsa { .. }
            | SigningPublicKeyInfo::Dsa { .. }
            | SigningPublicKeyInfo::Hmac { .. },
        ) => {
            return Err(SigningKeyError::UnsupportedAlgorithm {
                uri: algorithm.uri().to_owned(),
            }
            .into());
        }
        _ => return Err(SigningKeyError::InvalidPublicKeyInfo.into()),
    };
    Ok(expected)
}

fn expected_rsa_signature_len(
    method: SignatureAlgorithm,
    modulus: &[u8],
    exponent: &[u8],
    policy: &crate::policy::SigningPolicy,
) -> Result<usize, SigningError> {
    let width = policy
        .rsa_keys
        .validate_components("signing", modulus, exponent)?;
    // RFC 8017 section 9.2 step 3: emLen < tLen + 11 is "intended encoded
    // message length too short"; such a key cannot sign with this method.
    if let Some(digest_info) = method.pkcs1_digest_info_len()
        && width < digest_info + 11
    {
        return Err(SigningKeyError::UnsupportedAlgorithm {
            uri: method.uri().to_owned(),
        }
        .into());
    }
    if let Some(parameters) = method.rsa_pss_parameters() {
        let normalized = modulus
            .iter()
            .position(|byte| *byte != 0)
            .map(|start| &modulus[start..])
            .ok_or(SigningKeyError::InvalidPublicKeyInfo)?;
        let bits = normalized.len() * 8 - normalized[0].leading_zeros() as usize;
        if !parameters.fits_modulus_bits(bits) {
            return Err(SigningKeyError::InvalidPublicKeyInfo.into());
        }
    }
    Ok(width)
}

fn validate_signature_output(expected: usize, signature: &[u8]) -> Result<(), SigningError> {
    if signature.len() != expected {
        return Err(SigningError::InvalidSignatureOutputLength {
            expected,
            actual: signature.len(),
        });
    }
    Ok(())
}

/// Writes signing key metadata into a template `<KeyInfo>` element.
pub trait KeyInfoWriter {
    /// Return XML child content for the direct `<Signature>/<KeyInfo>` element.
    ///
    /// # Errors
    /// Returns key metadata, unsupported key representation, certificate
    /// mismatch, policy or serialization failures from the selected writer.
    fn write_key_info(&self, signing_key: &dyn SigningKey) -> Result<String, KeyInfoWriteError>;

    /// Write key metadata through the cryptographic provider selected for the operation.
    ///
    /// Writers that do not perform cryptographic operations can rely on this
    /// default. Digest- or signature-producing writers must override it.
    ///
    /// # Errors
    /// Propagates metadata/serialization failures and any selected-provider
    /// failure needed to produce the writer's key information.
    fn write_key_info_with_provider(
        &self,
        signing_key: &dyn SigningKey,
        provider: &dyn crate::provider::CryptoProvider,
    ) -> Result<String, KeyInfoWriteError> {
        let _ = provider;
        self.write_key_info(signing_key)
    }

    /// Write with the operation's retained certificate admission account.
    /// Certificate-processing writers override this hook; other writers retain
    /// their provider-aware serialization contract without creating a parser.
    ///
    /// # Errors
    /// Propagates writer failures and, for certificate-processing writers,
    /// resource admission and certificate parsing errors from this session.
    fn write_key_info_in_session(
        &self,
        signing_key: &dyn SigningKey,
        provider: &dyn crate::provider::CryptoProvider,
        parsing: &mut super::parse::KeyInfoParsingSession<'_>,
    ) -> Result<String, KeyInfoWriteError> {
        let _ = parsing;
        self.write_key_info_with_provider(signing_key, provider)
    }
}

/// Errors while preparing `XMLDSig` signing `<KeyInfo>` output.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyInfoWriteError {
    /// Certificate processing exceeded the operation's resource allowance.
    #[error("certificate processing rejected by policy: {0}")]
    Policy(#[from] crate::policy::PolicyViolation),
    /// The selected provider could not produce cryptographic key metadata.
    #[error("cryptographic provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    /// PEM input could not be parsed.
    #[error("invalid PEM certificate")]
    InvalidCertificatePem,

    /// PEM block was not an X.509 certificate.
    #[error("invalid certificate format: expected CERTIFICATE PEM, got {label}")]
    InvalidCertificateFormat {
        /// Actual PEM label.
        label: String,
    },

    /// DER bytes could not be decoded as one complete X.509 certificate.
    #[error("invalid X.509 certificate DER")]
    InvalidCertificateDer,

    /// A certificate-backed `KeyInfo` writer requires at least one certificate.
    #[error("X.509 certificate chain must not be empty")]
    EmptyCertificateChain,

    /// The signing key could not expose public-key material for validation.
    #[error("signing key public-key extraction failed: {0}")]
    SigningKey(#[from] SigningKeyError),

    /// Symmetric signing keys cannot expose an asymmetric public key value.
    #[error("signing key has no DER-encodable public key")]
    MissingPublicKey,

    /// The selected writer cannot represent this public-key family.
    #[error("signing key cannot be represented as XMLDSig KeyValue")]
    UnsupportedKeyValue,

    /// The configured certificate does not contain the signing key's public key.
    #[error("X.509 certificate public key does not match signing key")]
    CertificateKeyMismatch,
}

/// Writes the signing key's SPKI as `XMLDSig` 1.1 `DEREncodedKeyValue`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DerEncodedKeyValueInfoWriter;

impl KeyInfoWriter for DerEncodedKeyValueInfoWriter {
    fn write_key_info(&self, signing_key: &dyn SigningKey) -> Result<String, KeyInfoWriteError> {
        let public_key = signing_key.public_key_info()?;
        let spki_der = public_key
            .spki_der()
            .ok_or(KeyInfoWriteError::MissingPublicKey)?;
        let encoded = crate::base64::encode(spki_der);
        Ok(format!(
            "<dsig11:DEREncodedKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">{encoded}</dsig11:DEREncodedKeyValue>"
        ))
    }
}

/// Writes RSA, DSA, or `XMLDSig` 1.1 EC public parameters as `KeyValue`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyValueInfoWriter;

impl KeyInfoWriter for KeyValueInfoWriter {
    fn write_key_info(&self, signing_key: &dyn SigningKey) -> Result<String, KeyInfoWriteError> {
        let encode = crate::base64::encode;
        match signing_key.public_key_info()? {
            SigningPublicKeyInfo::Rsa {
                modulus, exponent, ..
            } => Ok(format!(
                "<ds:KeyValue xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:RSAKeyValue><ds:Modulus>{}</ds:Modulus><ds:Exponent>{}</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>",
                encode(&modulus),
                encode(&exponent)
            )),
            SigningPublicKeyInfo::Ec {
                curve_oid,
                public_key,
                ..
            } => Ok(format!(
                "<ds:KeyValue xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\"><dsig11:NamedCurve URI=\"urn:oid:{curve_oid}\"/><dsig11:PublicKey>{}</dsig11:PublicKey></dsig11:ECKeyValue></ds:KeyValue>",
                encode(&public_key)
            )),
            SigningPublicKeyInfo::Dsa { p, q, g, y, .. } => Ok(format!(
                "<ds:KeyValue xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:DSAKeyValue><ds:P>{}</ds:P><ds:Q>{}</ds:Q><ds:G>{}</ds:G><ds:Y>{}</ds:Y></ds:DSAKeyValue></ds:KeyValue>",
                encode(&p),
                encode(&q),
                encode(&g),
                encode(&y)
            )),
            SigningPublicKeyInfo::Hmac { .. }
            | SigningPublicKeyInfo::EdDsa { .. }
            | SigningPublicKeyInfo::PostQuantum { .. } => {
                Err(KeyInfoWriteError::UnsupportedKeyValue)
            }
        }
    }
}

/// `<KeyInfo>` writer that embeds an ordered DER X.509 certificate chain.
pub struct X509CertificateKeyInfoWriter {
    certificates_der: Vec<Vec<u8>>,
}

impl X509CertificateKeyInfoWriter {
    /// Parse a PEM `CERTIFICATE` block for `XMLDSig` `<X509Certificate>` output.
    ///
    /// # Errors
    /// Returns malformed PEM/certificate framing or certificate parsing and
    /// resource failures from the DER constructor.
    pub fn from_pem(certificate_pem: &str) -> Result<Self, KeyInfoWriteError> {
        Self::from_pem_chain([certificate_pem])
    }

    /// Parse a leaf-first sequence of PEM `CERTIFICATE` blocks for `<X509Data>`.
    ///
    /// The first certificate must identify the signing key. Remaining issuer
    /// certificates are emitted in caller order; this writer does not build or
    /// validate issuer relationships because trust remains caller-owned.
    ///
    /// # Errors
    /// Returns invalid PEM/certificate framing, an empty chain, or certificate
    /// parsing and resource admission failures.
    pub fn from_pem_chain<I, S>(certificate_pems: I) -> Result<Self, KeyInfoWriteError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut certificates_der = Vec::new();
        for certificate_pem in certificate_pems {
            certificates_der.push(parse_certificate_pem(certificate_pem.as_ref())?);
        }
        Self::from_der_chain(certificates_der)
    }

    /// Validate and store DER certificate bytes for `XMLDSig` `<X509Certificate>` output.
    ///
    /// # Errors
    /// Returns certificate parsing or resource admission failures.
    pub fn from_der(certificate_der: &[u8]) -> Result<Self, KeyInfoWriteError> {
        Self::from_der_chain([certificate_der])
    }

    /// Validate and store a leaf-first DER certificate chain for `<X509Data>`.
    ///
    /// The first certificate must identify the signing key. Remaining issuer
    /// certificates are emitted in caller order; this writer does not build or
    /// validate issuer relationships because trust remains caller-owned.
    ///
    /// # Errors
    /// Returns an empty chain, invalid certificate encoding or refusal by the
    /// standalone constructor's default certificate-resource account.
    pub fn from_der_chain<I, B>(certificates_der: I) -> Result<Self, KeyInfoWriteError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let resources = crate::policy::ResourcePolicy::default();
        let mut parsing = super::parse::KeyInfoParsingSession::new(&resources)
            .map_err(certificate_parse_write_error)?;
        Self::from_der_chain_in_session(certificates_der, &mut parsing)
    }

    /// Validate and retain certificates in the caller's bounded ingestion account.
    /// Unlike the default standalone constructor, this does not restore defaults.
    ///
    /// # Errors
    /// Returns an empty chain, certificate parsing failure or refusal by the
    /// caller's retained certificate-resource account.
    pub fn from_der_chain_in_session<I, B>(
        chain: I,
        parsing: &mut super::parse::KeyInfoParsingSession<'_>,
    ) -> Result<Self, KeyInfoWriteError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let certificates_der = chain
            .into_iter()
            .map(|certificate_der| {
                let certificate_der = certificate_der.as_ref();
                parsing
                    .with_certificate_public_key(certificate_der, |_| ())
                    .map_err(certificate_parse_write_error)?;
                Ok::<_, KeyInfoWriteError>(certificate_der.to_vec())
            })
            .collect::<Result<Vec<_>, _>>()?;
        if certificates_der.is_empty() {
            return Err(KeyInfoWriteError::EmptyCertificateChain);
        }
        Ok(Self { certificates_der })
    }
}

fn certificate_parse_write_error(error: super::parse::ParseError) -> KeyInfoWriteError {
    match error {
        super::parse::ParseError::Policy(error) => KeyInfoWriteError::Policy(error),
        _ => KeyInfoWriteError::InvalidCertificateDer,
    }
}

fn parse_certificate_pem(certificate_pem: &str) -> Result<Vec<u8>, KeyInfoWriteError> {
    let mut pem = super::signature::PemBlock::decode(certificate_pem)
        .ok_or(KeyInfoWriteError::InvalidCertificatePem)?;
    if pem.label != "CERTIFICATE" {
        return Err(KeyInfoWriteError::InvalidCertificateFormat { label: pem.label });
    }
    // A certificate is public; take the buffer instead of copying it.
    Ok(std::mem::take(&mut *pem.contents))
}

impl KeyInfoWriter for X509CertificateKeyInfoWriter {
    fn write_key_info(&self, signing_key: &dyn SigningKey) -> Result<String, KeyInfoWriteError> {
        let resources = crate::policy::ResourcePolicy::default();
        let mut parsing = super::parse::KeyInfoParsingSession::new(&resources)
            .map_err(certificate_parse_write_error)?;
        self.write_key_info_in_session(
            signing_key,
            crate::provider::default_provider(),
            &mut parsing,
        )
    }

    fn write_key_info_in_session(
        &self,
        signing_key: &dyn SigningKey,
        _provider: &dyn crate::provider::CryptoProvider,
        parsing: &mut super::parse::KeyInfoParsingSession<'_>,
    ) -> Result<String, KeyInfoWriteError> {
        for (index, der) in self.certificates_der.iter().enumerate() {
            parsing
                .with_certificate_public_key(der, |spki| {
                    if index == 0 && signing_key.public_key_info()?.spki_der() != Some(spki) {
                        return Err(KeyInfoWriteError::CertificateKeyMismatch);
                    }
                    Ok(())
                })
                .map_err(certificate_parse_write_error)??;
        }
        let start = "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">";
        let mut length = start.len() + "</X509Data>".len();
        for der in &self.certificates_der {
            length = length
                .checked_add(
                    der.len()
                        .div_ceil(3)
                        .checked_mul(4)
                        .ok_or(KeyInfoWriteError::InvalidCertificateDer)?
                        + "<X509Certificate></X509Certificate>".len(),
                )
                .ok_or(KeyInfoWriteError::InvalidCertificateDer)?;
        }
        parsing.resources().validate_xml_document_len(length)?;
        let mut xml = String::with_capacity(length);
        xml.push_str(start);
        for certificate_der in &self.certificates_der {
            xml.push_str("<X509Certificate>");
            crate::base64::encode_into(certificate_der, &mut xml);
            xml.push_str("</X509Certificate>");
        }
        xml.push_str("</X509Data>");
        Ok(xml)
    }
}

/// Writes an `XMLDSig` 1.1 `X509Digest` selector for the signing certificate.
pub struct X509DigestKeyInfoWriter {
    certificate_der: Vec<u8>,
    digest_algorithm: DigestAlgorithm,
}

impl X509DigestKeyInfoWriter {
    /// Validate and retain a DER certificate and selector digest algorithm.
    ///
    /// # Errors
    /// Returns invalid certificate encoding or refusal by the standalone
    /// constructor's default certificate-resource account.
    pub fn from_der(
        certificate_der: &[u8],
        digest_algorithm: DigestAlgorithm,
    ) -> Result<Self, KeyInfoWriteError> {
        let resources = crate::policy::ResourcePolicy::default();
        let mut parsing = super::parse::KeyInfoParsingSession::new(&resources)
            .map_err(certificate_parse_write_error)?;
        Self::from_der_in_session(certificate_der, digest_algorithm, &mut parsing)
    }

    /// Validate and retain a certificate in the caller's bounded ingestion account.
    ///
    /// # Errors
    /// Returns certificate parsing failure or refusal by the supplied session's account.
    pub fn from_der_in_session(
        certificate_der: &[u8],
        digest_algorithm: DigestAlgorithm,
        parsing: &mut super::parse::KeyInfoParsingSession<'_>,
    ) -> Result<Self, KeyInfoWriteError> {
        parsing
            .with_certificate_public_key(certificate_der, |_| ())
            .map_err(certificate_parse_write_error)?;
        Ok(Self {
            certificate_der: certificate_der.to_vec(),
            digest_algorithm,
        })
    }

    /// Parse a PEM certificate and retain its selector digest algorithm.
    ///
    /// # Errors
    /// Returns invalid PEM/certificate framing or the DER constructor's parsing
    /// and resource admission failures.
    pub fn from_pem(
        certificate_pem: &str,
        digest_algorithm: DigestAlgorithm,
    ) -> Result<Self, KeyInfoWriteError> {
        Self::from_der(&parse_certificate_pem(certificate_pem)?, digest_algorithm)
    }
}

impl KeyInfoWriter for X509DigestKeyInfoWriter {
    fn write_key_info(&self, signing_key: &dyn SigningKey) -> Result<String, KeyInfoWriteError> {
        self.write_key_info_with_provider(signing_key, crate::provider::default_provider())
    }

    fn write_key_info_with_provider(
        &self,
        signing_key: &dyn SigningKey,
        provider: &dyn crate::provider::CryptoProvider,
    ) -> Result<String, KeyInfoWriteError> {
        let resources = crate::policy::ResourcePolicy::default();
        let mut parsing = super::parse::KeyInfoParsingSession::new(&resources)
            .map_err(certificate_parse_write_error)?;
        self.write_key_info_in_session(signing_key, provider, &mut parsing)
    }

    fn write_key_info_in_session(
        &self,
        signing_key: &dyn SigningKey,
        provider: &dyn crate::provider::CryptoProvider,
        parsing: &mut super::parse::KeyInfoParsingSession<'_>,
    ) -> Result<String, KeyInfoWriteError> {
        parsing
            .with_certificate_public_key(&self.certificate_der, |spki| {
                if signing_key.public_key_info()?.spki_der() != Some(spki) {
                    return Err(KeyInfoWriteError::CertificateKeyMismatch);
                }
                Ok(())
            })
            .map_err(certificate_parse_write_error)??;
        let digest = super::compute_digest_with_provider(
            provider,
            self.digest_algorithm,
            &self.certificate_der,
            &super::digest::digest_memory(),
        )?;
        let start = "<ds:X509Data xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" Algorithm=\"";
        let end = "</dsig11:X509Digest></ds:X509Data>";
        let length = start.len()
            + self.digest_algorithm.uri().len()
            + "\">".len()
            + digest.len().div_ceil(3) * 4
            + end.len();
        parsing.resources().validate_xml_document_len(length)?;
        let mut xml = String::with_capacity(length);
        xml.push_str(start);
        xml.push_str(self.digest_algorithm.uri());
        xml.push_str("\">");
        crate::base64::encode_into(&digest, &mut xml);
        xml.push_str(end);
        Ok(xml)
    }
}

/// RSA PKCS#1 v1.5 private key for `XMLDSig` signing.
pub struct RsaSigningKey {
    key: RsaPrivateKey,
}

impl RsaSigningKey {
    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns invalid PEM framing or an invalid RSA PKCS#8 encoding.
    pub fn from_pkcs8_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let private_key_der = parse_private_key_pem(private_key_pem)?;
        Self::from_pkcs8_der(&private_key_der)
    }

    /// Parse unencrypted PKCS#8 private key DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed containers, unsupported algorithm
    /// parameters or invalid RSA private components.
    pub fn from_pkcs8_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = <RsaPrivateKey as RsaPrivateKeyEncoding>::from_pkcs8_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse a password-protected PKCS#8 `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed PEM/protection parameters, failed
    /// decryption (including a wrong password) or invalid decrypted RSA material.
    pub fn from_pkcs8_encrypted_pem(
        private_key_pem: &str,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = <RsaPrivateKey as RsaPrivateKeyEncoding>::from_pkcs8_encrypted_pem(
            private_key_pem,
            password,
        )
        .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse password-protected PKCS#8 DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection parameters, failed
    /// decryption (including a wrong password) or invalid decrypted RSA material.
    pub fn from_pkcs8_encrypted_der(
        private_key_der: &[u8],
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = <RsaPrivateKey as RsaPrivateKeyEncoding>::from_pkcs8_encrypted_der(
            private_key_der,
            password,
        )
        .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }
}

impl SigningKey for RsaSigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.sign_with_provider(
            crate::provider::default_provider(),
            algorithm,
            canonical_signed_info,
        )
    }

    fn sign_with_provider(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        if let Some(parameters) = algorithm.rsa_pss_parameters() {
            return crate::provider::rsa_pss::sign(
                provider,
                &self.key,
                parameters,
                canonical_signed_info,
            );
        }
        match algorithm {
            #[cfg(feature = "legacy-algorithms")]
            SignatureAlgorithm::RsaMd5 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<md5::Md5>::new(self.key.clone()),
                canonical_signed_info,
            ),
            #[cfg(feature = "legacy-algorithms")]
            SignatureAlgorithm::RsaRipemd160 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<ripemd::Ripemd160>::new(self.key.clone()),
                canonical_signed_info,
            ),
            SignatureAlgorithm::RsaSha1 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<Sha1>::new(self.key.clone()),
                canonical_signed_info,
            ),
            SignatureAlgorithm::RsaSha224 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<Sha224>::new(self.key.clone()),
                canonical_signed_info,
            ),
            SignatureAlgorithm::RsaSha256 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<Sha256>::new(self.key.clone()),
                canonical_signed_info,
            ),
            SignatureAlgorithm::RsaSha384 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<Sha384>::new(self.key.clone()),
                canonical_signed_info,
            ),
            SignatureAlgorithm::RsaSha512 => sign_rsa_pkcs1v15_with_rng(
                provider,
                &RsaPkcs1v15SigningKey::<Sha512>::new(self.key.clone()),
                canonical_signed_info,
            ),
            _ => Err(SigningKeyError::UnsupportedAlgorithm {
                uri: algorithm.uri().to_string(),
            }),
        }
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        let public_key = self.key.to_public_key();
        let spki_der = RsaPublicKeyEncoding::to_public_key_der(&public_key)
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| SigningKeyError::PublicKeyEncodingFailed)?;
        Ok(SigningPublicKeyInfo::Rsa {
            spki_der,
            modulus: public_key.n().to_be_bytes_trimmed_vartime().into_vec(),
            exponent: public_key.e().to_be_bytes_trimmed_vartime().into_vec(),
        })
    }
}

/// Symmetric key for `XMLDSig` HMAC signing.
///
/// Owned secret bytes are zeroized when the key is dropped.
pub struct HmacSigningKey {
    secret: Zeroizing<Vec<u8>>,
}

impl HmacSigningKey {
    /// Construct a signing key from non-empty caller-owned secret bytes.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for an empty secret. Strength minima are enforced
    /// separately by the signing operation's immutable policy.
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, SigningKeyError> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(SigningKeyError::InvalidKeyDer);
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
        })
    }
}

impl SigningKey for HmacSigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        let mut mac = super::IncrementalHmac::begin(algorithm, &self.secret)?;
        mac.update(canonical_signed_info);
        Ok(mac.finish().as_bytes().to_vec())
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        Ok(SigningPublicKeyInfo::Hmac {
            key_bits: self.secret.len().saturating_mul(8),
        })
    }
}

/// DSA private key for `XMLDSig` 1.1 signing.
pub struct DsaSigningKey {
    key: dsa::SigningKey,
}

impl DsaSigningKey {
    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns invalid PEM framing or an invalid DSA PKCS#8 encoding.
    pub fn from_pkcs8_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let private_key_der = parse_private_key_pem(private_key_pem)?;
        Self::from_pkcs8_der(&private_key_der)
    }

    /// Parse unencrypted PKCS#8 private key DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed DSA parameters/components,
    /// above-ceiling fields or an inconsistent supplied public component.
    pub fn from_pkcs8_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        use der::Decode;
        let info = pkcs8::PrivateKeyInfoRef::from_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        let key = decode_dsa_signing_key(info)?;
        Ok(Self { key })
    }

    /// Decrypt and parse a password-protected PKCS#8 `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for an incorrect PEM label, malformed protection
    /// parameters, failed decryption or invalid decrypted DSA material.
    pub fn from_pkcs8_encrypted_pem(
        private_key_pem: &str,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let (label, encrypted) = pkcs8::SecretDocument::from_pem(private_key_pem)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        if label != "ENCRYPTED PRIVATE KEY" {
            return Err(SigningKeyError::InvalidKeyDer);
        }
        Self::from_pkcs8_encrypted_der(encrypted.as_bytes(), password)
    }

    /// Decrypt and parse password-protected PKCS#8 DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection parameters, a wrong
    /// password or invalid decrypted DSA parameters/components.
    pub fn from_pkcs8_encrypted_der(
        private_key_der: &[u8],
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        use der::Decode;
        let encrypted = pkcs8::EncryptedPrivateKeyInfoRef::from_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        let plain = encrypted
            .decrypt(password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Self::from_pkcs8_der(plain.as_bytes())
    }
}

pub(crate) fn preflight_dsa_private_key(
    info: &pkcs8::PrivateKeyInfoRef<'_>,
) -> Result<(), SigningKeyError> {
    use der::Decode;
    if info.algorithm.oid != dsa::OID {
        return Err(SigningKeyError::InvalidKeyDer);
    }
    let parameters = info
        .algorithm
        .parameters
        .as_ref()
        .ok_or(SigningKeyError::InvalidKeyDer)?
        .decode_as::<super::signature::BorrowedDsaPublicParameters<'_>>()
        .map_err(|_| SigningKeyError::InvalidKeyDer)?;
    let x = der::asn1::UintRef::from_der(info.private_key.as_bytes())
        .map_err(|_| SigningKeyError::InvalidKeyDer)?;
    // Process-safety ceiling, not deployment policy: inspect borrowed DER
    // before the provider allocates bigints or derives a public component.
    for component in [parameters.p, parameters.q, parameters.g, x] {
        if component.as_bytes().len() > crate::hard_limits::DSA_KEY_COMPONENT_BYTE_CEILING {
            return Err(SigningKeyError::InvalidKeyDer);
        }
    }
    if let Some(public) = info.public_key {
        let bytes = public.as_bytes().ok_or(SigningKeyError::InvalidKeyDer)?;
        let y = der::asn1::UintRef::from_der(bytes).map_err(|_| SigningKeyError::InvalidKeyDer)?;
        if y.as_bytes().len() > crate::hard_limits::DSA_KEY_COMPONENT_BYTE_CEILING {
            return Err(SigningKeyError::InvalidKeyDer);
        }
    }
    Ok(())
}

pub(crate) fn decode_dsa_signing_key(
    mut info: pkcs8::PrivateKeyInfoRef<'_>,
) -> Result<dsa::SigningKey, SigningKeyError> {
    use der::Decode;
    preflight_dsa_private_key(&info)?;
    let public = info.public_key.take();
    // RFC 5958 section 2 carries both components of one asymmetric key:
    // https://www.rfc-editor.org/rfc/rfc5958.html#section-2
    // Derive y from x rather than trusting the optional supplied publicKey.
    // Rejecting inconsistency is our import invariant, not an RFC validation algorithm.
    let key = dsa::SigningKey::try_from(info).map_err(|_| SigningKeyError::InvalidKeyDer)?;
    if let Some(public) = public {
        let y = der::asn1::UintRef::from_der(public.raw_bytes())
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        let supplied = crypto_bigint::BoxedUint::from_be_slice_vartime(y.as_bytes());
        if supplied != **key.verifying_key().y() {
            return Err(SigningKeyError::InvalidKeyDer);
        }
    }
    Ok(key)
}

#[cfg(test)]
mod dsa_import_tests;

mod signature_value;

mod external;

mod streamed;
pub use signature_value::sign_signature_value;

impl SigningKey for DsaSigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.sign_with_provider(
            crate::provider::default_provider(),
            algorithm,
            canonical_signed_info,
        )
    }

    fn sign_with_provider(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        let digest_algorithm = match algorithm {
            SignatureAlgorithm::DsaSha1 => DigestAlgorithm::Sha1,
            SignatureAlgorithm::DsaSha256 => DigestAlgorithm::Sha256,
            _ => {
                return Err(SigningKeyError::UnsupportedAlgorithm {
                    uri: algorithm.uri().to_owned(),
                });
            }
        };
        let component_len = usize::try_from(
            self.key
                .verifying_key()
                .components()
                .q()
                .bit_width_vartime(),
        )
        .map_err(|_| SigningKeyError::InvalidPublicKeyInfo)?
        .div_ceil(8);
        if algorithm.dsa_component_len() != Some(component_len) {
            return Err(SigningKeyError::InvalidPublicKeyInfo);
        }
        let digest = super::compute_digest_with_provider(
            provider,
            digest_algorithm,
            canonical_signed_info,
            &super::digest::digest_memory(),
        )?;
        let mut rng = crate::provider::ProviderRng(provider);
        let signature: dsa::Signature = self
            .key
            .sign_prehash_with_rng(&mut rng, &digest)
            .map_err(|_| SigningKeyError::SigningFailed)?;
        let mut output = Vec::with_capacity(component_len.saturating_mul(2));
        for component in [signature.r(), signature.s()] {
            let bytes = component.to_be_bytes_trimmed_vartime();
            if bytes.len() > component_len {
                return Err(SigningKeyError::SigningFailed);
            }
            output.resize(output.len() + component_len - bytes.len(), 0);
            output.extend_from_slice(bytes.as_ref());
        }
        Ok(output)
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        let verifying_key = self.key.verifying_key();
        let spki_der = verifying_key
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| SigningKeyError::PublicKeyEncodingFailed)?;
        let modulus_bits = usize::try_from(verifying_key.components().p().bit_width_vartime())
            .map_err(|_| SigningKeyError::InvalidPublicKeyInfo)?;
        let component_len = usize::try_from(verifying_key.components().q().bit_width_vartime())
            .map_err(|_| SigningKeyError::InvalidPublicKeyInfo)?
            .div_ceil(8);
        let components = verifying_key.components();
        Ok(SigningPublicKeyInfo::Dsa {
            spki_der,
            p: components.p().to_be_bytes_trimmed_vartime().to_vec(),
            q: components.q().to_be_bytes_trimmed_vartime().to_vec(),
            g: components.g().to_be_bytes_trimmed_vartime().to_vec(),
            y: verifying_key.y().to_be_bytes_trimmed_vartime().to_vec(),
            modulus_bits,
            component_len,
        })
    }
}

fn sign_rsa_pkcs1v15_with_rng(
    provider: &dyn crate::provider::CryptoProvider,
    key: &impl RandomizedSigner<RsaPkcs1v15Signature>,
    canonical_signed_info: &[u8],
) -> Result<Vec<u8>, SigningKeyError> {
    let mut rng = crate::provider::ProviderRng(provider);
    let signature = key
        .try_sign_with_rng(&mut rng, canonical_signed_info)
        .map_err(|_| SigningKeyError::SigningFailed)?;
    Ok(signature.to_vec())
}

fn ecdsa_digest_algorithm(
    algorithm: SignatureAlgorithm,
) -> Result<DigestAlgorithm, SigningKeyError> {
    algorithm
        .ecdsa_digest()
        .ok_or_else(|| SigningKeyError::UnsupportedAlgorithm {
            uri: algorithm.uri().to_owned(),
        })
}

fn sign_ecdsa_with_provider<S, K>(
    key: &K,
    provider: &dyn crate::provider::CryptoProvider,
    algorithm: SignatureAlgorithm,
    canonical_signed_info: &[u8],
) -> Result<Vec<u8>, SigningKeyError>
where
    K: PrehashSigner<S>,
    S: SignatureEncoding,
{
    let digest_algorithm = ecdsa_digest_algorithm(algorithm)?;
    let prehash = super::compute_digest_with_provider(
        provider,
        digest_algorithm,
        canonical_signed_info,
        &super::digest::digest_memory(),
    )?;
    let signature = key
        .sign_prehash(&prehash)
        .map_err(|_| SigningKeyError::SigningFailed)?;
    Ok(signature.to_vec())
}

trait EcdsaPublicKeyEncoding {
    fn spki_der(&self) -> Result<Vec<u8>, SigningKeyError>;
    fn uncompressed_sec1(&self) -> Vec<u8>;
}

macro_rules! impl_ecdsa_public_key_encoding {
    ($key:ty) => {
        impl EcdsaPublicKeyEncoding for $key {
            fn spki_der(&self) -> Result<Vec<u8>, SigningKeyError> {
                self.to_public_key_der()
                    .map(|document| document.as_bytes().to_vec())
                    .map_err(|_| SigningKeyError::PublicKeyEncodingFailed)
            }

            fn uncompressed_sec1(&self) -> Vec<u8> {
                self.to_sec1_point(false).as_bytes().to_vec()
            }
        }
    };
}

impl_ecdsa_public_key_encoding!(P256VerifyingKey);
impl_ecdsa_public_key_encoding!(P384VerifyingKey);
impl_ecdsa_public_key_encoding!(P521VerifyingKey);

fn ecdsa_public_key_info(
    key: &impl EcdsaPublicKeyEncoding,
    curve_oid: &'static str,
) -> Result<SigningPublicKeyInfo, SigningKeyError> {
    Ok(SigningPublicKeyInfo::Ec {
        spki_der: key.spki_der()?,
        curve_oid,
        public_key: key.uncompressed_sec1(),
    })
}

/// ECDSA P-256 private key for `XMLDSig` signing.
pub struct EcdsaP256SigningKey {
    key: P256SigningKey,
}

impl EcdsaP256SigningKey {
    /// Parse an unencrypted SEC1 `EC PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 PEM or an invalid P-256 scalar/key.
    pub fn from_sec1_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let key = p256::SecretKey::from_sec1_pem(private_key_pem)
            .map(P256SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse unencrypted SEC1 `ECPrivateKey` DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 or an invalid P-256 scalar/key.
    pub fn from_sec1_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = p256::SecretKey::from_sec1_der(private_key_der)
            .map(P256SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns invalid PEM framing or an invalid P-256 PKCS#8 encoding.
    pub fn from_pkcs8_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let private_key_der = parse_private_key_pem(private_key_pem)?;
        Self::from_pkcs8_der(&private_key_der)
    }

    /// Parse unencrypted PKCS#8 private key DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed containers, wrong curve parameters
    /// or an invalid P-256 private scalar/key.
    pub fn from_pkcs8_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = P256SigningKey::from_pkcs8_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse a password-protected PKCS#8 `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection/PEM, failed decryption
    /// (including a wrong password) or invalid decrypted P-256 material.
    pub fn from_pkcs8_encrypted_pem(
        private_key_pem: &str,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P256SigningKey::from_pkcs8_encrypted_pem(private_key_pem, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse password-protected PKCS#8 DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection, failed decryption
    /// (including a wrong password) or invalid decrypted P-256 material.
    pub fn from_pkcs8_encrypted_der(
        private_key_der: &[u8],
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P256SigningKey::from_pkcs8_encrypted_der(private_key_der, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }
}

impl SigningKey for EcdsaP256SigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.sign_with_provider(
            crate::provider::default_provider(),
            algorithm,
            canonical_signed_info,
        )
    }

    fn sign_with_provider(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        sign_ecdsa_with_provider::<P256Signature, _>(
            &self.key,
            provider,
            algorithm,
            canonical_signed_info,
        )
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        ecdsa_public_key_info(self.key.verifying_key(), EC_P256_OID)
    }
}

/// ECDSA P-384 private key for `XMLDSig` signing.
pub struct EcdsaP384SigningKey {
    key: P384SigningKey,
}

impl EcdsaP384SigningKey {
    /// Parse an unencrypted SEC1 `EC PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 PEM or an invalid P-384 scalar/key.
    pub fn from_sec1_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let key = p384::SecretKey::from_sec1_pem(private_key_pem)
            .map(P384SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse unencrypted SEC1 `ECPrivateKey` DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 or an invalid P-384 scalar/key.
    pub fn from_sec1_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = p384::SecretKey::from_sec1_der(private_key_der)
            .map(P384SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns invalid PEM framing or an invalid P-384 PKCS#8 encoding.
    pub fn from_pkcs8_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let private_key_der = parse_private_key_pem(private_key_pem)?;
        Self::from_pkcs8_der(&private_key_der)
    }

    /// Parse unencrypted PKCS#8 private key DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed containers, wrong curve parameters
    /// or an invalid P-384 private scalar/key.
    pub fn from_pkcs8_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = P384SigningKey::from_pkcs8_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse a password-protected PKCS#8 `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection/PEM, failed decryption
    /// (including a wrong password) or invalid decrypted P-384 material.
    pub fn from_pkcs8_encrypted_pem(
        private_key_pem: &str,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P384SigningKey::from_pkcs8_encrypted_pem(private_key_pem, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse password-protected PKCS#8 DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection, failed decryption
    /// (including a wrong password) or invalid decrypted P-384 material.
    pub fn from_pkcs8_encrypted_der(
        private_key_der: &[u8],
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P384SigningKey::from_pkcs8_encrypted_der(private_key_der, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }
}

impl SigningKey for EcdsaP384SigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.sign_with_provider(
            crate::provider::default_provider(),
            algorithm,
            canonical_signed_info,
        )
    }

    fn sign_with_provider(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        sign_ecdsa_with_provider::<P384Signature, _>(
            &self.key,
            provider,
            algorithm,
            canonical_signed_info,
        )
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        ecdsa_public_key_info(self.key.verifying_key(), EC_P384_OID)
    }
}

/// ECDSA P-521 private key for `XMLDSig` signing.
pub struct EcdsaP521SigningKey {
    key: P521SigningKey,
}

impl EcdsaP521SigningKey {
    /// Parse an unencrypted SEC1 `EC PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 PEM or an invalid P-521 scalar/key.
    pub fn from_sec1_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let key = p521::SecretKey::from_sec1_pem(private_key_pem)
            .map(P521SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse unencrypted SEC1 `ECPrivateKey` DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed SEC1 or an invalid P-521 scalar/key.
    pub fn from_sec1_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = p521::SecretKey::from_sec1_der(private_key_der)
            .map(P521SigningKey::from)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns invalid PEM framing or an invalid P-521 PKCS#8 encoding.
    pub fn from_pkcs8_pem(private_key_pem: &str) -> Result<Self, SigningKeyError> {
        let private_key_der = parse_private_key_pem(private_key_pem)?;
        Self::from_pkcs8_der(&private_key_der)
    }

    /// Parse unencrypted PKCS#8 private key DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed containers, wrong curve parameters
    /// or an invalid P-521 private scalar/key.
    pub fn from_pkcs8_der(private_key_der: &[u8]) -> Result<Self, SigningKeyError> {
        let key = P521SigningKey::from_pkcs8_der(private_key_der)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse a password-protected PKCS#8 `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection/PEM, failed decryption
    /// (including a wrong password) or invalid decrypted P-521 material.
    pub fn from_pkcs8_encrypted_pem(
        private_key_pem: &str,
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P521SigningKey::from_pkcs8_encrypted_pem(private_key_pem, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }

    /// Decrypt and parse password-protected PKCS#8 DER.
    ///
    /// # Errors
    /// Returns `InvalidKeyDer` for malformed protection, failed decryption
    /// (including a wrong password) or invalid decrypted P-521 material.
    pub fn from_pkcs8_encrypted_der(
        private_key_der: &[u8],
        password: impl AsRef<[u8]>,
    ) -> Result<Self, SigningKeyError> {
        let key = P521SigningKey::from_pkcs8_encrypted_der(private_key_der, password)
            .map_err(|_| SigningKeyError::InvalidKeyDer)?;
        Ok(Self { key })
    }
}

impl SigningKey for EcdsaP521SigningKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.sign_with_provider(
            crate::provider::default_provider(),
            algorithm,
            canonical_signed_info,
        )
    }

    fn sign_with_provider(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        sign_ecdsa_with_provider::<P521Signature, _>(
            &self.key,
            provider,
            algorithm,
            canonical_signed_info,
        )
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        ecdsa_public_key_info(self.key.verifying_key(), EC_P521_OID)
    }
}

/// Select which existing `XMLDSig` template a [`SignContext`] signs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignatureTemplateSelection {
    /// Select the first descendant template in document order.
    FirstDescendant,
    /// Select the last descendant template, matching append-then-sign workflows.
    #[default]
    LastDescendant,
    /// Select exactly this `Signature` template of the document that supplied
    /// the identity, as libxmlsec1's `xmlSecDSigCtxSign` signs its caller's
    /// template node; a start node does not apply. Sign that document with
    /// [`SignContext::sign_document`] or [`SignContext::sign_template_document`]:
    /// [`SignContext::sign_template`] parses its input into a new document,
    /// which holds no node of this identity.
    Exact(crate::NodeIdentity),
}

/// `XMLDSig` signing context.
pub struct SignContext<'a> {
    signing_key: Option<&'a dyn SigningKey>,
    encapsulation_key: Option<&'a dyn crate::provider::KeyEncapsulationKey>,
    established_encapsulation: Option<crate::key_establishment::EstablishedEncapsulation<'a>>,
    key_info_writer: Option<&'a dyn KeyInfoWriter>,
    start_node_id: Option<&'a str>,
    id_attributes: &'a [crate::IdAttributeRegistration],
    external_resources: Option<&'a BTreeMap<String, Vec<u8>>>,
    plain_path_reading: super::PlainPathReading,
    template_selection: SignatureTemplateSelection,
    base64_line_size: Option<core::num::NonZeroUsize>,
    // Shared with the compiled snapshot it came from.
    policy: Arc<crate::policy::SigningPolicy>,
    identity: Option<Arc<crate::policy::PolicyIdentity>>,
    provider: &'a dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
    caller_transforms: Option<&'a dyn super::caller::CallerTransforms>,
    stylesheet_resources: Option<&'a Arc<dyn super::StylesheetResources>>,
    reads_ended: super::ReadsEnded,
    supplied_read_in: Option<&'a super::SuppliedReservation>,
}

impl<'a> SignContext<'a> {
    /// Create a signing context using the supplied private key.
    pub fn new(signing_key: &'a dyn SigningKey) -> Self {
        Self {
            signing_key: Some(signing_key),
            ..Self::without_key()
        }
    }

    /// A context with no key yet, which reads a template: it lists what
    /// signing needs ([`Self::needed_resources`]) before the signer chose its
    /// key. Signing with it fails for want of a key.
    #[must_use]
    pub fn without_key() -> Self {
        Self {
            signing_key: None,
            encapsulation_key: None,
            established_encapsulation: None,
            key_info_writer: None,
            start_node_id: None,
            id_attributes: &[],
            external_resources: None,
            plain_path_reading: super::PlainPathReading::PercentDecoded,
            template_selection: SignatureTemplateSelection::default(),
            base64_line_size: None,
            policy: Arc::new(crate::policy::SigningPolicy::default()),
            identity: None,
            provider: crate::provider::default_provider(),
            xml_backend: crate::XmlBackend::default(),
            caller_transforms: None,
            stylesheet_resources: None,
            reads_ended: super::ReadsEnded::default(),
            supplied_read_in: None,
        }
    }

    /// Continue an operation whose earlier part (a key's `KeyInfo` read run
    /// separately) ended its external reads as `ended`: a refusal there ends
    /// this signing's reads too, as it would in one call.
    #[must_use]
    pub fn reads_ended(mut self, ended: super::ReadsEnded) -> Self {
        self.reads_ended = ended;
        self
    }

    /// Continue an operation whose earlier part read some of the external
    /// resources supplied up front, as its `reservation` records them: their
    /// octets were charged there, so this signing does not reserve them again
    /// from the total its stylesheets read within.
    ///
    /// The reservation records which resources were read, not how many
    /// octets: this signing counts its reads from zero against its policy's
    /// `max_external_resource_total_bytes`, so a continuation is given a
    /// policy whose total is what the earlier part left of the operation's.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::{SignContext, SuppliedReservation};
    ///
    /// let supplied = BTreeMap::from([("urn:key".to_owned(), b"key".to_vec())]);
    /// let reservation = SuppliedReservation::reserving(&supplied);
    /// // The operation's KeyInfo write read urn:key first; its three octets
    /// // leave that much less of the operation's total for this signing.
    /// reservation.release("urn:key");
    /// let mut policy = xml_sec::policy::SigningPolicy::default();
    /// policy.resources.max_external_resource_total_bytes -= 3;
    /// let _context = SignContext::without_key()
    ///     .policy(policy)
    ///     .external_resources(&supplied)
    ///     .supplied_read_in(&reservation);
    /// ```
    #[must_use]
    pub fn supplied_read_in(mut self, reservation: &'a super::SuppliedReservation) -> Self {
        self.supplied_read_in = Some(reservation);
        self
    }

    /// Run the transforms `callers` implements as steps of the template's
    /// reference chains: an algorithm the core does not implement is resolved
    /// against them and admitted by the policy as a built-in algorithm is.
    /// A chain may run more than once, to find what its digest depends on
    /// before the template is filled.
    #[must_use]
    pub fn caller_transforms(mut self, callers: &'a dyn super::caller::CallerTransforms) -> Self {
        self.caller_transforms = Some(callers);
        self
    }

    /// Let the stylesheets of the references' XSLT transforms read from
    /// `source` (`xsl:import`, `xsl:include`, `document()`), at the external
    /// locations the policy's
    /// [`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)
    /// admits, within the operation's external-resource limits. A chain may
    /// run more than once, so a resource may be read more than once, each read
    /// counted.
    #[must_use]
    pub fn stylesheet_resources(mut self, source: &'a Arc<dyn super::StylesheetResources>) -> Self {
        self.stylesheet_resources = Some(source);
        self
    }

    /// Establish an HMAC key from an explicit recipient public key. The template
    /// must contain one ML-KEM `EncryptedKey` in its `KeyInfo`; policy must grant
    /// its exact algorithm. KEM/HMAC alone does not authenticate the sender.
    pub fn new_encapsulation(key: &'a dyn crate::provider::KeyEncapsulationKey) -> Self {
        Self {
            encapsulation_key: Some(key),
            ..Self::without_key()
        }
    }

    /// Sign with the HMAC key of [`Self::new`], which the caller already
    /// encapsulated as the ML-KEM `EncryptedKey` named by `mechanism` and wrote
    /// into the template's `KeyInfo`. The template must carry exactly that
    /// mechanism and policy must grant its parameter set, as for
    /// [`Self::new_encapsulation`]; KEM/HMAC alone does not authenticate the
    /// sender.
    #[must_use]
    pub fn established_encapsulation(
        mut self,
        mechanism: crate::key_establishment::EstablishedEncapsulation<'a>,
    ) -> Self {
        self.established_encapsulation = Some(mechanism);
        self
    }

    /// Replace the complete immutable signing policy snapshot.
    #[must_use]
    pub fn policy(mut self, policy: crate::policy::SigningPolicy) -> Self {
        self.policy = Arc::new(policy);
        self.identity = None;
        self
    }

    /// Enforce a shared immutable policy snapshot without copying it, as an
    /// application that publishes one snapshot to many operations does.
    #[must_use]
    pub fn shared_policy(mut self, policy: Arc<crate::policy::SigningPolicy>) -> Self {
        self.policy = policy;
        self.identity = None;
        self
    }

    /// Enforce a published snapshot as is and report its identity.
    pub(crate) fn snapshot(
        mut self,
        policy: &Arc<crate::policy::SigningPolicy>,
        identity: Option<&Arc<crate::policy::PolicyIdentity>>,
    ) -> Self {
        self.policy = Arc::clone(policy);
        self.identity = identity.cloned();
        self
    }

    /// Select the cryptographic provider for digest and randomness operations.
    #[must_use]
    pub fn provider(mut self, provider: &'a dyn crate::provider::CryptoProvider) -> Self {
        self.provider = provider;
        self
    }

    /// Select the compiled XML parser backend for this signing operation.
    #[must_use]
    pub fn xml_backend(mut self, backend: crate::XmlBackend) -> Self {
        self.xml_backend = backend;
        self
    }

    fn document_parse_settings(&self) -> DocumentParseSettings {
        DocumentParseSettings::from_policy(self.policy.xml, &self.policy.resources)
            .with_backend(self.xml_backend)
    }

    /// Configure signing to populate the direct `<Signature>/<KeyInfo>` placeholder.
    #[must_use]
    pub fn key_info_writer(mut self, writer: &'a dyn KeyInfoWriter) -> Self {
        self.key_info_writer = Some(writer);
        self
    }

    /// Select an operation start node by ID and scope template selection to its subtree.
    ///
    /// [`Self::sign_with_builder`] instead uses the selected node as the append
    /// location and signs the newly appended direct `<Signature>` child.
    #[must_use]
    pub fn start_node_id(mut self, id: &'a str) -> Self {
        self.start_node_id = Some(id);
        self
    }

    /// Select which existing `<Signature>` template [`Self::sign_template`] signs.
    ///
    /// The default is [`SignatureTemplateSelection::LastDescendant`], preserving
    /// append-then-sign behavior. Compatibility boundaries that model donor
    /// document-order lookup can explicitly select `FirstDescendant`.
    #[must_use]
    pub fn signature_template_selection(mut self, selection: SignatureTemplateSelection) -> Self {
        self.template_selection = selection;
        self
    }

    /// Write the `DigestValue` and `SignatureValue` Base64 text in lines of
    /// `size` characters, as libxmlsec1 lays them out; `None`, the default,
    /// writes each value on one line. The layout changes no value.
    #[must_use]
    pub fn base64_line_size(mut self, size: Option<core::num::NonZeroUsize>) -> Self {
        self.base64_line_size = size;
        self
    }

    /// Add caller-declared ID attributes for start-node and Reference lookup.
    #[must_use]
    pub fn id_attributes(mut self, registrations: &'a [crate::IdAttributeRegistration]) -> Self {
        self.id_attributes = registrations;
        self
    }

    /// Provide detached Reference payloads explicitly.
    ///
    /// The map is the I/O boundary of the detached References: the core
    /// itself never performs network or filesystem access. A stylesheet's
    /// reads come from the separate source of
    /// [`Self::stylesheet_resources`]. External URI classes must also be enabled
    /// by [`crate::policy::SigningPolicy::uris`]. Keys are normalized RFC 3986
    /// URI identities with dot segments removed and query/fragment retained.
    #[must_use]
    pub fn external_resources(mut self, resources: &'a BTreeMap<String, Vec<u8>>) -> Self {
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
    /// use xml_sec::xmldsig::{PlainPathReading, SignContext};
    ///
    /// let _context = SignContext::without_key().plain_path_reading(PlainPathReading::AsWritten);
    /// ```
    #[must_use]
    pub fn plain_path_reading(mut self, reading: super::PlainPathReading) -> Self {
        self.plain_path_reading = reading;
        self
    }

    /// Select the node returned by `XPath`'s `here()` extension function.
    ///
    /// The default follows `XMLDSig` and returns the `<XPath>` parameter.
    /// [`XPathHereSemantics::XmlSecLegacy`] is available only for producing
    /// signatures compatible with libxmlsec1's `<Transform>` interpretation.
    #[must_use]
    pub fn xpath_here_semantics(mut self, semantics: XPathHereSemantics) -> Self {
        // A customization: the published snapshot's identity no longer applies.
        self.identity = None;
        Arc::make_mut(&mut self.policy)
            .transforms
            .xpath_here_semantics = semantics;
        self
    }

    /// Sign XML that already contains a `<Signature>` template.
    ///
    /// The template must include empty `<DigestValue>` and `<SignatureValue>`
    /// targets. The pipeline first materializes configured `<KeyInfo>` content,
    /// then fills reference digests, reparses the result, canonicalizes
    /// `<SignedInfo>`, signs those canonical bytes, and fills the base64
    /// `<SignatureValue>`. This ordering permits `<KeyInfo>` to be referenced
    /// from `<SignedInfo>` without producing a stale digest.
    ///
    /// # Errors
    /// Returns XML/template, policy/resource, key-info, reference-processing,
    /// selected-provider signing or final mutation failures.
    pub fn sign_template(&self, xml: &str) -> Result<crate::policy::Audited<String>, SigningError> {
        self.policy.validate()?;
        self.policy.resources.validate_xml_document_len(xml.len())?;
        let mut budgets = self.operation_budgets();
        let mut document = XmlDocument::parse_with_settings_and_budget(
            xml.to_owned(),
            self.document_parse_settings(),
            budgets.transforms.xml_parse_work(),
        )
        .map_err(map_template_parse_error)?;
        self.validate_owned_document_input(&document)?;
        self.sign_document_in_place::<SerializeText>(&mut document, &mut budgets)
            .map(|(xml, audit)| crate::policy::Audited::new(xml, audit))
    }

    /// Sign a parsed template the caller hands over, and return the signed XML.
    ///
    /// The same pipeline as [`Self::sign_template`] on a document parsed under
    /// this context's policy, for example with
    /// [`XmlDocument::parse_with_policy_and_backend`], so a caller that already
    /// read the template's metadata does not parse it twice. The parser work
    /// spent on the document is charged to the operation, exactly as
    /// `sign_template` charges its own parse. The document is consumed: a
    /// failure leaves nothing to roll back.
    ///
    /// # Errors
    /// Returns document provenance, template, policy/resource, key-info,
    /// reference, selected-provider signing or final mutation failures.
    pub fn sign_template_document(
        &self,
        mut document: XmlDocument,
    ) -> Result<crate::policy::Audited<String>, SigningError> {
        // A tree's content is the tree: there is no signed text to return,
        // so the tree is signed in place with `sign_document` instead.
        #[cfg(feature = "external-tree")]
        if document.is_tree_backed() {
            return Err(map_owned_document_mutation_error(
                crate::XmlDocumentError::TreeBackedSerialization,
            ));
        }
        self.validate_owned_document_input(&document)?;
        let mut budgets = self.operation_budgets();
        // max_xml_parse_work_bytes is cumulative over the whole operation,
        // whose initial parse the caller ran on our behalf.
        budgets
            .transforms
            .xml_parse_work()
            .charge(document.parse_work())
            .map_err(map_template_parse_error)?;
        self.sign_document_in_place::<SerializeText>(&mut document, &mut budgets)
            .map(|(xml, audit)| crate::policy::Audited::new(xml, audit))
    }

    /// Sign a template in a reusable owned document.
    ///
    /// Signing is atomic: failures leave both serialization and generation
    /// unchanged. Success commits the complete signature as one generation.
    ///
    /// # Errors
    /// Returns document provenance, template, policy/resource, key-info,
    /// reference or signing failures without committing the staged copy.
    pub fn sign_document(
        &self,
        document: &mut XmlDocument,
    ) -> Result<crate::policy::PolicyAudit, SigningError> {
        self.sign_document_storing(document, super::KeptInputs::NONE)
            .map(|(audit, _)| audit)
    }

    /// [`Self::sign_document`], also returning the bytes each `Reference`
    /// digested and the canonical `SignedInfo` that was signed, kept as the
    /// operation produced them and charged to its own budgets, as libxmlsec1's
    /// storage flags keep them.
    ///
    /// # Errors
    /// As for [`Self::sign_document`].
    pub fn sign_document_keeping_inputs(
        &self,
        document: &mut XmlDocument,
    ) -> Result<(crate::policy::PolicyAudit, SigningInputs), SigningError> {
        self.sign_document_keeping(document, super::KeptInputs::ALL)
    }

    /// [`Self::sign_document_keeping_inputs`] keeping only the inputs `kept`
    /// names: the others are neither copied nor charged.
    ///
    /// # Errors
    /// As for [`Self::sign_document`].
    pub fn sign_document_keeping(
        &self,
        document: &mut XmlDocument,
        kept: super::KeptInputs,
    ) -> Result<(crate::policy::PolicyAudit, SigningInputs), SigningError> {
        self.sign_document_storing(document, kept)
            .map(|(audit, inputs)| (audit, inputs.unwrap_or_default()))
    }

    /// The bytes each `Reference` of the template in `document` digests, as
    /// [`Self::sign_document_keeping`] computes them under the same policy,
    /// without producing a signature value: the key is never used to sign,
    /// and `document` keeps its generation.
    ///
    /// The inputs of a later signing equal these only while nothing they
    /// depend on changes; a reference that covers the signature itself
    /// depends on everything added to it.
    ///
    /// # Errors
    /// As for [`Self::sign_document`], short of the signature value.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use xml_sec::XmlDocument;
    /// use xml_sec::xmldsig::{KeptInputs, SignContext};
    /// # fn inputs(key: &dyn xml_sec::xmldsig::SigningKey, template: &str)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let mut document = XmlDocument::parse(template)?;
    /// let inputs = SignContext::new(key).reference_inputs(
    ///     &mut document,
    ///     KeptInputs::NONE.with_signed_info_references(),
    /// )?;
    /// // The bytes each SignedInfo Reference would digest, nothing signed.
    /// assert_eq!(document.as_xml(), template);
    /// let _first = inputs.signed_info_references.first();
    /// # Ok(())
    /// # }
    /// ```
    pub fn reference_inputs(
        &self,
        document: &mut XmlDocument,
        kept: super::KeptInputs,
    ) -> Result<SigningInputs, SigningError> {
        self.validate_owned_document_input(document)?;
        let mut budgets = self.operation_budgets();
        budgets.stored = Some(SigningInputs::default());
        budgets.kept = kept;
        budgets
            .transforms
            .xml_parse_work()
            .admit(document.content_len())?;
        // Failing the transaction on purpose discards the staged digests.
        let Err(outcome) = document.transaction(|document| {
            Err::<core::convert::Infallible, _>(
                self.sign_document_in_place::<ReferencesOnly>(document, &mut budgets)
                    .map(|_| ()),
            )
        });
        outcome?;
        Ok(budgets.stored.unwrap_or_default())
    }

    /// Signs `document`, keeping the signing inputs `kept` names.
    fn sign_document_storing(
        &self,
        document: &mut XmlDocument,
        kept: super::KeptInputs,
    ) -> Result<(crate::policy::PolicyAudit, Option<SigningInputs>), SigningError> {
        self.validate_owned_document_input(document)?;
        let mut budgets = self.operation_budgets();
        budgets.stored = kept.any().then(SigningInputs::default);
        budgets.kept = kept;
        budgets
            .transforms
            .xml_parse_work()
            .admit(document.content_len())?;
        let audit = document.transaction(|document| {
            self.sign_document_in_place::<CommitDocument>(document, &mut budgets)
                .map(|((), audit)| audit)
        })?;
        Ok((audit, budgets.stored))
    }

    fn sign_document_in_place<O: SignedOutput + Default>(
        &self,
        document: &mut XmlDocument,
        budgets: &mut SigningOperationBudgets,
    ) -> Result<(O::Output, crate::policy::PolicyAudit), SigningError> {
        let target_signature = document.with_view(|view| {
            signing_signature_index(
                view,
                self.start_node_id,
                self.id_attributes,
                self.template_selection,
            )
        })?;
        self.policy.resources.validate_key_candidates(1)?;
        let output = O::default();
        self.sign_template_at_index_with_budgets(document, target_signature, budgets, &[], &output)
    }

    /// The budgets of one operation, its chains admitting the caller
    /// transforms' algorithms.
    fn operation_budgets(&self) -> SigningOperationBudgets {
        let mut budgets = SigningOperationBudgets::from_resources_with_backend(
            &self.policy.resources,
            self.policy.xml,
            self.policy.transforms.xslt_stylesheet_semantics,
            self.xml_backend,
        );
        if let Some(callers) = self.caller_transforms {
            budgets
                .xpath_parse
                .admit_callers(super::transforms::AdmittedCallers::read(callers));
        }
        budgets
    }

    /// The transform options of every reference this operation digests.
    fn signing_transform_options(&self) -> TransformOptions<'_> {
        let options = TransformOptions::default();
        #[cfg(feature = "xslt")]
        let options = options.stylesheet_resources(
            self.stylesheet_resources,
            self.policy.uris.stylesheet_resources,
        );
        options
            .id_attributes(self.id_attributes)
            .allow_internal_dtd(self.policy.xml.allow_internal_dtd)
            .xpath_here_semantics(self.policy.transforms.xpath_here_semantics)
            .opc_relationship_edition(self.policy.transforms.opc_relationship_edition)
            .relationship_target_mode_semantics(
                self.policy.transforms.relationship_target_mode_semantics,
            )
            .xslt_stylesheet_semantics(self.policy.transforms.xslt_stylesheet_semantics)
            .empty_digest_input(self.policy.transforms.empty_digest_input)
            .callers(self.caller_transforms)
            .admission(self.policy.transforms.admission())
    }

    fn validate_owned_document_input(&self, document: &XmlDocument) -> Result<(), SigningError> {
        self.policy.validate()?;
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        if let Some(resources) = self.external_resources {
            // A continuation's total is what the earlier part left, which
            // already holds the supplied octets that part read, whether a
            // stylesheet's read or the caller's release recorded them, and
            // those it took on from parts before it (`was_read` covers both).
            let read_earlier = |key: &str| {
                self.supplied_read_in
                    .is_some_and(|reservation| reservation.was_read(key))
            };
            validate_external_resource_map(
                resources,
                self.policy.resources.max_external_resource_bytes,
                self.policy.resources.max_external_resource_total_bytes,
                read_earlier,
            )
            .map_err(map_signing_external_resource_map_error)?;
        }
        Ok(())
    }

    fn signing_template_algorithm(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        budget: &TransformExecutionBudget,
    ) -> Result<(SignatureAlgorithm, String), SigningError> {
        document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(target_signature),
            )?;
            parse_signature_children(signature)
                .map_err(|error| SigningDigestError::InvalidStructure(error.to_string()))?;
            // Signing writes ETSI EN 319 132-1 only.
            self.policy.signature_constraints.check(
                crate::policy::XadesSyntax::En319132,
                signature,
                budget,
            )?;
            let (algorithm, output_bits, canonicalization) =
                validate_signing_signed_info_methods(signature, &self.policy)?;
            self.policy.check_signature_algorithm(algorithm)?;
            if let Some(full_bits) = algorithm.hmac_output_bits() {
                // Reject weak HMAC parameters before callbacks or reference work;
                // XMLDSig 1.1 section 4.4.2 explicitly requires max(80, hash_bits/2);
                // section 6.3.1 separately requires octet-aligned truncation.
                // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-SignatureMethod
                // This is parameter validation only: key metadata belongs to the
                // later key preflight, not a second external/HSM callback here.
                self.policy
                    .hmac
                    .validate_output(algorithm, output_bits.unwrap_or(full_bits))?;
            }
            Ok::<_, SigningError>((algorithm, canonicalization))
        })
    }

    fn signing_encapsulation_target(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        external_resources: &ExternalResourceContext<'_>,
        budgets: &mut SigningOperationBudgets,
    ) -> Result<Option<crate::NodeIdentity>, SigningError> {
        document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(target_signature),
            )?;
            let children = parse_signature_children(signature)
                .map_err(|error| SigningDigestError::InvalidStructure(error.to_string()))?;
            let metadata_error = |error| match error {
                super::DsigError::Policy(violation) => SigningError::Policy(violation),
                error => SigningDigestError::InvalidStructure(error.to_string()).into(),
            };
            let resolver = external_resources.bind(
                view.document(),
                self.id_attributes,
                self.policy.transforms.same_document_id_semantics,
            );
            let encapsulated =
                self.encapsulation_key.is_some() || self.established_encapsulation.is_some();
            if !encapsulated {
                if let Some(info) = children.key_info
                    && super::verify::has_signing_encapsulation_with_budget(
                        info,
                        &resolver,
                        &self.policy,
                        &budgets.transforms,
                        self.xml_backend,
                    )
                    .map_err(metadata_error)?
                {
                    return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                        "mechanism and explicit recipient key must be supplied together",
                    )
                    .into());
                }
                return Ok(None);
            }
            let metadata = children
                .key_info
                .map(|node| {
                    super::verify::inspect_signing_key_info_with_budgets(
                        node,
                        &resolver,
                        &self.policy,
                        self.provider,
                        &budgets.transforms,
                        &mut budgets.xpath_parse,
                        self.xml_backend,
                    )
                })
                .transpose()
                .map_err(metadata_error)?;
            let mechanism = metadata.and_then(|metadata| {
                metadata
                    .mechanism
                    .zip(metadata.encapsulation.zip(metadata.cipher_value))
            });
            if mechanism.is_some() != encapsulated {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "mechanism and explicit recipient key must be supplied together",
                )
                .into());
            }
            mechanism
                .map(|(found, (algorithm, target))| {
                    self.policy
                        .key_establishment
                        .check_encapsulation(algorithm)?;
                    if self
                        .encapsulation_key
                        .is_some_and(|key| key.algorithm() != algorithm)
                    {
                        return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                            "recipient parameter set mismatch",
                        )
                        .into());
                    }
                    // The caller wrote its ciphertext into this template, so
                    // a key encapsulated for any other EncryptedKey is refused.
                    if self
                        .established_encapsulation
                        .is_some_and(|established| !found.is(established))
                    {
                        return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                            "the established key belongs to another encapsulation",
                        )
                        .into());
                    }
                    let target = view.document().get_node(target).ok_or(
                        crate::key_establishment::KeyEstablishmentError::Structure(
                            "missing ciphertext target",
                        ),
                    )?;
                    Ok::<_, SigningError>(view.node_identity(target))
                })
                .transpose()
        })
    }

    #[expect(
        clippy::expect_used,
        reason = "an encapsulation key's recipient template names its mechanism, which the target lookup found"
    )]
    fn prepare_signing_key_output(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        signing_algorithm: SignatureAlgorithm,
        external_resources: &ExternalResourceContext<'_>,
        budgets: &mut SigningOperationBudgets,
    ) -> Result<SigningKeyOutput, SigningError> {
        let mechanism = self.signing_encapsulation_target(
            document,
            target_signature,
            external_resources,
            budgets,
        )?;
        if let Some(key) = self.encapsulation_key {
            if self.key_info_writer.is_some() {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "KeyInfo writer cannot overwrite the ML-KEM EncryptedKey",
                )
                .into());
            }
            if signing_algorithm.hmac_output_bits().is_none() {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "encapsulation requires HMAC",
                )
                .into());
            }
            self.policy.hmac.validate_key_bits(256)?;
            let target = mechanism.expect("recipient requires mechanism");
            let encoded_len = key.algorithm().ciphertext_len().div_ceil(3) * 4;
            // Reserve the consumer's output before executing the primitive;
            // encapsulate separately reserves its raw ciphertext allocation.
            self.policy.resources.validate_xml_document_len(
                document.projected_content_replacement_len(target, encoded_len)?,
            )?;
            budgets.key_establishment.commit_all(
                &self.policy.key_establishment,
                0,
                0,
                32 + encoded_len as u128,
            )?;
            let result = budgets.key_establishment.encapsulate(
                &self.policy.key_establishment,
                self.provider,
                key,
            )?;
            return Ok((None, Some((target, result))));
        }
        if self.established_encapsulation.is_some() {
            // The caller encapsulated and wrote the ciphertext; the rest of the
            // contract is the encapsulating one's.
            if self.key_info_writer.is_some() {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "KeyInfo writer cannot overwrite the ML-KEM EncryptedKey",
                )
                .into());
            }
            if signing_algorithm.hmac_output_bits().is_none() {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "encapsulation requires HMAC",
                )
                .into());
            }
            self.policy.hmac.validate_key_bits(256)?;
            return Ok((None, None));
        }
        let Some(writer) = self.key_info_writer else {
            return Ok::<_, SigningError>((None, None));
        };
        // A keyless context (`without_key`) has no key for the writer to
        // describe: the refusal signing reports later, reported first.
        let Some(signing_key) = self.signing_key else {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "missing signing key",
            )
            .into());
        };
        let certificates = budgets
            .certificates
            .get_or_insert_with(|| super::pkix::CertificateSession::new(&self.policy.resources));
        let mut parsing = super::parse::KeyInfoParsingSession::with_certificate_account(
            &self.policy.resources,
            certificates,
        )
        .map_err(SigningError::from)?;
        let key_info_content = writer
            .write_key_info_in_session(signing_key, self.provider, &mut parsing)
            .map_err(|error| match error {
                KeyInfoWriteError::Policy(error) => SigningError::Policy(error),
                error => SigningError::KeyInfo(error),
            })?;
        // Writer output is a separate untrusted XML input. Bound it before
        // namespace wrapping or parsing, then bound the merged document below.
        self.policy
            .resources
            .validate_xml_document_len(key_info_content.len())?;
        Ok((Some(key_info_content), None))
    }

    fn apply_signing_setup(
        &self,
        document: &mut XmlDocument,
        target_signature: usize,
        operation: &mut SigningExecution<'_>,
        key_info: OperationNodeId,
        encapsulated: Option<(crate::NodeIdentity, crate::provider::EncapsulatedKey)>,
        has_external_resources: bool,
    ) -> Result<(OperationNodeId, Vec<GeneratedC14n>), SigningError> {
        operation.extend();
        let kem_mutation = if let Some((target, result)) = encapsulated {
            let mutation =
                operation.add_node(OperationNodeKind::Mutation, OperationStage::Resolve, None);
            operation.add_dependency(mutation, key_info)?;
            operation.compile()?;
            operation.run_document_transition(mutation, document, |document, budgets| {
                let encoded = crate::base64::encode(&result.ciphertext);
                document
                    .replace_base64_contents_with_budget(
                        &[(target, encoded)],
                        self.document_parse_settings(),
                        budgets.transforms.xml_parse_work(),
                    )
                    .map_err(map_owned_document_mutation_error)
            })?;
            operation.extend();
            Some(mutation)
        } else {
            None
        };
        // Validate reference inputs and build the normalization candidate only after
        // independent key output has passed its own byte boundary. The execution pass
        // revalidates the resulting document defensively after controlled mutations.
        // The caller transforms as the operation admitted them, read once.
        let generated = generated_c14n_edits(
            document,
            target_signature,
            (
                &self.policy,
                operation.budgets().xpath_parse.admitted_callers(),
            ),
            has_external_resources,
        )?;
        Ok((kem_mutation.unwrap_or(key_info), generated))
    }

    /// Commit generated canonicalization as its own generation, for a `Reference`
    /// that reads it or a form the final mutation cannot stand in for.
    fn commit_generated_c14n(
        &self,
        document: &mut XmlDocument,
        operation: &mut SigningExecution<'_>,
        setup_gate: OperationNodeId,
        generated: Vec<GeneratedC14n>,
    ) -> Result<OperationNodeId, SigningError> {
        let mutation =
            operation.add_node(OperationNodeKind::Mutation, OperationStage::Resolve, None);
        operation.add_dependency(mutation, setup_gate)?;
        operation.compile()?;
        #[cfg(feature = "external-tree")]
        if document.is_tree_backed() {
            // The canonical form is the element the tree gains: one Transform
            // appended to existing Transforms, or Transforms before DigestMethod.
            let targets = document.with_view(|view| {
                generated
                    .iter()
                    .map(|edit| match edit.transforms {
                        Some(transforms) => view.node_identity_by_id(transforms),
                        None => view.node_identity_by_id(edit.digest_method),
                    })
                    .collect::<Vec<_>>()
            });
            let changes = generated
                .iter()
                .zip(targets)
                .map(|(edit, target)| {
                    let change = if edit.transforms.is_some() {
                        crate::document::TreeChange::Append(&edit.canonical)
                    } else {
                        crate::document::TreeChange::Before(&edit.canonical)
                    };
                    (target, change)
                })
                .collect::<Vec<_>>();
            operation.run_document_transition(mutation, document, |document, budgets| {
                document
                    .change_tree(
                        &changes,
                        self.document_parse_settings(),
                        Some(budgets.transforms.xml_parse_work()),
                    )
                    .map_err(map_owned_document_mutation_error)
            })?;
            operation.extend();
            return Ok(mutation);
        }
        let candidate = generated_c14n_candidate(document, generated);
        operation.run_document_transition(mutation, document, |document, budgets| {
            document
                .replace_serialized_with_settings(
                    candidate,
                    self.document_parse_settings(),
                    Some(budgets.transforms.xml_parse_work()),
                )
                .map_err(map_owned_document_mutation_error)
        })?;
        operation.extend();
        Ok(mutation)
    }

    /// Write placeholder text into every value signing fills, as a generation
    /// of its own, so the tree becomes the document dependency analysis reads;
    /// the final values replace it, and a failure rolls it back with the rest.
    #[cfg(feature = "external-tree")]
    fn commit_tree_placeholders(
        &self,
        document: &mut XmlDocument,
        operation: &mut SigningExecution<'_>,
        setup_gate: OperationNodeId,
        references: &SigningReferenceInputs,
        target_signature: usize,
    ) -> Result<OperationNodeId, SigningError> {
        let mutation =
            operation.add_node(OperationNodeKind::Mutation, OperationStage::Resolve, None);
        operation.add_dependency(mutation, setup_gate)?;
        operation.compile()?;
        let targets = document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(target_signature),
            )?;
            let signature_value = find_required_child(signature, "SignatureValue")?;
            let mut targets = references
                .signed_info
                .iter()
                .chain(&references.manifests)
                .map(|reference| view.node_identity_by_id(reference.digest_value_node_id))
                .collect::<Vec<_>>();
            targets.push(view.node_identity(signature_value));
            Ok::<_, SigningDigestError>(targets)
        })?;
        let changes = targets
            .into_iter()
            .map(|target| {
                (
                    target,
                    crate::document::TreeChange::SetText(SIGNING_PLACEHOLDER),
                )
            })
            .collect::<Vec<_>>();
        operation.run_document_transition(mutation, document, |document, budgets| {
            document
                .change_tree(
                    &changes,
                    self.document_parse_settings(),
                    Some(budgets.transforms.xml_parse_work()),
                )
                .map_err(map_owned_document_mutation_error)
        })?;
        operation.extend();
        Ok(mutation)
    }

    /// The writer's `KeyInfo` spliced into a copy of the serialization. The
    /// helper checks its namespace wrapper and every projected replacement
    /// against policy before allocating that copy.
    fn splice_signing_key_info(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        key_info_content: &str,
        budget: &XmlParseWorkBudget,
    ) -> Result<SplicedElement, SigningError> {
        let spliced = document.with_view(|view| {
            merge_key_info_source_in_document(
                view.document(),
                view.xml(),
                (key_info_content, self.id_attributes),
                target_signature,
                Some(&self.policy),
                Some(budget),
            )
        })?;
        self.policy
            .resources
            .validate_xml_document_len(spliced.xml.len())?;
        Ok(spliced)
    }

    /// The plan of a tree-backed document, which has no serialization to
    /// defer a splice into: what joins the document is committed as its own
    /// generation, then analyzed, with placeholder values committed first when
    /// the analysis needs them.
    #[cfg(feature = "external-tree")]
    fn plan_tree_signing(
        &self,
        document: &mut XmlDocument,
        operation: &mut SigningExecution<'_>,
        (request, transform_options): (SigningReferenceRequest<'_, '_>, TransformOptions<'_>),
        mut setup_gate: OperationNodeId,
        key_info_content: Option<String>,
        generated: Vec<GeneratedC14n>,
    ) -> Result<PlannedReferences, SigningError> {
        let target_signature = request.target_signature;
        if !generated.is_empty() {
            setup_gate = self.commit_generated_c14n(document, operation, setup_gate, generated)?;
        }
        if let Some(content) = key_info_content {
            setup_gate = self.populate_signing_key_info(
                document,
                target_signature,
                operation,
                setup_gate,
                (&content, None),
            )?;
        }
        let policy = Arc::clone(operation.policy());
        let mut references =
            collect_signing_reference_inputs(document, &policy, operation.budgets_mut(), request)?;
        if !current_tree_decides(document, target_signature, &references)? {
            setup_gate = self.commit_tree_placeholders(
                document,
                operation,
                setup_gate,
                &references,
                target_signature,
            )?;
            references = collect_signing_reference_inputs(
                document,
                &policy,
                operation.budgets_mut(),
                request,
            )?;
        }
        let plan = analyze_signing_reference_inputs(
            document,
            &policy,
            operation.budgets_mut(),
            request,
            transform_options,
            &references,
        )?;
        Ok(((references, plan), setup_gate, None))
    }

    /// Analyze the `Reference` set and settle how generated canonicalization and
    /// the writer's `KeyInfo` join the document: in the final mutation when
    /// nothing signed reads them, or as their own generations when something may.
    fn plan_signing_splice(
        &self,
        document: &mut XmlDocument,
        operation: &mut SigningExecution<'_>,
        (request, transform_options): (SigningReferenceRequest<'_, '_>, TransformOptions<'_>),
        mut setup_gate: OperationNodeId,
        key_info_content: Option<String>,
        mut generated: Vec<GeneratedC14n>,
    ) -> Result<PlannedReferences, SigningError> {
        let target_signature = request.target_signature;
        #[cfg(feature = "external-tree")]
        if document.is_tree_backed() {
            return self.plan_tree_signing(
                document,
                operation,
                (request, transform_options),
                setup_gate,
                key_info_content,
                generated,
            );
        }
        // A DTD's attribute default would reach the new elements when they are
        // parsed (XML 1.0 §3.3.2), and its ATTLIST could type a new ID, neither
        // of which text inserted here can stand in for.
        let doctype = (key_info_content.is_some() || !generated.is_empty())
            && document.as_xml().contains("<!DOCTYPE");
        if !generated.is_empty()
            && (doctype || !generated.iter().all(|edit| edit.canonical_in_place))
        {
            setup_gate = self.commit_generated_c14n(
                document,
                operation,
                setup_gate,
                core::mem::take(&mut generated),
            )?;
        }
        if key_info_content.is_none() && generated.is_empty() {
            let analyzed =
                analyze_signing_references(document, operation, request, transform_options)?;
            return Ok((analyzed, setup_gate, None));
        }
        let references = generated
            .iter()
            .map(|edit| edit.digest_value)
            .collect::<Vec<_>>();
        let deferred = SigningReferenceRequest {
            generated: &references,
            speculative: true,
            ..request
        };
        // Every path below joins the writer's KeyInfo to this document unless a
        // commit comes first, so it is spliced once here and reused.
        let mut key_info = match key_info_content.as_deref() {
            Some(content) if !doctype => {
                let budget = operation.budgets_mut().transforms.xml_parse_work();
                Some(self.splice_signing_key_info(document, target_signature, content, budget)?)
            }
            _ => None,
        };
        // A KeyInfo that is not inert can change what a URI resolves to, so it
        // is committed and everything analyzed after it; analyzing before it
        // would spend the operation's allowances on a discarded result. A
        // `Reference` may also read what these add, so a failed analysis is
        // decided after the commit, unless it spent a limit: the analysis after
        // the commit would only meet that limit again.
        let analysis = match (!doctype && key_info.as_ref().is_none_or(|spliced| spliced.inert))
            .then(|| analyze_signing_references(document, operation, deferred, transform_options))
        {
            Some(Ok(analyzed)) => Some(analyzed),
            Some(Err(error)) if spends_operation_limit(&error) => return Err(error.into()),
            Some(Err(_)) | None => None,
        };
        // This analysis succeeds only on the current tree, whose transforms
        // depend on whole subtrees of their input. Generated canonicalization
        // changes only the tracked Reference it joins, and an inert KeyInfo only
        // tracked nodes, neither adding an ID or a namespace scope, so the
        // dependencies and the digests this analysis proved final hold after
        // those commits and no chain is executed again.
        let mut speculative_plan = None;
        if let Some(analyzed) = analysis {
            if digests_can_defer(document, &analyzed) && analyzed.1.splice_unread {
                let splice = DeferredSplice::new(document.as_xml(), key_info, generated);
                self.policy
                    .resources
                    .validate_xml_document_len(splice.spliced.xml.len())?;
                return Ok((analyzed, setup_gate, Some(splice)));
            }
            speculative_plan = Some(analyzed.1);
        }
        if !generated.is_empty() {
            setup_gate = self.commit_generated_c14n(document, operation, setup_gate, generated)?;
            // The splice was made against the generation this commit replaced.
            key_info = None;
        }
        if let Some(content) = key_info_content {
            setup_gate = self.populate_signing_key_info(
                document,
                target_signature,
                operation,
                setup_gate,
                (&content, key_info),
            )?;
        }
        if let Some(plan) = speculative_plan {
            let policy = operation.policy().clone();
            let references = collect_signing_reference_inputs(
                document,
                &policy,
                operation.budgets_mut(),
                request,
            )?;
            if references.signed_info.len() + references.manifests.len() == plan.digests.len() {
                return Ok(((references, plan), setup_gate, None));
            }
        }
        let analyzed = analyze_signing_references(document, operation, request, transform_options)?;
        Ok((analyzed, setup_gate, None))
    }

    /// The target `KeyInfo` of a tree-backed document and its markup with the
    /// writer's content merged in.
    ///
    /// The merge is the one a text document runs, on the target `Signature`
    /// written from the view inside a wrapper that declares its parent's
    /// scope, so it reads exactly the bindings the tree gives the signature.
    #[cfg(feature = "external-tree")]
    fn merged_tree_key_info(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        key_info_content: &str,
        budget: &XmlParseWorkBudget,
    ) -> Result<(crate::NodeIdentity, String), SigningError> {
        let (key_info, standalone, overhead) = document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(target_signature),
            )?;
            let key_info = find_required_child(signature, "KeyInfo")?;
            let markup = view.markup(signature);
            let standalone = crate::document::wrap_in_scope(&markup, signature.parent_element())
                .map_err(map_owned_document_mutation_error)?;
            let overhead = standalone.len() - markup.len();
            Ok::<_, SigningError>((view.node_identity(key_info), standalone, overhead))
        })?;
        // The wrapper is no part of the document: the temporary parse and the
        // merge leave room for it, and the committed tree is then read under
        // the operation's own limits.
        let mut policy = crate::policy::SigningPolicy::clone(&self.policy);
        crate::document::admit_wrapper(&mut policy.resources, overhead);
        policy
            .resources
            .validate_xml_document_len(standalone.len())?;
        let parsed = crate::document::parse_borrowed_with_settings_and_budget(
            &standalone,
            DocumentParseSettings::from_policy(policy.xml, &policy.resources)
                .with_backend(self.xml_backend),
            Some(budget),
        )
        .map_err(map_owned_document_mutation_error)?;
        // The wrapper holds only the target, which is its first signature.
        let spliced = super::mutation::merge_key_info_source_in_document(
            &parsed,
            &standalone,
            (key_info_content, self.id_attributes),
            0,
            Some(&policy),
            Some(budget),
        )?;
        let (range, length) = spliced.spans.first().cloned().ok_or_else(|| {
            SigningError::from(SigningDigestError::InvalidStructure(
                "KeyInfo merge replaced nothing".into(),
            ))
        })?;
        let merged = spliced.xml[range.start..range.start + length].to_owned();
        Ok((key_info, merged))
    }

    /// Commit `KeyInfo` as its own generation, for a `Reference` that reads it,
    /// from `spliced` when that was made against the current generation.
    fn populate_signing_key_info(
        &self,
        document: &mut XmlDocument,
        target_signature: usize,
        operation: &mut SigningExecution<'_>,
        setup_gate: OperationNodeId,
        (key_info_content, spliced): (&str, Option<SplicedElement>),
    ) -> Result<OperationNodeId, SigningError> {
        let mutation =
            operation.add_node(OperationNodeKind::Mutation, OperationStage::Resolve, None);
        operation.add_dependency(mutation, setup_gate)?;
        operation.compile()?;
        #[cfg(feature = "external-tree")]
        if document.is_tree_backed() {
            operation.run_document_transition(mutation, document, |document, budgets| {
                let budget = budgets.transforms.xml_parse_work();
                let (key_info, merged) = self.merged_tree_key_info(
                    document,
                    target_signature,
                    key_info_content,
                    budget,
                )?;
                let change = crate::document::TreeChange::Node(
                    &merged,
                    crate::document::ReplacementShape::SingleElement,
                );
                document
                    .change_tree(
                        &[(key_info, change)],
                        self.document_parse_settings(),
                        Some(budget),
                    )
                    .map_err(map_owned_document_mutation_error)
            })?;
            operation.extend();
            return Ok(mutation);
        }
        operation.run_document_transition(mutation, document, |document, budgets| {
            let populated = match spliced {
                Some(spliced) => spliced,
                None => self.splice_signing_key_info(
                    document,
                    target_signature,
                    key_info_content,
                    budgets.transforms.xml_parse_work(),
                )?,
            };
            document
                .replace_serialized_with_settings(
                    populated.xml,
                    self.document_parse_settings(),
                    Some(budgets.transforms.xml_parse_work()),
                )
                .map_err(map_owned_document_mutation_error)
        })?;
        operation.extend();
        Ok(mutation)
    }

    fn admit_signature_output<O: SignedOutput>(
        &self,
        document: &XmlDocument,
        target_signature: usize,
        signing_key: &dyn SigningKey,
        algorithm: SignatureAlgorithm,
        hmac_output_length_bits: Option<usize>,
        (output, pending_digests, key_info): (
            &O,
            &mut Vec<(crate::NodeIdentity, String)>,
            Option<&SplicedElement>,
        ),
    ) -> Result<(usize, crate::NodeIdentity), SigningError> {
        let expected_signature_len = expected_signature_output_len(
            signing_key,
            algorithm,
            &self.policy,
            hmac_output_length_bits,
        )?;
        let projected_signature_len = projected_signature_output_len(
            algorithm,
            expected_signature_len,
            self.policy.ecdsa_signature_value_encoding,
        )?;
        let encoded_signature_len =
            padded_base64_len_for_xml(projected_signature_len, &self.policy)?;
        // A laid out value carries one line feed between lines (`wrap_base64`):
        // `(len - 1) / size` of them for a non-empty value. The value is at
        // most half the address space, as a Base64 length the policy bounds.
        let encoded_signature_len = match self.base64_line_size {
            Some(size) if encoded_signature_len > 0 => {
                encoded_signature_len + (encoded_signature_len - 1) / size
            }
            _ => encoded_signature_len,
        };
        let signature_value_node = document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(target_signature),
            )?;
            let signature_value = find_required_child(signature, "SignatureValue")?;
            Ok::<_, SigningError>(view.node_identity(signature_value))
        })?;
        let mut projected_document_len = document
            .projected_content_replacement_len(signature_value_node, encoded_signature_len)?;
        // A DigestValue without semantic children may still hold source bytes
        // (references to an empty entity), so a replacement can also shrink
        // the document. The replaced ranges are disjoint, so the running total
        // never drops below what one replacement removes.
        for (digest_value_node, digest) in &*pending_digests {
            let replaced =
                document.projected_content_replacement_len(*digest_value_node, digest.len())?;
            projected_document_len = projected_document_len.checked_add(replaced).ok_or(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_DOCUMENT,
                    maximum: self.policy.resources.max_xml_document_bytes,
                    actual: usize::MAX,
                },
            )? - document.content_len();
        }
        if let Some(spliced) = key_info {
            // `spliced` and the source share everything outside its spans. The
            // replacements above may have shortened the document, so this adds
            // before it subtracts.
            projected_document_len =
                projected_document_len + spliced.xml.len() - document.content_len();
        }
        O::admit_length(&self.policy.resources, projected_document_len)?;
        // Every ceiling of the final generation is decided here, once, before
        // the private key is used.
        document
            .validate_commit_limits(
                pending_digests
                    .iter()
                    .map(|(target, _)| *target)
                    .chain([signature_value_node]),
                key_info,
                self.document_parse_settings(),
            )
            .map_err(map_owned_document_mutation_error)?;
        output.admit_text(|| {
            // Any Base64 text of the longest length the value can have.
            let value = "A".repeat(encoded_signature_len);
            pending_digests.push((signature_value_node, value));
            let text = document.project_base64_commit(
                pending_digests,
                self.document_parse_settings(),
                key_info,
            );
            pending_digests.pop();
            text.map_err(map_owned_document_mutation_error)
        })?;
        Ok((expected_signature_len, signature_value_node))
    }

    fn finish_signing_template<O: SignedOutput>(
        &self,
        document: &mut XmlDocument,
        target_signature: usize,
        operation: &mut SigningExecution<'_>,
        (plan_nodes, pending_digests): (SigningPlanNodes, Vec<(crate::NodeIdentity, String)>),
        signing_key: &dyn SigningKey,
        (output, splice): (&O, Option<&DeferredSplice>),
    ) -> Result<O::Output, SigningError> {
        let key_info = splice.map(|splice| &splice.spliced);
        let insertions = splice.map_or(&[][..], |splice| splice.insertions.as_slice());
        self.policy
            .resources
            .validate_xml_document_len(document.content_len())?;
        // The digest values are part of SignedInfo, so their lines are laid
        // out before it is canonicalized.
        let mut pending_digests = match self.base64_line_size {
            Some(size) => pending_digests
                .into_iter()
                .map(|(node, value)| (node, wrap_base64(&value, size)))
                .collect(),
            None => pending_digests,
        };
        let (algorithm, hmac_output_length_bits, canonical_signed_info, signature_context) =
            operation.run_with_budgets(plan_nodes.canonicalization, |budgets| {
                let result = canonicalize_signed_info(
                    document,
                    &self.policy,
                    budgets,
                    target_signature,
                    &pending_digests,
                    insertions,
                )?;
                budgets
                    .transforms
                    .charge_c14n_output(result.2.len())
                    .map_err(SigningDigestError::Transform)?;
                // Copied only for a caller that keeps it.
                if budgets.kept.signed_info()
                    && let Some(stored) = budgets.stored.as_mut()
                {
                    stored.signed_info = Some(result.2.clone());
                }
                Ok::<_, SigningError>(result)
            })?;
        self.policy.check_signature_algorithm(algorithm)?;
        let (expected_signature_len, signature_value_node) = self.admit_signature_output(
            document,
            target_signature,
            signing_key,
            algorithm,
            hmac_output_length_bits,
            (output, &mut pending_digests, key_info),
        )?;
        let signature_value = operation.run(plan_nodes.crypto, || {
            self.provider
                .require_capability(crate::provider::ProviderCapability::Sign(algorithm))
                .map_err(SigningKeyError::from)?;
            let mut signature_value = self.provider.sign_with_context(
                signing_key,
                algorithm,
                &signature_context,
                &canonical_signed_info,
            )?;
            if algorithm.hmac_output_bits().is_some() {
                signature_value.truncate(expected_signature_len);
            }
            validate_signature_output(expected_signature_len, &signature_value)?;
            Ok::<_, SigningError>(signature_value)
        })?;
        let signature_b64 = operation.run(plan_nodes.evidence, || {
            let signature_value = encode_signature_output(
                algorithm,
                signature_value,
                self.policy.ecdsa_signature_value_encoding,
            )?;
            let encoded = crate::base64::encode(&signature_value);
            Ok::<_, SigningError>(match self.base64_line_size {
                Some(size) => wrap_base64(&encoded, size),
                None => encoded,
            })
        })?;
        let mut replacement = pending_digests;
        replacement.push((signature_value_node, signature_b64));
        O::finish(
            self,
            operation,
            plan_nodes.mutation,
            document,
            &replacement,
            key_info,
        )
    }

    /// The signing's external resources, within the policy's limits, as an
    /// earlier part of the operation left them.
    fn external_resource_context(&self) -> ExternalResourceContext<'a> {
        let context = ExternalResourceContext::new(
            self.external_resources,
            self.policy.resources.max_external_resource_bytes,
            self.policy.resources.max_external_resource_total_bytes,
        );
        // Only a stylesheet's read is offered less for the supplied
        // resources, and signing hands no reservation on: without a source
        // and a grant to read through, it keeps none.
        #[cfg(feature = "xslt")]
        let context = if self.stylesheet_resources.is_some()
            && self.policy.uris.stylesheet_resources != super::UriTypeSet::NONE
        {
            context.reserving_supplied()
        } else {
            context
        };
        context
            .with_reference_locations(self.policy.uris.references)
            .with_plain_path_reading(self.plain_path_reading)
            .with_reads_ended(self.reads_ended)
            .with_supplied_read_in(self.supplied_read_in)
    }

    /// Signs a template of `document`; `streamed` are the digests of what its
    /// `Reference`s cover outside of it.
    fn sign_template_at_index_with_budgets<O: SignedOutput>(
        &self,
        document: &mut XmlDocument,
        target_signature: usize,
        budgets: &mut SigningOperationBudgets,
        streamed: &[Option<StreamedDigest<'_>>],
        output: &O,
    ) -> Result<(O::Output, crate::policy::PolicyAudit), SigningError> {
        let (signing_algorithm, canonicalization) =
            self.signing_template_algorithm(document, target_signature, &budgets.transforms)?;
        let transform_options = self.signing_transform_options();
        let external_resources = self.external_resource_context();
        let binding = (document.identity(), document.generation());
        let mut operation =
            OperationExecutionContext::new(self.policy.clone(), &mut *budgets, Some(binding));
        record_signing_methods(
            &operation,
            &self.policy,
            signing_algorithm,
            &canonicalization,
        );
        let key_info = operation.add_node(
            OperationNodeKind::Key { index: 0 },
            OperationStage::Resolve,
            None,
        );
        operation.compile()?;
        let (key_info_content, encapsulated) = operation.run_with_budgets(key_info, |budgets| {
            self.prepare_signing_key_output(
                document,
                target_signature,
                signing_algorithm,
                &external_resources,
                budgets,
            )
        })?;
        let established_key = if let Some((_, result)) = encapsulated.as_ref() {
            Some(HmacSigningKey::new(result.shared_secret.to_vec())?)
        } else {
            None
        };
        let signing_key: &dyn SigningKey = match (&established_key, self.signing_key) {
            (Some(key), _) => key,
            (None, Some(key)) => key,
            _ => {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "missing signing key",
                )
                .into());
            }
        };
        let (setup_gate, generated) = self.apply_signing_setup(
            document,
            target_signature,
            &mut operation,
            key_info,
            encapsulated,
            external_resources.is_configured(),
        )?;
        let request = SigningReferenceRequest {
            target_signature,
            id_attributes: self.id_attributes,
            external_resources: &external_resources,
            generated: &[],
            streamed,
            speculative: false,
            provider: self.provider,
        };
        let (analyzed, setup_gate, splice) = self.plan_signing_splice(
            document,
            &mut operation,
            (request, transform_options),
            setup_gate,
            key_info_content,
            generated,
        )?;
        #[cfg(feature = "external-tree")]
        let caller_nodes = document.is_tree_backed();
        #[cfg(not(feature = "external-tree"))]
        let caller_nodes = false;
        record_signing_references(&operation, &analyzed.0, caller_nodes);
        let (plan_nodes, pending_digests) = fill_analyzed_reference_digest_values(
            document,
            transform_options,
            &mut operation,
            request,
            (Some(setup_gate), true),
            self.base64_line_size,
            analyzed,
        )?;
        if let Some(output) = O::before_signature() {
            return Ok((output, operation.audit(self.identity.as_ref())));
        }
        let output = self.finish_signing_template(
            document,
            target_signature,
            &mut operation,
            (plan_nodes, pending_digests),
            signing_key,
            (output, splice.as_ref()),
        )?;
        Ok((output, operation.audit(self.identity.as_ref())))
    }

    /// Build a signature template, append it to the selected start node (or
    /// the document root when no selector is set), then sign that new template.
    ///
    /// # Errors
    /// Returns XML/target selection, template construction, policy/resource,
    /// reference-processing, key-info or signing failures.
    pub fn sign_with_builder(
        &self,
        xml: &str,
        builder: &SignatureBuilder,
    ) -> Result<crate::policy::Audited<String>, SigningError> {
        self.policy.validate()?;
        self.policy.resources.validate_xml_document_len(xml.len())?;
        let mut budgets = self.operation_budgets();
        let mut document = XmlDocument::parse_with_settings_and_budget(
            xml.to_owned(),
            self.document_parse_settings(),
            budgets.transforms.xml_parse_work(),
        )
        .map_err(|error| match owned_document_policy_violation(error) {
            Ok(error) => SigningError::Policy(error),
            Err(XmlDocumentError::Parse(error)) => {
                SigningError::XmlMutation(XmlMutationError::XmlParse(error))
            }
            Err(error) => SigningError::Document(error),
        })?;
        self.validate_owned_document_input(&document)?;
        self.sign_document_with_builder_in_place::<SerializeText>(
            &mut document,
            builder,
            &mut budgets,
        )
        .map(|(xml, audit)| crate::policy::Audited::new(xml, audit))
    }

    /// Build, append, and sign a signature in an owned document.
    ///
    /// # Errors
    /// Returns provenance/target, template, policy/resource, key-info,
    /// reference or signing failures without committing a partial mutation.
    pub fn sign_document_with_builder(
        &self,
        document: &mut XmlDocument,
        builder: &SignatureBuilder,
    ) -> Result<crate::policy::PolicyAudit, SigningError> {
        self.sign_document_with_builder_keeping(document, builder, super::KeptInputs::NONE)
            .map(|(audit, _)| audit)
    }

    /// [`Self::reference_inputs`] of the signature `builder` would append, as
    /// [`Self::sign_document_with_builder`] appends it: nothing is signed and
    /// `document` keeps its generation.
    ///
    /// # Errors
    /// As for [`Self::sign_document_with_builder`], short of the signature
    /// value.
    pub fn reference_inputs_with_builder(
        &self,
        document: &mut XmlDocument,
        builder: &SignatureBuilder,
        kept: super::KeptInputs,
    ) -> Result<SigningInputs, SigningError> {
        self.validate_owned_document_input(document)?;
        let mut budgets = self.operation_budgets();
        budgets.stored = Some(SigningInputs::default());
        budgets.kept = kept;
        budgets
            .transforms
            .xml_parse_work()
            .admit(document.content_len())?;
        // Failing the transaction on purpose discards the appended template.
        let Err(outcome) = document.transaction(|document| {
            Err::<core::convert::Infallible, _>(
                self.sign_document_with_builder_in_place::<ReferencesOnly>(
                    document,
                    builder,
                    &mut budgets,
                )
                .map(|_| ()),
            )
        });
        outcome?;
        Ok(budgets.stored.unwrap_or_default())
    }

    /// [`Self::sign_document_with_builder`], also returning the signing
    /// inputs `kept` names, as [`Self::sign_document_keeping`] does.
    ///
    /// # Errors
    /// As for [`Self::sign_document_with_builder`].
    pub fn sign_document_with_builder_keeping(
        &self,
        document: &mut XmlDocument,
        builder: &SignatureBuilder,
        kept: super::KeptInputs,
    ) -> Result<(crate::policy::PolicyAudit, SigningInputs), SigningError> {
        self.validate_owned_document_input(document)?;
        let mut budgets = self.operation_budgets();
        budgets.stored = kept.any().then(SigningInputs::default);
        budgets.kept = kept;
        budgets
            .transforms
            .xml_parse_work()
            .admit(document.content_len())?;
        let audit = document.transaction(|document| {
            self.sign_document_with_builder_in_place::<CommitDocument>(
                document,
                builder,
                &mut budgets,
            )
            .map(|((), audit)| audit)
        })?;
        Ok((audit, budgets.stored.unwrap_or_default()))
    }

    /// The template `builder` describes, for a signature by this context's key.
    fn signature_template(
        &self,
        builder: &SignatureBuilder,
        budgets: &mut SigningOperationBudgets,
    ) -> Result<String, SigningError> {
        self.policy.resources.validate_key_candidates(1)?;
        let expected_signature_len = if let Some(key) = self.signing_key {
            expected_signature_output_len(key, builder.signature_method(), &self.policy, None)?
        } else {
            self.policy.hmac.validate_key_bits(256)?;
            builder.signature_method().hmac_output_bits().ok_or(
                crate::key_establishment::KeyEstablishmentError::Structure(
                    "encapsulation requires HMAC",
                ),
            )? / 8
        };
        Ok(builder.build_template_with_policy_for_signature_output(
            &self.policy,
            expected_signature_len,
            self.encapsulation_key
                .map(crate::provider::KeyEncapsulationKey::algorithm),
            &budgets.transforms,
            &mut budgets.xpath_parse,
        )?)
    }

    fn sign_document_with_builder_in_place<O: SignedOutput + Default>(
        &self,
        document: &mut XmlDocument,
        builder: &SignatureBuilder,
        budgets: &mut SigningOperationBudgets,
    ) -> Result<(O::Output, crate::policy::PolicyAudit), SigningError> {
        let template = self.signature_template(builder, budgets)?;
        let signature_parent = if let Some(id) = self.start_node_id {
            document.with_view(|view| {
                let start = signing_start_node(view.document(), id, self.id_attributes)?;
                Ok::<_, SigningError>(view.node_identity(start))
            })?
        } else {
            document.with_view(signing_document_root)
        };
        let projected_document_len =
            document.projected_child_append_len(signature_parent, template.len())?;
        self.policy
            .resources
            .validate_xml_document_len(projected_document_len)?;
        let binding = (document.identity(), document.generation());
        let mut operation =
            OperationExecutionContext::new(self.policy.clone(), &mut *budgets, Some(binding));
        let mutation =
            operation.add_node(OperationNodeKind::Mutation, OperationStage::Mutation, None);
        operation.compile()?;
        operation.run_document_transition(mutation, document, |document, budgets| {
            document
                .append_generated_child_with_budget(
                    signature_parent,
                    &template,
                    self.document_parse_settings(),
                    budgets.transforms.xml_parse_work(),
                )
                .map_err(map_owned_document_mutation_error)
        })?;
        drop(operation);
        self.policy
            .resources
            .validate_xml_document_len(document.content_len())?;
        let target_signature = document.with_view(|view| {
            let parent = if let Some(id) = self.start_node_id {
                signing_start_node(view.document(), id, self.id_attributes)?
            } else {
                view.document().root_element()
            };
            let appended = parent
                .children()
                .rfind(|node| node.has_tag_name((XMLDSIG_NS, "Signature")))
                .ok_or(SigningDigestError::MissingElement {
                    element: "Signature",
                })?;
            signature_index(view.document(), appended).map_err(SigningError::from)
        })?;
        let output = O::default();
        self.sign_template_at_index_with_budgets(document, target_signature, budgets, &[], &output)
    }
}

/// How a signing operation hands over its final generation.
trait SignedOutput {
    type Output;

    /// The output of an operation that stops once the reference digests are
    /// computed, before any signature value; `None` for one that signs.
    fn before_signature() -> Option<Self::Output> {
        None
    }

    /// Whether a signed document of `length` bytes is within the limits of
    /// this output, asked before the key is used.
    fn admit_length(
        resources: &crate::policy::ResourcePolicy,
        length: usize,
    ) -> Result<(), crate::policy::PolicyViolation> {
        resources.validate_xml_document_len(length)
    }

    /// Whether the signed document is within the limits that depend on its
    /// text, asked before the key is used. `project` renders that text with
    /// another signature value, at least as long as the real one.
    fn admit_text(
        &self,
        _project: impl FnOnce() -> Result<String, SigningError>,
    ) -> Result<(), SigningError> {
        Ok(())
    }

    /// Apply the final base64 values to `document` under the mutation node.
    fn finish(
        context: &SignContext<'_>,
        operation: &mut SigningExecution<'_>,
        mutation: OperationNodeId,
        document: &mut XmlDocument,
        replacement: &[(crate::NodeIdentity, String)],
        key_info: Option<&SplicedElement>,
    ) -> Result<Self::Output, SigningError>;
}

/// Stop once every reference digest is computed: nothing is signed, and the
/// caller rolls the staged generation back.
#[derive(Default)]
struct ReferencesOnly;

impl SignedOutput for ReferencesOnly {
    type Output = ();

    fn before_signature() -> Option<()> {
        Some(())
    }

    fn finish(
        _: &SignContext<'_>,
        _: &mut SigningExecution<'_>,
        _: OperationNodeId,
        _: &mut XmlDocument,
        _: &[(crate::NodeIdentity, String)],
        _: Option<&SplicedElement>,
    ) -> Result<(), SigningError> {
        // `before_signature` ends the operation first; nothing is applied.
        Ok(())
    }
}

/// Commit a validated generation to the caller's retained document.
#[derive(Default)]
struct CommitDocument;

impl SignedOutput for CommitDocument {
    type Output = ();

    fn finish(
        context: &SignContext<'_>,
        operation: &mut SigningExecution<'_>,
        mutation: OperationNodeId,
        document: &mut XmlDocument,
        replacement: &[(crate::NodeIdentity, String)],
        key_info: Option<&SplicedElement>,
    ) -> Result<(), SigningError> {
        operation.run_document_transition(mutation, document, |document, budgets| {
            let settings = context.document_parse_settings();
            let parse_work = budgets.transforms.xml_parse_work();
            match key_info {
                Some(_) => {
                    let signed = document.project_base64_commit(replacement, settings, key_info);
                    signed.and_then(|signed| {
                        document.replace_serialized_with_settings(
                            signed,
                            settings,
                            Some(parse_work),
                        )
                    })
                }
                None => {
                    document.replace_base64_contents_with_budget(replacement, settings, parse_work)
                }
            }
            .map_err(map_owned_document_mutation_error)
        })?;
        context
            .policy
            .resources
            .validate_xml_document_len(document.content_len())?;
        Ok(())
    }
}

/// Return the serialization of the final generation; the working document is discarded.
#[derive(Default)]
struct SerializeText;

impl SignedOutput for SerializeText {
    type Output = String;

    fn finish(
        context: &SignContext<'_>,
        operation: &mut SigningExecution<'_>,
        mutation: OperationNodeId,
        document: &mut XmlDocument,
        replacement: &[(crate::NodeIdentity, String)],
        key_info: Option<&SplicedElement>,
    ) -> Result<String, SigningError> {
        let signed = operation.run_document_projection(mutation, document, |document| {
            document
                .project_base64_commit(replacement, context.document_parse_settings(), key_info)
                .map_err(map_owned_document_mutation_error)
        })?;
        context
            .policy
            .resources
            .validate_xml_document_len(signed.len())?;
        Ok(signed)
    }
}

fn projected_signature_output_len(
    algorithm: SignatureAlgorithm,
    raw_signature_len: usize,
    encoding: crate::policy::EcdsaSignatureValueEncoding,
) -> Result<usize, SigningError> {
    if algorithm.ecdsa_digest().is_some()
        && encoding == crate::policy::EcdsaSignatureValueEncoding::XmlSecAsn1Der
    {
        return maximum_ecdsa_der_signature_len(raw_signature_len)
            .ok_or(SigningKeyError::InvalidPublicKeyInfo.into());
    }
    Ok(raw_signature_len)
}

/// The error of a template's initial parse or of charging its parser work.
fn map_template_parse_error(error: XmlDocumentError) -> SigningError {
    match owned_document_policy_violation(error) {
        Ok(error) => SigningError::Policy(error),
        Err(XmlDocumentError::Parse(error)) => {
            SigningError::Digest(SigningDigestError::XmlParse(error))
        }
        Err(error) => SigningError::Document(error),
    }
}

fn map_owned_document_mutation_error(error: XmlDocumentError) -> SigningError {
    match owned_document_policy_violation(error) {
        Ok(error) => SigningError::Policy(error),
        Err(error) => SigningError::Document(error),
    }
}

fn map_owned_document_digest_mutation_error(error: XmlDocumentError) -> SigningDigestError {
    match owned_document_policy_violation(error) {
        Ok(error) => SigningDigestError::Policy(error),
        Err(error) => SigningDigestError::Document(error),
    }
}

fn map_signing_external_resource_map_error(error: ExternalResourceMapError) -> SigningError {
    match error {
        ExternalResourceMapError::Policy(error) => SigningError::Policy(error),
        ExternalResourceMapError::TotalLengthOverflow => {
            SigningDigestError::InvalidStructure("external resource total length overflow".into())
                .into()
        }
    }
}

fn owned_document_policy_violation(
    error: XmlDocumentError,
) -> Result<crate::policy::PolicyViolation, XmlDocumentError> {
    match error {
        XmlDocumentError::Policy(error) => Ok(error),
        XmlDocumentError::Parse(crate::xml::dom::ParseError::NamespaceBindingLimitReached {
            maximum,
            actual,
        }) => Ok(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::XML_NAMESPACE_BINDINGS,
            maximum,
            actual,
        }),
        XmlDocumentError::DocumentTooLarge { maximum, actual } => {
            Ok(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DOCUMENT,
                maximum,
                actual,
            })
        }
        XmlDocumentError::DocumentTooDeep { maximum, actual } => {
            Ok(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DEPTH,
                maximum,
                actual,
            })
        }
        XmlDocumentError::ProjectedNodeLimit { maximum } => {
            Ok(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_NODES,
                maximum,
                actual: maximum.saturating_add(1),
            })
        }
        error => Err(error),
    }
}

fn encode_signature_output(
    algorithm: SignatureAlgorithm,
    signature: Vec<u8>,
    encoding: crate::policy::EcdsaSignatureValueEncoding,
) -> Result<Vec<u8>, SigningError> {
    if algorithm.ecdsa_digest().is_some()
        && encoding == crate::policy::EcdsaSignatureValueEncoding::XmlSecAsn1Der
    {
        return encode_ecdsa_signature_as_der(&signature)
            .ok_or(SigningKeyError::InvalidPublicKeyInfo.into());
    }
    Ok(signature)
}

#[derive(Debug, Clone)]
struct SigningReference {
    uri: String,
    origin_node_id: NodeId,
    transforms: Vec<Transform>,
    digest_method: DigestAlgorithm,
    digest_value_range: Range<usize>,
    digest_value_node_id: NodeId,
}

type SigningExecution<'a> =
    OperationExecutionContext<Arc<crate::policy::SigningPolicy>, &'a mut SigningOperationBudgets>;

/// Record the template methods the policy permitted before any signing work;
/// every later refusal ends the operation, so they stand once it succeeds.
fn record_signing_methods(
    operation: &SigningExecution<'_>,
    policy: &crate::policy::SigningPolicy,
    algorithm: SignatureAlgorithm,
    canonicalization: &str,
) {
    use crate::policy::{AlgorithmRole, PolicyDecision};
    if let Some(validity) = &policy.validity {
        operation.record_policy(PolicyDecision::exception(validity));
    }
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Signature,
        algorithm.uri(),
    ));
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Canonicalization,
        canonicalization,
    ));
}

/// Record the URI class, digest and transforms of every Reference the
/// operation digests, and the Manifest processing it applied, in the order
/// verification records them; reference analysis refuses each Reference the
/// policy denies. `caller_nodes` tells whether the document names the
/// caller's nodes.
fn record_signing_references(
    operation: &SigningExecution<'_>,
    inputs: &SigningReferenceInputs,
    caller_nodes: bool,
) {
    use crate::policy::{PolicyDecision, UriRole};
    for reference in &inputs.signed_info {
        record_signing_reference(operation, reference, UriRole::Reference, caller_nodes);
    }
    operation.record_policy(PolicyDecision::Manifests(
        operation.policy().manifest_processing,
    ));
    if inputs.process_manifests {
        for reference in &inputs.manifests {
            record_signing_reference(
                operation,
                reference,
                UriRole::ManifestReference,
                caller_nodes,
            );
        }
    }
}

fn record_signing_reference(
    operation: &SigningExecution<'_>,
    reference: &SigningReference,
    role: crate::policy::UriRole,
    caller_nodes: bool,
) {
    use crate::policy::{AlgorithmRole, PolicyDecision};
    let class = super::UriClass::of(&reference.uri);
    operation.record_policy(PolicyDecision::Uri { role, class });
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Digest,
        reference.digest_method.uri(),
    ));
    for algorithm in super::transforms::reference_transform_algorithms(
        Some(&reference.uri),
        &reference.transforms,
        caller_nodes,
    ) {
        operation.record_policy(PolicyDecision::algorithm(
            AlgorithmRole::Transform,
            algorithm,
        ));
    }
}

type SigningKeyOutput = (
    Option<String>,
    Option<(crate::NodeIdentity, crate::provider::EncapsulatedKey)>,
);

struct SigningOperationBudgets {
    certificates: Option<super::pkix::CertificateSession>,
    key_establishment: crate::key_establishment::KeyEstablishmentUsage,
    transforms: TransformExecutionBudget,
    xpath_parse: XPathSignatureParseBudget,
    /// The signing inputs kept for the caller, when it asked for them.
    stored: Option<SigningInputs>,
    /// Which of them the caller asked for.
    kept: super::KeptInputs,
}

/// Which references of a signature keep the bytes they digest: those of the
/// sets `kept` names, the first `signed_info` of them being `SignedInfo`'s.
#[derive(Clone, Copy)]
struct Retention {
    kept: super::KeptInputs,
    signed_info: usize,
}

impl Retention {
    /// Whether the reference at `index` among all of them keeps its bytes.
    fn keeps(self, index: usize) -> bool {
        self.kept.reference(index < self.signed_info)
    }
}

/// The inputs a signing operation digested and signed, as
/// [`SignContext::sign_document_keeping_inputs`] keeps them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigningInputs {
    /// For each `SignedInfo` `Reference`, in document order, the bytes its
    /// transforms fed the digest.
    pub signed_info_references: Vec<Vec<u8>>,
    /// The same for each `Reference` of the `Manifest`s in the signature's
    /// `Object`s, in document order, when the policy processes them.
    pub manifest_references: Vec<Vec<u8>>,
    /// The canonical `SignedInfo` the signature covers.
    pub signed_info: Option<Vec<u8>>,
}

impl SigningInputs {
    /// Keeps `bytes` for the `Reference` at `index` of the `SignedInfo`
    /// references followed by the `Manifest` ones, `signed_info` of them
    /// from `SignedInfo`.
    fn keep(&mut self, (index, signed_info): (usize, usize), bytes: Vec<u8>) {
        let (list, position) = match index.checked_sub(signed_info) {
            Some(position) => (&mut self.manifest_references, position),
            None => (&mut self.signed_info_references, index),
        };
        if list.len() <= position {
            list.resize_with(position + 1, Vec::new);
        }
        list[position] = bytes;
    }
}

/// The digest of a part of a streamed document, and the ID that selects it
/// unless it is the whole document.
type StreamedDigest<'a> = (Option<&'a str>, super::DigestOutput);

#[derive(Clone, Copy)]
struct SigningReferenceRequest<'a, 'resources> {
    target_signature: usize,
    id_attributes: &'a [crate::IdAttributeRegistration],
    external_resources: &'a ExternalResourceContext<'resources>,
    /// `DigestValue` nodes of the `Reference`s whose generated canonicalization
    /// is not in the document yet; their chains end with it regardless.
    generated: &'a [NodeId],
    /// Per `SignedInfo` `Reference`, the digest of what it covers outside of
    /// the document, if it does.
    streamed: &'a [Option<StreamedDigest<'a>>],
    /// The analysis only asks whether a splice can wait for the final mutation.
    speculative: bool,
    provider: &'a dyn crate::provider::CryptoProvider,
}

/// The generated canonicalization transform one `Reference` gains.
struct GeneratedC14n {
    digest_value: NodeId,
    digest_method: NodeId,
    /// The `Transforms` it joins, when the `Reference` has one.
    #[cfg(feature = "external-tree")]
    transforms: Option<NodeId>,
    /// Whether it joins existing `Transforms`, instead of bringing the element.
    appends: bool,
    /// Whether nothing lies between the `Transforms` end tag and `DigestMethod`
    /// that a search for that end tag in canonical output could stop on.
    canonical_in_place: bool,
    in_signed_info: bool,
    /// The depth the new content reaches.
    depth: usize,
    edit: SourceEdit,
    /// The canonical form of the new content.
    canonical: String,
}

/// Canonical text `SignedInfo` gains for a generated transform.
struct CanonicalInsertion {
    digest_method: NodeId,
    appends: bool,
    text: String,
}

/// What joins the document in the final mutation instead of a generation of
/// its own, because nothing signed reads it.
struct DeferredSplice {
    spliced: SplicedElement,
    insertions: Vec<CanonicalInsertion>,
}

impl DeferredSplice {
    fn new(source: &str, key_info: Option<SplicedElement>, generated: Vec<GeneratedC14n>) -> Self {
        let (mut added_nodes, mut depth) = key_info
            .as_ref()
            .map_or((0, 0), |spliced| (spliced.added_nodes, spliced.depth));
        let mut insertions = Vec::with_capacity(generated.len());
        let mut parts = Vec::with_capacity(generated.len() + 1);
        for edit in generated {
            added_nodes += if edit.appends { 1 } else { 2 };
            depth = depth.max(edit.depth);
            if edit.in_signed_info {
                insertions.push(CanonicalInsertion {
                    digest_method: edit.digest_method,
                    appends: edit.appends,
                    text: edit.canonical,
                });
            }
            parts.push((edit.edit.range, edit.edit.replacement));
        }
        if let Some(spliced) = key_info {
            // Everything before its single span is the source's.
            for (range, length) in spliced.spans {
                let replacement = spliced.xml[range.start..range.start + length].to_owned();
                parts.push((range, replacement));
            }
        }
        parts.sort_unstable_by_key(|(range, _)| range.start);
        let mut xml = String::with_capacity(
            source.len() + parts.iter().map(|(_, text)| text.len()).sum::<usize>(),
        );
        let mut cursor = 0;
        let mut spans = Vec::with_capacity(parts.len());
        for (range, replacement) in parts {
            xml.push_str(&source[cursor..range.start]);
            xml.push_str(&replacement);
            cursor = range.end;
            spans.push((range, replacement.len()));
        }
        xml.push_str(&source[cursor..]);
        Self {
            spliced: SplicedElement {
                xml,
                spans,
                added_nodes,
                depth,
                inert: true,
            },
            insertions,
        }
    }
}

/// The analyzed `Reference`s, the gate digests follow, and what the final
/// mutation still has to add.
type PlannedReferences = (AnalyzedReferences, OperationNodeId, Option<DeferredSplice>);

impl<'a, 'resources> SigningReferenceRequest<'a, 'resources> {
    fn uri_resolution(
        self,
        transforms: &crate::policy::TransformPolicy,
    ) -> SigningUriResolution<'a, 'resources> {
        SigningUriResolution {
            id_attributes: self.id_attributes,
            same_document_id_semantics: transforms.same_document_id_semantics,
            external_resource_fragments: transforms.external_resource_fragments,
            external_resources: self.external_resources,
            streamed: self.streamed,
        }
    }
}

#[derive(Clone, Copy)]
struct SigningPlanNodes {
    canonicalization: OperationNodeId,
    crypto: OperationNodeId,
    evidence: OperationNodeId,
    mutation: OperationNodeId,
}

impl SigningOperationBudgets {
    fn from_resources(resources: &crate::policy::ResourcePolicy) -> Self {
        let transforms = TransformExecutionBudget::from_resources(resources);
        let xpath_parse = XPathSignatureParseBudget::for_execution(
            resources,
            crate::policy::XmlInputPolicy::default(),
            crate::policy::XsltStylesheetSemantics::default(),
            &transforms,
        );
        Self {
            certificates: None,
            key_establishment: crate::key_establishment::KeyEstablishmentUsage::default(),
            transforms,
            xpath_parse,
            stored: None,
            kept: super::KeptInputs::NONE,
        }
    }

    fn from_resources_with_backend(
        resources: &crate::policy::ResourcePolicy,
        xml: crate::policy::XmlInputPolicy,
        semantics: crate::policy::XsltStylesheetSemantics,
        backend: crate::XmlBackend,
    ) -> Self {
        let transforms =
            TransformExecutionBudget::from_resources(resources).with_xml_backend(backend);
        let xpath_parse =
            XPathSignatureParseBudget::for_execution(resources, xml, semantics, &transforms);
        Self {
            certificates: None,
            key_establishment: crate::key_establishment::KeyEstablishmentUsage::default(),
            transforms,
            xpath_parse,
            stored: None,
            kept: super::KeptInputs::NONE,
        }
    }
}

impl Default for SigningOperationBudgets {
    fn default() -> Self {
        Self::from_resources(&crate::policy::ResourcePolicy::default())
    }
}

/// Compute base64 digest values for every `<Reference>` in the signing template.
///
/// References are processed in `<SignedInfo>` document order under the last
/// `XMLDSig` `<Signature>` element. `sign_with_builder()` appends a new template
/// at the end of the source root, so older signatures in an already-signed
/// document must not become the signing target.
///
/// # Errors
/// Returns malformed XML/template, URI resolution, algorithm/transform policy,
/// resource admission or selected-provider digest failures.
pub fn compute_reference_digest_values(
    xml: &str,
) -> Result<Vec<ComputedReferenceDigest>, SigningDigestError> {
    let execution_budget = TransformExecutionBudget::default();
    compute_reference_digest_values_with_options(
        xml,
        TransformOptions::default(),
        None,
        crate::provider::default_provider(),
        &execution_budget,
        None,
        &[],
    )
}

fn compute_reference_digest_values_with_options(
    xml: &str,
    transform_options: TransformOptions<'_>,
    policy: Option<&crate::policy::SigningPolicy>,
    provider: &dyn crate::provider::CryptoProvider,
    execution_budget: &TransformExecutionBudget,
    target_signature: Option<usize>,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<Vec<ComputedReferenceDigest>, SigningDigestError> {
    let (prepared, target_signature) =
        prepare_reference_digest_input(xml, policy, execution_budget, target_signature)?;
    compute_prepared_reference_digest_values_with_options(
        prepared.as_ref(),
        transform_options,
        policy,
        provider,
        execution_budget,
        target_signature,
        id_attributes,
    )
}

fn compute_prepared_reference_digest_values_with_options(
    xml: &str,
    transform_options: TransformOptions<'_>,
    policy: Option<&crate::policy::SigningPolicy>,
    provider: &dyn crate::provider::CryptoProvider,
    execution_budget: &TransformExecutionBudget,
    target_signature: usize,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<Vec<ComputedReferenceDigest>, SigningDigestError> {
    let resource_policy = policy
        .map(|policy| &policy.resources)
        .cloned()
        .unwrap_or_default();
    let external_resources = ExternalResourceContext::new(
        None,
        resource_policy.max_external_resource_bytes,
        resource_policy.max_external_resource_total_bytes,
    );
    let doc = parse_signing_document(
        xml,
        policy,
        execution_budget.xml_parse_work(),
        crate::XmlBackend::default(),
    )?;
    let signature =
        find_signing_signature_node(&doc, SigningSignatureTarget::Index(target_signature))?;
    let signed_info = find_required_child(signature, "SignedInfo")?;
    let references = parse_signing_references(signed_info)?;
    validate_signing_references(&references, references.len(), policy, false)?;
    compute_signing_reference_digests(
        &doc,
        signature,
        references,
        transform_options,
        provider,
        execution_budget,
        SigningUriResolution {
            id_attributes,
            same_document_id_semantics: policy.map_or(
                crate::policy::SameDocumentIdSemantics::Specification,
                |policy| policy.transforms.same_document_id_semantics,
            ),
            external_resource_fragments: policy
                .map_or(crate::policy::ExternalResourceFragments::Refuse, |policy| {
                    policy.transforms.external_resource_fragments
                }),
            external_resources: &external_resources,
            streamed: &[],
        },
    )
}

fn prepare_reference_digest_input<'a>(
    xml: &'a str,
    policy: Option<&crate::policy::SigningPolicy>,
    execution_budget: &TransformExecutionBudget,
    target_signature: Option<usize>,
) -> Result<(Cow<'a, str>, usize), SigningDigestError> {
    let default_policy = crate::policy::SigningPolicy::default();
    let effective_policy = policy.unwrap_or(&default_policy);
    let settings =
        DocumentParseSettings::from_policy(effective_policy.xml, &effective_policy.resources);
    let document = XmlDocument::parse_with_settings_and_budget(
        xml.to_owned(),
        settings,
        execution_budget.xml_parse_work(),
    )
    .map_err(map_owned_document_digest_mutation_error)?;
    let target_signature = if let Some(target_signature) = target_signature {
        target_signature
    } else {
        document.with_view(|view| {
            let selected =
                find_signing_signature_node(view.document(), SigningSignatureTarget::Last)?;
            signature_index(view.document(), selected)
        })?
    };
    // Preserve the public compute helper's precise pre-policy errors before
    // applying the default generation policy to the normalized candidate.
    document.with_view(|view| {
        let signature = find_signing_signature_node(
            view.document(),
            SigningSignatureTarget::Index(target_signature),
        )?;
        let signed_info = find_required_child(signature, "SignedInfo")?;
        let references = parse_signing_references(signed_info)?;
        validate_signing_references(&references, references.len(), policy, false)
    })?;
    let materialized =
        materialize_generated_c14n_candidate(&document, target_signature, effective_policy, false)?;
    Ok((
        materialized.map_or(Cow::Borrowed(xml), Cow::Owned),
        target_signature,
    ))
}

struct SigningReferenceInputs {
    signed_info: Vec<SigningReference>,
    manifests: Vec<SigningReference>,
    maximum: usize,
    process_manifests: bool,
}

fn collect_signing_reference_inputs(
    document: &XmlDocument,
    policy: &crate::policy::SigningPolicy,
    budgets: &mut SigningOperationBudgets,
    request: SigningReferenceRequest<'_, '_>,
) -> Result<SigningReferenceInputs, SigningDigestError> {
    let reference_limit = policy
        .resources
        .max_references
        .min(MAX_REFERENCES_PER_SIGNATURE);
    let process_manifests =
        policy.manifest_processing == crate::policy::ManifestProcessing::Process;
    let (signed_info_references, manifest_references) = {
        document.with_view(|view| {
            let signature = find_signing_signature_node(
                view.document(),
                SigningSignatureTarget::Index(request.target_signature),
            )?;
            let signed_info = find_required_child(signature, "SignedInfo")?;
            let mut signed_info_references =
                parse_signing_references_with_budget(signed_info, &mut budgets.xpath_parse)?;
            append_generated_c14n(&mut signed_info_references, request.generated);
            validate_signing_references(
                &signed_info_references,
                signed_info_references.len(),
                Some(policy),
                request.external_resources.is_configured(),
            )?;
            let mut manifest_references = if process_manifests {
                parse_signing_manifest_references(
                    signature,
                    &mut budgets.xpath_parse,
                    reference_limit.saturating_sub(signed_info_references.len()),
                    reference_limit,
                )?
            } else {
                Vec::new()
            };
            append_generated_c14n(&mut manifest_references, request.generated);
            Ok::<_, SigningDigestError>((signed_info_references, manifest_references))
        })?
    };
    let total_references = signed_info_references
        .len()
        .checked_add(manifest_references.len())
        .ok_or_else(|| SigningDigestError::InvalidStructure("reference count overflow".into()))?;
    validate_signing_references(
        &manifest_references,
        total_references,
        Some(policy),
        request.external_resources.is_configured(),
    )?;
    Ok(SigningReferenceInputs {
        signed_info: signed_info_references,
        manifests: manifest_references,
        maximum: reference_limit,
        process_manifests,
    })
}

/// End the chain of each listed `Reference` with the transform it will gain.
#[expect(
    clippy::expect_used,
    reason = "the generated canonicalization URI names an implemented algorithm"
)]
fn append_generated_c14n(references: &mut [SigningReference], generated: &[NodeId]) {
    for reference in references {
        if generated.contains(&reference.digest_value_node_id) {
            let algorithm = crate::c14n::C14nAlgorithm::from_uri(GENERATED_C14N_URI)
                .expect("the generated canonicalization is an implemented one");
            reference.transforms.push(Transform::C14n(algorithm));
        }
    }
}

/// Whether a transform's input selection and output depend only on whole
/// subtrees of its input. Base64 decodes the text of the nodes it is given
/// (`XMLDSig` 1.1 §6.6.2) and XSLT reads only its input octets and its own
/// stylesheet, with no resolver; `XPath` filters can test any node or value.
/// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Base-64>
///
/// A caller's step is never one: it reaches the whole document through its
/// element, so a chain holding one is analyzed over placeholders, which makes
/// a writer's `KeyInfo` and generated canonicalization join the document as
/// their own generation before any digest the step runs for.
fn selects_whole_subtrees(transform: &Transform) -> bool {
    match transform {
        Transform::Enveloped
        | Transform::XpathExcludeAllSignatures
        | Transform::C14n(_)
        | Transform::Base64Decode => true,
        #[cfg(feature = "xslt")]
        Transform::Xslt(_) => true,
        _ => false,
    }
}

fn analyze_signing_reference_inputs(
    document: &XmlDocument,
    policy: &crate::policy::SigningPolicy,
    budgets: &mut SigningOperationBudgets,
    request: SigningReferenceRequest<'_, '_>,
    transform_options: TransformOptions<'_>,
    references: &SigningReferenceInputs,
) -> Result<SigningDependencyPlan, SigningDigestError> {
    if current_tree_decides(document, request.target_signature, references)? {
        return current_generation_levels(
            document,
            policy,
            budgets,
            request,
            transform_options,
            references,
        );
    }
    // A tree-backed document reaches here with placeholder text already in
    // every value signing fills, committed as its own generation: it is the
    // placeholder document, read without serialization.
    #[cfg(feature = "external-tree")]
    if document.is_tree_backed() {
        return current_generation_levels(
            document,
            policy,
            budgets,
            request,
            transform_options,
            references,
        )
        .map(|plan| SigningDependencyPlan {
            splice_unread: false,
            ..plan
        });
    }
    // Without the current tree a splice has to be committed anyway, so the caller
    // is told before this parses a document it would discard.
    if request.speculative {
        return Err(SigningDigestError::InvalidStructure(
            "a splice over placeholder analysis needs its own generation".into(),
        ));
    }
    analyze_signing_placeholder_generation(
        document,
        policy,
        budgets,
        request,
        transform_options,
        references,
    )
}

/// The character data every value signing fills holds while digest
/// dependencies are analyzed: valid base64, so references that read the
/// existing or future text cannot take it for a stable input.
const SIGNING_PLACEHOLDER: &str = "AA==";

/// Whether the current generation decides every digest dependency as it
/// stands, with no placeholder text. Transforms that keep or remove whole
/// subtrees, or read only the octets or text of the nodes they are given,
/// cover a `DigestValue` or `SignatureValue` element exactly when they cover
/// its future text; that holds only while filling a value removes nothing but
/// text, so a value holding other nodes needs the placeholder tree, where
/// those nodes are already gone.
fn current_tree_decides(
    document: &XmlDocument,
    target_signature: usize,
    references: &SigningReferenceInputs,
) -> Result<bool, SigningDigestError> {
    let mut all_references = references.signed_info.iter().chain(&references.manifests);
    if !all_references
        .clone()
        .all(|reference| reference.transforms.iter().all(selects_whole_subtrees))
    {
        return Ok(false);
    }
    document.with_view(|view| {
        let signature = find_signing_signature_node(
            view.document(),
            SigningSignatureTarget::Index(target_signature),
        )?;
        let signature_value = find_required_child(signature, "SignatureValue")?;
        Ok(all_references
            .by_ref()
            .filter_map(|reference| view.document().get_node(reference.digest_value_node_id))
            .chain([signature_value])
            .all(|value| value.children().all(|child| child.is_text())))
    })
}

/// The digest dependency levels of `references` on the current generation.
fn current_generation_levels(
    document: &XmlDocument,
    policy: &crate::policy::SigningPolicy,
    budgets: &SigningOperationBudgets,
    request: SigningReferenceRequest<'_, '_>,
    transform_options: TransformOptions<'_>,
    references: &SigningReferenceInputs,
) -> Result<SigningDependencyPlan, SigningDigestError> {
    let analysis_references = references
        .signed_info
        .iter()
        .chain(&references.manifests)
        .cloned()
        .collect::<Vec<_>>();
    document.with_view(|view| {
        let signature = find_signing_signature_node(
            view.document(),
            SigningSignatureTarget::Index(request.target_signature),
        )?;
        reference_dependency_levels(
            view.document(),
            signature,
            &analysis_references,
            request.generated,
            transform_options,
            &budgets.transforms,
            (
                request.uri_resolution(&policy.transforms),
                request.provider,
                Retention {
                    kept: budgets.kept,
                    signed_info: references.signed_info.len(),
                },
            ),
        )
    })
}

#[cfg(test)]
thread_local! {
    static PLACEHOLDER_ANALYSES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Placeholder-generation analyses on this thread since the last call.
#[cfg(test)]
fn take_placeholder_analyses() -> usize {
    PLACEHOLDER_ANALYSES.with(|count| count.replace(0))
}

/// Analyze the `Reference` set on a parse of the document with placeholder text
/// in every value the operation fills.
fn analyze_signing_placeholder_generation(
    document: &XmlDocument,
    policy: &crate::policy::SigningPolicy,
    budgets: &mut SigningOperationBudgets,
    request: SigningReferenceRequest<'_, '_>,
    transform_options: TransformOptions<'_>,
    references: &SigningReferenceInputs,
) -> Result<SigningDependencyPlan, SigningDigestError> {
    #[cfg(test)]
    PLACEHOLDER_ANALYSES.with(|count| count.set(count.get() + 1));
    let signed_info_references = &references.signed_info;
    let manifest_references = &references.manifests;
    let reference_limit = references.maximum;
    let process_manifests = references.process_manifests;
    let placeholder = SIGNING_PLACEHOLDER;
    // SignatureValue is the final mutable value in the signing pipeline. Give
    // it concrete character data during analysis so references that retain the
    // existing or future text cannot be mistaken for stable inputs.
    let analysis_replacements = document.with_view(|view| {
        let signature = find_signing_signature_node(
            view.document(),
            SigningSignatureTarget::Index(request.target_signature),
        )?;
        let signature_value = find_required_child(signature, "SignatureValue")?;
        let mut replacements = signed_info_references
            .iter()
            .chain(manifest_references)
            .map(|reference| {
                (
                    view.node_identity_by_id(reference.digest_value_node_id),
                    placeholder.to_owned(),
                )
            })
            .collect::<Vec<_>>();
        replacements.push((view.node_identity(signature_value), placeholder.to_owned()));
        Ok::<_, SigningDigestError>(replacements)
    })?;
    let analysis_xml = document
        .project_base64_contents(
            &analysis_replacements,
            policy.resources.max_xml_document_bytes,
        )
        .map_err(map_owned_document_digest_mutation_error)?;
    let analysis_doc = parse_signing_document(
        &analysis_xml,
        Some(policy),
        budgets.transforms.xml_parse_work(),
        document.xml_backend(),
    )?;
    let analysis_signature = find_signing_signature_node(
        &analysis_doc,
        SigningSignatureTarget::Index(request.target_signature),
    )?;
    let analysis_signed_info = find_required_child(analysis_signature, "SignedInfo")?;
    let mut analysis_references =
        parse_signing_references_with_budget(analysis_signed_info, &mut budgets.xpath_parse)?;
    if process_manifests {
        analysis_references.extend(parse_signing_manifest_references(
            analysis_signature,
            &mut budgets.xpath_parse,
            reference_limit.saturating_sub(signed_info_references.len()),
            reference_limit,
        )?);
    }
    // A transform here can read node content, not only keep or drop subtrees,
    // so KeyInfo may shape its output even when it does not appear there.
    reference_dependency_levels(
        &analysis_doc,
        analysis_signature,
        &analysis_references,
        &[],
        transform_options,
        &budgets.transforms,
        (
            request.uri_resolution(&policy.transforms),
            request.provider,
            Retention {
                kept: budgets.kept,
                signed_info: signed_info_references.len(),
            },
        ),
    )
    .map(|plan| SigningDependencyPlan {
        splice_unread: false,
        ..plan
    })
}

#[derive(Clone, Copy)]
struct LevelDigestRequest<'a, 'resources> {
    transform_options: TransformOptions<'a>,
    provider: &'a dyn crate::provider::CryptoProvider,
    target_signature: usize,
    uri_resolution: SigningUriResolution<'a, 'resources>,
}

/// The digest dependency analysis proved final for the `Reference` at `index`,
/// taken: every `Reference` is digested at one level.
fn analyzed_digest(
    analyzed: &mut [Option<AnalyzedDigest>],
    index: usize,
) -> Result<Option<AnalyzedDigest>, SigningDigestError> {
    analyzed.get_mut(index).map(Option::take).ok_or_else(|| {
        SigningDigestError::InvalidStructure(
            "compiled signing Reference index is unavailable".into(),
        )
    })
}

/// Reparse the References of a committed intermediate generation and compute
/// the digests of one dependency level against it.
fn reparsed_level_digests(
    view: crate::document::DocumentView<'_>,
    budgets: &mut SigningOperationBudgets,
    (level, analyzed): (&[usize], &mut [Option<AnalyzedDigest>]),
    references: &SigningReferenceInputs,
    request: LevelDigestRequest<'_, '_>,
) -> Result<Vec<(crate::NodeIdentity, String)>, SigningDigestError> {
    let signed_info_references = &references.signed_info;
    let reference_limit = references.maximum;
    let current_doc = view.document();
    let current_signature = find_signing_signature_node(
        current_doc,
        SigningSignatureTarget::Index(request.target_signature),
    )?;
    let current_signed_info = find_required_child(current_signature, "SignedInfo")?;
    let current_signed_info_references =
        parse_signing_references_with_budget(current_signed_info, &mut budgets.xpath_parse)?;
    let current_manifest_references = if references.process_manifests {
        parse_signing_manifest_references(
            current_signature,
            &mut budgets.xpath_parse,
            reference_limit.saturating_sub(signed_info_references.len()),
            reference_limit,
        )?
    } else {
        Vec::new()
    };
    if current_signed_info_references.len() != signed_info_references.len()
        || current_manifest_references.len() != references.manifests.len()
    {
        return Err(SigningDigestError::InvalidStructure(
            "signing Reference set changed while filling digests".into(),
        ));
    }
    let mut destinations = Vec::with_capacity(level.len());
    let mut level_references = Vec::with_capacity(level.len());
    for index in level {
        let reference = if *index < signed_info_references.len() {
            current_signed_info_references.get(*index)
        } else {
            current_manifest_references.get(*index - signed_info_references.len())
        }
        .ok_or_else(|| {
            SigningDigestError::InvalidStructure(
                "signing Reference set changed while filling digests".into(),
            )
        })?;
        destinations.push(view.node_identity_by_id(reference.digest_value_node_id));
        level_references.push((reference.clone(), analyzed_digest(analyzed, *index)?));
    }
    let computed = compute_signing_reference_digests_retaining(
        current_doc,
        current_signature,
        level_references,
        (
            request.transform_options,
            request.provider,
            &budgets.transforms,
        ),
        request.uri_resolution,
        |position| {
            Retention {
                kept: budgets.kept,
                signed_info: signed_info_references.len(),
            }
            .keeps(level[position])
        },
    )?;
    keep_level_digests(
        &mut budgets.stored,
        (level, signed_info_references.len()),
        destinations,
        computed,
    )
}

/// The digests of a level with their `DigestValue` identities, the bytes
/// each covered kept in `stored` when the caller keeps the signing inputs,
/// at the level's positions among the references, `signed_info` of them
/// from `SignedInfo`.
fn keep_level_digests(
    stored: &mut Option<SigningInputs>,
    (level, signed_info): (&[usize], usize),
    destinations: Vec<crate::NodeIdentity>,
    computed: Vec<RetainedDigest>,
) -> Result<Vec<(crate::NodeIdentity, String)>, SigningDigestError> {
    if computed.len() != destinations.len() || level.len() != destinations.len() {
        return Err(SigningDigestError::InvalidStructure(
            "signing Reference set changed while computing digests".into(),
        ));
    }
    Ok(destinations
        .into_iter()
        .zip(computed)
        .zip(level)
        .map(|((target, digest), index)| {
            if let (Some(stored), Some(bytes)) = (stored.as_mut(), digest.pre_digest) {
                stored.keep((*index, signed_info), bytes);
            }
            (target, digest.computed.digest_value)
        })
        .collect())
}

/// Compute the digests of a dependency level from the current generation and
/// return them with their `DigestValue` identities, uncommitted.
fn compute_deferred_reference_digests(
    operation: &mut SigningExecution<'_>,
    node_level: &[OperationNodeId],
    document: &XmlDocument,
    (level, analyzed): (&[usize], &mut [Option<AnalyzedDigest>]),
    references: &SigningReferenceInputs,
    request: LevelDigestRequest<'_, '_>,
) -> Result<Vec<(crate::NodeIdentity, String)>, SigningDigestError> {
    operation.run_document_batch_with_budgets(node_level, document, |document, budgets| {
        document.with_view(|view| {
            let current_doc = view.document();
            let signature = find_signing_signature_node(
                current_doc,
                SigningSignatureTarget::Index(request.target_signature),
            )?;
            let level_references = level
                .iter()
                .map(|index| {
                    references
                        .signed_info
                        .iter()
                        .chain(&references.manifests)
                        .nth(*index)
                        .cloned()
                        .ok_or_else(|| {
                            SigningDigestError::InvalidStructure(
                                "compiled signing Reference index is unavailable".into(),
                            )
                        })
                        .and_then(|reference| Ok((reference, analyzed_digest(analyzed, *index)?)))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let destinations = level_references
                .iter()
                .map(|(reference, _)| view.node_identity_by_id(reference.digest_value_node_id))
                .collect::<Vec<_>>();
            let computed = compute_signing_reference_digests_retaining(
                current_doc,
                signature,
                level_references,
                (
                    request.transform_options,
                    request.provider,
                    &budgets.transforms,
                ),
                request.uri_resolution,
                |position| {
                    Retention {
                        kept: budgets.kept,
                        signed_info: references.signed_info.len(),
                    }
                    .keeps(level[position])
                },
            )?;
            keep_level_digests(
                &mut budgets.stored,
                (level, references.signed_info.len()),
                destinations,
                computed,
            )
        })
    })
}

#[cfg(test)]
fn fill_reference_digest_values_in_dependency_order_with_operation(
    document: &mut XmlDocument,
    transform_options: TransformOptions<'_>,
    operation: &mut SigningExecution<'_>,
    request: SigningReferenceRequest<'_, '_>,
    setup_gate: Option<OperationNodeId>,
    defer_digests: bool,
) -> Result<(SigningPlanNodes, Vec<(crate::NodeIdentity, String)>), SigningDigestError> {
    let analyzed = analyze_signing_references(document, operation, request, transform_options)?;
    fill_analyzed_reference_digest_values(
        document,
        transform_options,
        operation,
        request,
        (setup_gate, defer_digests),
        None,
        analyzed,
    )
}

/// The Reference inputs of the current generation and what they depend on.
type AnalyzedReferences = (SigningReferenceInputs, SigningDependencyPlan);

fn analyze_signing_references(
    document: &XmlDocument,
    operation: &mut SigningExecution<'_>,
    request: SigningReferenceRequest<'_, '_>,
    transform_options: TransformOptions<'_>,
) -> Result<AnalyzedReferences, SigningDigestError> {
    // A shared handle, so the budgets can be borrowed mutably beside it.
    let policy = Arc::clone(operation.policy());
    let references =
        collect_signing_reference_inputs(document, &policy, operation.budgets_mut(), request)?;
    let dependency_plan = analyze_signing_reference_inputs(
        document,
        &policy,
        operation.budgets_mut(),
        request,
        transform_options,
        &references,
    )?;
    Ok((references, dependency_plan))
}

/// Whether every digest comes from the current generation: no `Reference` reads
/// another's digest and every `DigestValue` is empty, so `SignedInfo`
/// canonicalization and the final commit receive them with no generation between.
fn digests_can_defer(
    document: &XmlDocument,
    (references, dependency_plan): &AnalyzedReferences,
) -> bool {
    dependency_plan.levels.len() == 1
        && document.with_view(|view| {
            references
                .signed_info
                .iter()
                .chain(&references.manifests)
                .all(|reference| {
                    view.document()
                        .get_node(reference.digest_value_node_id)
                        .is_some_and(|node| node.children().next().is_none())
                })
        })
}

/// Fills every `Reference` digest level by level; with `line_size`, a value
/// committed at a level is laid out in lines before a later level digests
/// it. Deferred digests return unwrapped and are laid out by the caller.
fn fill_analyzed_reference_digest_values(
    document: &mut XmlDocument,
    transform_options: TransformOptions<'_>,
    operation: &mut SigningExecution<'_>,
    request: SigningReferenceRequest<'_, '_>,
    (setup_gate, defer_digests): (Option<OperationNodeId>, bool),
    line_size: Option<core::num::NonZeroUsize>,
    analyzed: AnalyzedReferences,
) -> Result<(SigningPlanNodes, Vec<(crate::NodeIdentity, String)>), SigningDigestError> {
    let can_defer = defer_digests && digests_can_defer(document, &analyzed);
    let (references, mut dependency_plan) = analyzed;
    // A shared handle, so the budgets can be borrowed mutably beside it.
    let policy = Arc::clone(operation.policy());
    let (node_levels, plan_nodes) =
        compile_signing_operation_plan(operation, &dependency_plan, setup_gate)?;
    let level_request = LevelDigestRequest {
        transform_options,
        provider: request.provider,
        target_signature: request.target_signature,
        uri_resolution: request.uri_resolution(&policy.transforms),
    };
    if can_defer
        && let [level] = dependency_plan.levels.as_slice()
        && let [node_level] = node_levels.as_slice()
    {
        let pending = compute_deferred_reference_digests(
            operation,
            node_level,
            document,
            (level, &mut dependency_plan.digests),
            &references,
            level_request,
        )?;
        return Ok((plan_nodes, pending));
    }
    let mut analyzed = dependency_plan.digests;
    for (level, node_level) in dependency_plan.levels.into_iter().zip(node_levels) {
        operation.run_document_transition_batch_with_budgets(
            &node_level,
            document,
            |document, budgets| {
                let mut replacements = document.with_view(|view| {
                    reparsed_level_digests(
                        view,
                        budgets,
                        (&level, &mut analyzed),
                        &references,
                        level_request,
                    )
                })?;
                if let Some(size) = line_size {
                    for (_, value) in &mut replacements {
                        *value = wrap_base64(value, size);
                    }
                }
                document
                    .replace_base64_contents_with_budget(
                        &replacements,
                        DocumentParseSettings::from_policy(policy.xml, &policy.resources)
                            .with_backend(document.xml_backend()),
                        budgets.transforms.xml_parse_work(),
                    )
                    .map_err(map_owned_document_digest_mutation_error)
            },
        )?;
    }
    Ok((plan_nodes, Vec::new()))
}

#[cfg(test)]
fn fill_reference_digest_values_in_dependency_order(
    document: &mut XmlDocument,
    transform_options: TransformOptions<'_>,
    policy: &crate::policy::SigningPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    budgets: &mut SigningOperationBudgets,
    target_signature: usize,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<(), SigningDigestError> {
    let external_resources = ExternalResourceContext::new(
        None,
        policy.resources.max_external_resource_bytes,
        policy.resources.max_external_resource_total_bytes,
    );
    let binding = (document.identity(), document.generation());
    let mut operation =
        OperationExecutionContext::new(Arc::new(policy.clone()), budgets, Some(binding));
    fill_reference_digest_values_in_dependency_order_with_operation(
        document,
        transform_options,
        &mut operation,
        SigningReferenceRequest {
            target_signature,
            id_attributes,
            external_resources: &external_resources,
            generated: &[],
            streamed: &[],
            speculative: false,
            provider,
        },
        None,
        false,
    )
    .map(|_| ())
}

struct SigningDependencyPlan {
    dependencies: Vec<crate::collections::Set<usize>>,
    levels: Vec<Vec<usize>>,
    /// No `Reference` can observe the target `KeyInfo` or a `Reference` that
    /// gains a generated transform.
    splice_unread: bool,
    /// Per `Reference`, the digest its analysis proved final: its output reads
    /// no value signing fills, so the digest pass would compute the same bytes.
    digests: Vec<Option<AnalyzedDigest>>,
}

/// A digest the dependency analysis proved final.
struct AnalyzedDigest {
    /// The Base64 digest value.
    value: String,
    /// The bytes it covered, when the operation keeps the signing inputs.
    pre_digest: Option<Vec<u8>>,
}

/// Every node whose content signing changes or adds, with the index of what
/// fills it: a `Reference`, `SignatureValue` at `references.len()`, and one past
/// that the target `KeyInfo` and every `Reference` in `generated`.
fn tracked_signing_nodes(
    doc: &Document<'_>,
    signature: Node<'_, '_>,
    references: &[SigningReference],
    generated: &[NodeId],
) -> Result<Vec<(usize, NodeId)>, SigningDigestError> {
    let terminal_signature_value_index = references.len();
    let signature_value = find_required_child(signature, "SignatureValue")?;
    let mut tracked = references
        .iter()
        .enumerate()
        .flat_map(|(index, reference)| {
            std::iter::once((index, reference.digest_value_node_id)).chain(
                doc.get_node(reference.digest_value_node_id)
                    .into_iter()
                    .flat_map(Node::children)
                    .filter(Node::is_text)
                    .map(move |node| (index, node.id())),
            )
        })
        .collect::<Vec<_>>();
    tracked.push((terminal_signature_value_index, signature_value.id()));
    tracked.extend(
        signature_value
            .children()
            .filter(Node::is_text)
            .map(|node| (terminal_signature_value_index, node.id())),
    );
    tracked.extend(
        signature
            .children()
            .filter(|node| node.has_tag_name((XMLDSIG_NS, "KeyInfo")))
            .flat_map(Node::descendants)
            .map(|node| (terminal_signature_value_index + 1, node.id())),
    );
    tracked.extend(
        generated
            .iter()
            .filter_map(|digest_value| doc.get_node(*digest_value))
            .filter_map(Node::parent)
            .flat_map(Node::descendants)
            .map(|node| (terminal_signature_value_index + 1, node.id())),
    );
    Ok(tracked)
}

/// A `Reference` covers the signature value that covers it.
fn signature_value_cycle() -> SigningDigestError {
    SigningDigestError::InvalidStructure(
        "Reference dependency cycle includes the mutable SignatureValue".into(),
    )
}

fn reference_dependency_levels(
    doc: &Document<'_>,
    signature: Node<'_, '_>,
    references: &[SigningReference],
    generated: &[NodeId],
    transform_options: TransformOptions<'_>,
    execution_budget: &TransformExecutionBudget,
    (uri_resolution, provider, retention): (
        SigningUriResolution<'_, '_>,
        &dyn crate::provider::CryptoProvider,
        Retention,
    ),
) -> Result<SigningDependencyPlan, SigningDigestError> {
    let resolver = uri_resolution.bind(doc);
    let terminal_signature_value_index = references.len();
    let key_info_index = terminal_signature_value_index + 1;
    let tracked_mutable_nodes = tracked_signing_nodes(doc, signature, references, generated)?;
    let mut digests = Vec::with_capacity(references.len());
    let mut analyses = references
        .iter()
        .enumerate()
        .map(|(index, reference)| {
            if let Some(digest) = uri_resolution.streamed_digest(signature, index)? {
                digests.push(Some(digest));
                return Ok(crate::collections::Set::default());
            }
            let origin = signing_reference_origin(doc, reference)?;
            let initial_data = resolver.dereference_from_with_budget(
                &reference.uri,
                origin,
                execution_budget.node_set_materialization(),
                execution_budget.xml_base_resolution(),
            )?;
            // A stylesheet reads within the budget the references are read in.
            #[cfg(feature = "xslt")]
            let transform_options =
                transform_options.external_resource_budget(resolver.external_resource_budget());
            let output = execute_transforms_with_dependency_nodes(
                signature,
                initial_data,
                &reference.transforms,
                transform_options,
                execution_budget,
                tracked_mutable_nodes.clone(),
                Some(super::transforms::DigestRequest {
                    provider,
                    algorithm: reference.digest_method,
                    // A final digest is not computed again, so the bytes a
                    // kept signing input needs are retained, and charged,
                    // here alone.
                    retain_pre_digest: retention.keeps(index),
                    retention: super::transforms::RetainedCharge::Uncanonicalized,
                    empty_input: transform_options.empty_digest_decision(),
                }),
            )
            .map_err(map_reference_digest_error)?;
            digests.push(output.digest.map(|digest| AnalyzedDigest {
                value: crate::base64::encode(&digest.digest),
                pre_digest: digest.pre_digest,
            }));
            Ok(output.dependencies)
        })
        .collect::<Result<Vec<_>, SigningDigestError>>()?;
    if analyses
        .iter()
        .any(|dependencies| dependencies.contains(&terminal_signature_value_index))
    {
        return Err(signature_value_cycle());
    }
    // Spliced content orders no digest; only whether a Reference covers it matters.
    let mut splice_unread = true;
    for dependencies in &mut analyses {
        splice_unread &= !dependencies.remove(&key_info_index);
    }
    depend_on_caller_reads(references, &mut analyses);
    let mut remaining_dependencies = analyses.clone();
    let mut completed = vec![false; references.len()];
    let mut levels = Vec::new();
    while completed.iter().any(|done| !done) {
        let ready = remaining_dependencies
            .iter()
            .enumerate()
            .filter_map(|(index, dependencies)| {
                (!completed[index] && dependencies.is_empty()).then_some(index)
            })
            .collect::<Vec<_>>();
        if ready.is_empty() {
            return Err(SigningDigestError::InvalidStructure(
                "Manifest Reference digest dependency cycle".into(),
            ));
        }
        for index in &ready {
            completed[*index] = true;
        }
        for dependency_set in &mut remaining_dependencies {
            dependency_set.retain(|dependency| !completed[*dependency]);
        }
        levels.push(ready);
    }

    // Every mutable DigestValue belongs to the selected Signature;
    // an enveloped transform excludes that complete subtree and therefore
    // removes all such dependencies from its input node-set.
    debug_assert!(references.iter().all(|reference| {
        signature.range().start <= reference.digest_value_range.start
            && signature.range().end >= reference.digest_value_range.end
    }));
    Ok(SigningDependencyPlan {
        dependencies: analyses,
        levels,
        splice_unread,
        digests,
    })
}

/// Orders each Reference whose chain runs a caller's step after the other
/// References: the step reaches the whole document through its element, so
/// it is digested over their final values, as verification reads them.
/// Among caller steps the earlier comes first, as libxmlsec1 runs References
/// in order; its own value, `SignatureValue` and the value of a Reference
/// already waiting for it (a `SignedInfo` Reference over its Manifest) are
/// never final while it is digested, there or here, so those orders stand.
fn depend_on_caller_reads(
    references: &[SigningReference],
    analyses: &mut [crate::collections::Set<usize>],
) {
    let reads_document = |reference: &SigningReference| {
        reference
            .transforms
            .iter()
            .any(|transform| matches!(transform, Transform::Caller(_)))
    };
    for (index, reference) in references.iter().enumerate() {
        if !reads_document(reference) {
            continue;
        }
        for (other, other_reference) in references.iter().enumerate() {
            if other != index
                && (other < index || !reads_document(other_reference))
                && !waits_for(analyses, other, index)
            {
                analyses[index].insert(other);
            }
        }
    }
}

/// Whether `from` already waits, directly or through others, for `target`.
fn waits_for(analyses: &[crate::collections::Set<usize>], from: usize, target: usize) -> bool {
    let mut seen = alloc::vec![false; analyses.len()];
    let mut pending = alloc::vec![from];
    while let Some(current) = pending.pop() {
        if current == target {
            return true;
        }
        if core::mem::replace(&mut seen[current], true) {
            continue;
        }
        pending.extend(
            analyses[current]
                .iter()
                .copied()
                .filter(|&next| next < analyses.len()),
        );
    }
    false
}

/// Whether a failure is a refused resource or work limit of the operation.
fn spends_operation_limit(error: &SigningDigestError) -> bool {
    use crate::policy::PolicyViolation::{ResourceLimit, ResourceLimitExceeded};
    matches!(
        error,
        SigningDigestError::Policy(ResourceLimit { .. } | ResourceLimitExceeded { .. })
            | SigningDigestError::Transform(
                TransformError::Policy(ResourceLimit { .. } | ResourceLimitExceeded { .. })
                    | TransformError::C14n(crate::c14n::C14nError::SharedExecution(_))
            )
            | SigningDigestError::Provider(crate::provider::ProviderError::Resource(_))
    )
}

fn map_reference_digest_error(
    error: super::transforms::ReferenceDigestError,
) -> SigningDigestError {
    match error {
        super::transforms::ReferenceDigestError::Transform(error) => error.into(),
        super::transforms::ReferenceDigestError::Provider(error) => error.into(),
    }
}

fn signing_reference_origin<'doc, 'input>(
    doc: &'doc Document<'input>,
    reference: &SigningReference,
) -> Result<Node<'doc, 'input>, SigningDigestError> {
    doc.get_node(reference.origin_node_id).ok_or_else(|| {
        SigningDigestError::InvalidStructure(
            "signing Reference origin changed while computing digests".into(),
        )
    })
}

fn compile_signing_operation_plan(
    operation: &mut SigningExecution<'_>,
    dependency_plan: &SigningDependencyPlan,
    setup_gate: Option<OperationNodeId>,
) -> Result<(Vec<Vec<OperationNodeId>>, SigningPlanNodes), SigningDigestError> {
    let reference_count = dependency_plan.levels.iter().map(Vec::len).sum::<usize>();
    let mut digest_nodes = vec![None; reference_count];
    for (index, digest_slot) in digest_nodes.iter_mut().enumerate() {
        let digest_node = operation.add_node(
            OperationNodeKind::Digest { index },
            OperationStage::Digest,
            None,
        );
        if let Some(setup_gate) = setup_gate {
            operation
                .add_dependency(digest_node, setup_gate)
                .map_err(|error| map_signing_digest_plan_error(&error))?;
        }
        *digest_slot = Some(digest_node);
    }

    let mut node_levels = Vec::with_capacity(dependency_plan.levels.len());
    for level in &dependency_plan.levels {
        let nodes = level
            .iter()
            .map(|index| {
                digest_nodes
                    .get(*index)
                    .and_then(|node| *node)
                    .ok_or_else(|| {
                        SigningDigestError::InvalidStructure(
                            "compiled signing Reference index is unavailable".into(),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (index, node) in level.iter().zip(&nodes) {
            for dependency_index in &dependency_plan.dependencies[*index] {
                let dependency = digest_nodes
                    .get(*dependency_index)
                    .and_then(|node| *node)
                    .ok_or_else(|| {
                        SigningDigestError::InvalidStructure(
                            "compiled signing dependency index is unavailable".into(),
                        )
                    })?;
                operation
                    .add_dependency(*node, dependency)
                    .map_err(|error| map_signing_digest_plan_error(&error))?;
            }
        }
        node_levels.push(nodes);
    }

    let canonicalization = operation.add_node(
        OperationNodeKind::Canonicalization,
        OperationStage::Canonicalization,
        None,
    );
    for digest in digest_nodes.iter().flatten() {
        operation
            .add_dependency(canonicalization, *digest)
            .map_err(|error| map_signing_digest_plan_error(&error))?;
    }
    let crypto = operation.add_node(OperationNodeKind::Crypto, OperationStage::Crypto, None);
    operation
        .add_dependency(crypto, canonicalization)
        .map_err(|error| map_signing_digest_plan_error(&error))?;
    let evidence = operation.add_node(OperationNodeKind::Evidence, OperationStage::Evidence, None);
    operation
        .add_dependency(evidence, crypto)
        .map_err(|error| map_signing_digest_plan_error(&error))?;
    let mutation = operation.add_node(OperationNodeKind::Mutation, OperationStage::Mutation, None);
    operation
        .add_dependency(mutation, evidence)
        .map_err(|error| map_signing_digest_plan_error(&error))?;
    operation
        .compile()
        .map_err(|error| map_signing_digest_plan_error(&error))?;

    Ok((
        node_levels,
        SigningPlanNodes {
            canonicalization,
            crypto,
            evidence,
            mutation,
        },
    ))
}

fn map_signing_digest_plan_error(error: &OperationPlanError) -> SigningDigestError {
    SigningDigestError::InvalidStructure(error.to_string())
}

// A free function preserves the scoped view's late-bound lifetime.
fn signing_document_root(view: crate::document::DocumentView<'_>) -> crate::NodeIdentity {
    view.root_element()
}

fn validate_signing_references(
    references: &[SigningReference],
    total_references: usize,
    policy: Option<&crate::policy::SigningPolicy>,
    has_external_resources: bool,
) -> Result<(), SigningDigestError> {
    if let Some(policy) = policy
        && total_references > policy.resources.max_references
    {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
            maximum: policy.resources.max_references,
            actual: total_references,
        }
        .into());
    }
    for reference in references {
        super::transforms::validate_relationship_chain(
            &reference.transforms,
            policy.map_or(crate::policy::OpcRelationshipEdition::default(), |policy| {
                policy.transforms.opc_relationship_edition
            }),
        )?;
        if let Some(policy) = policy {
            validate_signing_reference_uri(&reference.uri, policy)?;
            validate_signing_reference_request(&reference.uri, has_external_resources)?;
        }
        if let Some(policy) = policy
            && reference.transforms.len() > policy.resources.max_transforms_per_reference
        {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                maximum: policy.resources.max_transforms_per_reference,
                actual: reference.transforms.len(),
            }
            .into());
        }
        if let Some(policy) = policy {
            policy.check_digest_algorithm(reference.digest_method)?;
        } else if !reference.digest_method.signing_allowed() {
            return Err(SigningDigestError::SigningAlgorithmDisabled {
                uri: reference.digest_method.uri(),
            });
        }
        validate_signing_transform_policy(
            super::uri::dereferences_to_octets(&reference.uri),
            &reference.transforms,
            policy.map_or_else(crate::policy::TransformAdmission::all, |policy| {
                policy.transforms.admission()
            }),
        )?;
    }
    Ok(())
}

/// The signature method, its HMAC output length and the canonicalization URI
/// of a template's `SignedInfo`, once the policy permits the canonicalization.
fn validate_signing_signed_info_methods(
    signature: Node<'_, '_>,
    policy: &crate::policy::SigningPolicy,
) -> Result<(SignatureAlgorithm, Option<usize>, String), SigningError> {
    let signed_info = find_required_child(signature, "SignedInfo")?;
    let canonicalization_method =
        element_children(signed_info)
            .next()
            .ok_or(SigningDigestError::MissingElement {
                element: "CanonicalizationMethod",
            })?;
    verify_ds_element(canonicalization_method, "CanonicalizationMethod")?;
    let algorithm = required_algorithm_attr(canonicalization_method, "CanonicalizationMethod")?;
    if !policy.transforms.admission().admits(algorithm) {
        return Err(crate::policy::PolicyViolation::Algorithm {
            operation: "SignedInfo canonicalization",
            algorithm: algorithm.to_owned(),
        }
        .into());
    }
    let signature_method =
        element_children(signed_info)
            .nth(1)
            .ok_or(SigningDigestError::MissingElement {
                element: "SignatureMethod",
            })?;
    let canonicalization = algorithm.to_owned();
    super::parse::parse_signature_method(signature_method, &policy.resources)
        .map(|(algorithm, hmac, _context)| (algorithm, hmac, canonicalization))
        .map_err(SigningError::from)
}

#[derive(Clone, Copy)]
struct SigningUriResolution<'a, 'resources> {
    id_attributes: &'a [crate::IdAttributeRegistration],
    same_document_id_semantics: crate::policy::SameDocumentIdSemantics,
    external_resource_fragments: crate::policy::ExternalResourceFragments,
    external_resources: &'a ExternalResourceContext<'resources>,
    streamed: &'a [Option<StreamedDigest<'a>>],
}

/// Whether an element of the subtree at `root` has the ID `id`.
fn holds_id(
    root: Node<'_, '_>,
    id: &str,
    registrations: &[crate::IdAttributeRegistration],
) -> bool {
    root.descendants().filter(Node::is_element).any(|element| {
        element.attributes().any(|attribute| {
            attribute.value() == id
                && crate::xml::is_id_attribute(element, attribute, registrations)
        })
    })
}

impl SigningUriResolution<'_, '_> {
    /// The final digest of the `Reference` at `index`, if it covers a part of
    /// a streamed document that `signature` is to join. An ID that `signature`
    /// has as well is ambiguous.
    fn streamed_digest(
        &self,
        signature: Node<'_, '_>,
        index: usize,
    ) -> Result<Option<AnalyzedDigest>, SigningDigestError> {
        let Some((id, digest)) = self.streamed.get(index).copied().flatten() else {
            return Ok(None);
        };
        if let Some(id) = id
            && holds_id(signature, id, self.id_attributes)
        {
            return Err(TransformError::ElementNotFound(id.to_owned()).into());
        }
        Ok(Some(AnalyzedDigest {
            value: crate::base64::encode(&digest),
            pre_digest: None,
        }))
    }

    /// The operation's resolver over `doc`, under these URI decisions.
    fn bind<'doc>(&'doc self, doc: &'doc Document<'doc>) -> super::uri::UriReferenceResolver<'doc> {
        self.external_resources
            .bind(doc, self.id_attributes, self.same_document_id_semantics)
            .with_external_resource_fragments(self.external_resource_fragments)
    }
}

/// Digest each `Reference` of a template.
fn compute_signing_reference_digests(
    doc: &Document<'_>,
    signature: Node<'_, '_>,
    references: Vec<SigningReference>,
    transform_options: TransformOptions<'_>,
    provider: &dyn crate::provider::CryptoProvider,
    execution_budget: &TransformExecutionBudget,
    uri_resolution: SigningUriResolution<'_, '_>,
) -> Result<Vec<ComputedReferenceDigest>, SigningDigestError> {
    compute_signing_reference_digests_retaining(
        doc,
        signature,
        references
            .into_iter()
            .map(|reference| (reference, None))
            .collect(),
        (transform_options, provider, execution_budget),
        uri_resolution,
        |_| false,
    )
    .map(|computed| computed.into_iter().map(|digest| digest.computed).collect())
}

/// A `Reference` digest with the bytes it covered, when they were retained.
struct RetainedDigest {
    computed: ComputedReferenceDigest,
    pre_digest: Option<Vec<u8>>,
}

/// Digest each `Reference`, taking the value its dependency analysis already
/// proved final where there is one, with the bytes each digest covered when
/// `retain` answers so for its position in `references`: the analysis
/// retained them for a value it proved final.
fn compute_signing_reference_digests_retaining(
    doc: &Document<'_>,
    signature: Node<'_, '_>,
    references: Vec<(SigningReference, Option<AnalyzedDigest>)>,
    (transform_options, provider, execution_budget): (
        TransformOptions<'_>,
        &dyn crate::provider::CryptoProvider,
        &TransformExecutionBudget,
    ),
    uri_resolution: SigningUriResolution<'_, '_>,
    retain: impl Fn(usize) -> bool,
) -> Result<Vec<RetainedDigest>, SigningDigestError> {
    let resolver = uri_resolution.bind(doc);
    references
        .into_iter()
        .enumerate()
        .map(|(index, (reference, analyzed))| {
            if let Some(analyzed) = analyzed {
                return Ok(RetainedDigest {
                    computed: ComputedReferenceDigest {
                        index,
                        uri: reference.uri,
                        digest_method: reference.digest_method,
                        digest_value: analyzed.value,
                    },
                    pre_digest: analyzed.pre_digest,
                });
            }
            let origin = signing_reference_origin(doc, &reference)?;
            let initial_data = resolver.dereference_from_with_budget(
                &reference.uri,
                origin,
                execution_budget.node_set_materialization(),
                execution_budget.xml_base_resolution(),
            )?;
            // A stylesheet reads within the budget the references are read in.
            #[cfg(feature = "xslt")]
            let transform_options =
                transform_options.external_resource_budget(resolver.external_resource_budget());
            let digest = super::transforms::digest_reference_transforms_with_budget(
                signature,
                Some(signature),
                initial_data,
                &reference.transforms,
                transform_options,
                execution_budget,
                execution_budget.xml_parse_work(),
                super::transforms::DigestRequest {
                    provider,
                    algorithm: reference.digest_method,
                    retain_pre_digest: retain(index),
                    retention: super::transforms::RetainedCharge::Uncanonicalized,
                    empty_input: transform_options.empty_digest_decision(),
                },
            )
            .map_err(map_reference_digest_error)?;
            let digest_value = crate::base64::encode(&digest.digest);
            Ok(RetainedDigest {
                computed: ComputedReferenceDigest {
                    index,
                    uri: reference.uri,
                    digest_method: reference.digest_method,
                    digest_value,
                },
                pre_digest: digest.pre_digest,
            })
        })
        .collect()
}

/// Compute and fill all signing-template `<DigestValue>` elements.
///
/// This is the signing counterpart to verification reference processing: it
/// dereferences each `<Reference>`, applies transforms, computes the digest,
/// and writes the base64 digest into the matching `<DigestValue>` in document
/// order. Any reference chain that still produces a node-set is first made
/// explicit with Exclusive C14N, as `XMLDSig` 1.1 section 3.1.1 recommends
/// over relying on the implicit conversion.
///
/// # Errors
/// Returns XML/template, URI/transform, algorithm-policy, resource, digest
/// provider or document mutation failures.
pub fn fill_reference_digest_values(xml: &str) -> Result<String, SigningDigestError> {
    let execution_budget = TransformExecutionBudget::default();
    fill_reference_digest_values_with_options(
        xml,
        TransformOptions::default(),
        None,
        crate::provider::default_provider(),
        &execution_budget,
        None,
        &[],
    )
}

fn fill_reference_digest_values_with_options(
    xml: &str,
    transform_options: TransformOptions<'_>,
    policy: Option<&crate::policy::SigningPolicy>,
    provider: &dyn crate::provider::CryptoProvider,
    execution_budget: &TransformExecutionBudget,
    target_signature: Option<usize>,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<String, SigningDigestError> {
    let default_policy = crate::policy::SigningPolicy::default();
    let effective_policy = policy.unwrap_or(&default_policy);
    let (prepared, target_signature) =
        prepare_reference_digest_input(xml, policy, execution_budget, target_signature)?;
    let digest_values = compute_prepared_reference_digest_values_with_options(
        prepared.as_ref(),
        transform_options,
        Some(effective_policy),
        provider,
        execution_budget,
        target_signature,
        id_attributes,
    )?
    .into_iter()
    .map(|digest| digest.digest_value);
    Ok(fill_signed_info_digest_values_at_index_with_budget(
        prepared.as_ref(),
        digest_values,
        target_signature,
        Some(effective_policy),
        Some(execution_budget.xml_parse_work()),
    )?)
}

#[expect(
    clippy::expect_used,
    reason = "pending digests address nodes of the generation being canonicalized"
)]
fn canonicalize_signed_info(
    document: &XmlDocument,
    policy: &crate::policy::SigningPolicy,
    budgets: &mut SigningOperationBudgets,
    target_signature: usize,
    pending_digests: &[(crate::NodeIdentity, String)],
    insertions: &[CanonicalInsertion],
) -> Result<
    (
        SignatureAlgorithm,
        Option<usize>,
        Vec<u8>,
        super::SignatureContext,
    ),
    SigningError,
> {
    document.with_view(|view| {
        let doc = view.document();
        let signature =
            find_signing_signature_node(doc, SigningSignatureTarget::Index(target_signature))
                .map_err(SigningError::Digest)?;
        let signed_info_node =
            find_required_child(signature, "SignedInfo").map_err(SigningError::Digest)?;
        let pending_digests = pending_digests
            .iter()
            .map(|(identity, digest)| {
                let node = view
                    .resolve_node(*identity)
                    .expect("pending digests address the generation being canonicalized");
                (node.id(), digest.as_str())
            })
            .collect::<Vec<_>>();
        let signed_info = parse_signed_info_with_pending_digests(
            signed_info_node,
            &mut budgets.xpath_parse,
            &policy.resources,
            &pending_digests,
        )?;
        if !policy
            .transforms
            .admission()
            .admits(signed_info.c14n_method.uri())
        {
            return Err(crate::policy::PolicyViolation::Algorithm {
                operation: "SignedInfo canonicalization",
                algorithm: signed_info.c14n_method.uri().to_owned(),
            }
            .into());
        }
        let mut canonical_signed_info = Vec::new();
        let canonicalized = if pending_digests.is_empty() && insertions.is_empty() {
            crate::c14n::canonicalize_visible_to_writer_bounded(
                doc,
                Some(&crate::c14n::SubtreeVisibility {
                    apex: signed_info_node,
                }),
                &signed_info.c14n_method,
                budgets.transforms.remaining_c14n_output(),
                budgets.transforms.xml_base_resolution(),
                &mut canonical_signed_info,
                0,
            )
        } else {
            canonicalize_with_pending_digests(
                doc,
                signed_info_node,
                &signed_info.c14n_method,
                budgets,
                &pending_digests,
                insertions,
                &mut canonical_signed_info,
            )
        };
        canonicalized.map_err(|error| {
            if let Some(violation) = map_c14n_resource_policy_violation(
                &error,
                crate::policy::resource_name::CANONICALIZED_BYTES,
                budgets.transforms.c14n_output_limit(),
            ) {
                SigningError::Policy(violation)
            } else {
                SigningError::Canonicalization(error)
            }
        })?;
        Ok((
            signed_info.signature_method,
            signed_info.hmac_output_length_bits,
            canonical_signed_info,
            signed_info.signature_context,
        ))
    })
}

/// The canonicalization signing writes into a `Reference` whose chain ends
/// in a node set: Exclusive C14N, which every major `XMLDSig` implementation
/// verifies and which does not import ancestors' `xml:*` attributes into a
/// subset as Canonical XML 1.0 does (Exclusive XML Canonicalization 1.0
/// section 1.1).
/// <https://www.w3.org/TR/xml-exc-c14n/>
const GENERATED_C14N_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// The mode of [`GENERATED_C14N_URI`], for writers that build the transform
/// rather than its markup.
pub(crate) const GENERATED_C14N_MODE: crate::c14n::C14nMode = crate::c14n::C14nMode::Exclusive1_0;

/// Canonicalize `SignedInfo` as if each pending digest already filled its empty
/// `DigestValue`. C14N writes an empty element as a start tag followed by its
/// end tag and escapes `<` in attribute values, so the first `</` after the
/// element's start is that end tag. Base64 text needs no escaping (C14N 1.0
/// section 5.2), so inserting it there yields the canonical form of the filled
/// element. Digests outside `SignedInfo` are not part of its output.
///
/// A generated transform lies before the `DigestMethod` of its `Reference` or at
/// the end of its `Transforms`, whose end tag is then the last one before that
/// `DigestMethod`. It takes the prefix of an element already in scope there, so
/// neither mode renders a namespace on it (Exclusive C14N section 3), and its
/// `Algorithm` URI needs no escaping.
/// <https://www.w3.org/TR/2001/REC-xml-c14n-20010315#ProcessingModel>
#[expect(
    clippy::expect_used,
    reason = "each tracked canonical element is closed by an end tag, and a tracked node without a digest is a generated transform's DigestMethod after its Transforms"
)]
fn canonicalize_with_pending_digests(
    document: &Document<'_>,
    signed_info: Node<'_, '_>,
    algorithm: &crate::c14n::C14nAlgorithm,
    budgets: &SigningOperationBudgets,
    pending_digests: &[(NodeId, &str)],
    insertions: &[CanonicalInsertion],
    output: &mut Vec<u8>,
) -> Result<(), crate::c14n::C14nError> {
    let digests = pending_digests
        .iter()
        .copied()
        .filter(|(node, _)| signed_info.subtree_contains_id(*node))
        .collect::<HashMap<_, _>>();
    let tracked = digests
        .keys()
        .copied()
        .chain(insertions.iter().map(|insertion| insertion.digest_method))
        .collect::<Vec<_>>();
    let inserted = digests.values().map(|digest| digest.len()).sum::<usize>()
        + insertions
            .iter()
            .map(|insertion| insertion.text.len())
            .sum::<usize>();
    let remaining = budgets.transforms.remaining_c14n_output();
    // Output that cannot hold the inserted digests exceeds the limit in either form.
    let Some(allowance) = remaining.checked_sub(inserted) else {
        return Err(crate::c14n::C14nError::OutputLimitExceeded {
            max_bytes: remaining,
        });
    };
    let mut unfilled = Vec::new();
    let mut positions = crate::c14n::canonicalize_bounded_with_xml_base_budget_and_positions(
        document,
        &crate::c14n::SubtreeVisibility { apex: signed_info },
        algorithm,
        &tracked,
        allowance,
        budgets.transforms.xml_base_resolution(),
        &mut unfilled,
    )?;
    debug_assert_eq!(
        positions.len(),
        tracked.len(),
        "every SignedInfo element is visible to its own canonicalization"
    );
    let mut splices = Vec::with_capacity(positions.len());
    for (node, start) in positions.drain(..) {
        if let Some(digest) = digests.get(&node) {
            let end_tag = unfilled[start..]
                .windows(2)
                .position(|bytes| bytes == b"</")
                .map(|offset| start + offset)
                .expect("a canonical element is closed by an end tag");
            splices.push((end_tag, digest.as_bytes()));
            continue;
        }
        let insertion = insertions
            .iter()
            .find(|insertion| insertion.digest_method == node)
            .expect("every other tracked node is a generated transform's");
        let at = if insertion.appends {
            unfilled[..start]
                .windows(2)
                .rposition(|bytes| bytes == b"</")
                .expect("Transforms closes before its DigestMethod")
        } else {
            start
        };
        splices.push((at, insertion.text.as_bytes()));
    }
    splices.sort_unstable_by_key(|(offset, _)| *offset);
    output.reserve(unfilled.len() + inserted);
    let mut cursor = 0;
    for (offset, text) in splices {
        output.extend_from_slice(&unfilled[cursor..offset]);
        output.extend_from_slice(text);
        cursor = offset;
    }
    output.extend_from_slice(&unfilled[cursor..]);
    Ok(())
}

struct SourceEdit {
    range: Range<usize>,
    replacement: String,
}

fn generation_reference_nodes<'a>(
    signature: Node<'a, 'a>,
    policy: &crate::policy::SigningPolicy,
) -> Result<Vec<Node<'a, 'a>>, SigningDigestError> {
    let signed_info = find_required_child(signature, "SignedInfo")?;
    let mut reference_nodes = element_children(signed_info)
        .filter(|node| node.has_tag_name((XMLDSIG_NS, "Reference")))
        .collect::<Vec<_>>();
    if policy.manifest_processing == crate::policy::ManifestProcessing::Process {
        let reference_limit = policy
            .resources
            .max_references
            .min(MAX_REFERENCES_PER_SIGNATURE);
        for manifest in signature
            .children()
            .filter(|node| node.has_tag_name((XMLDSIG_NS, "Object")))
            .flat_map(|object| {
                object
                    .children()
                    .filter(|node| node.has_tag_name((XMLDSIG_NS, "Manifest")))
            })
        {
            let mut manifest_references = 0usize;
            for child in element_children(manifest) {
                verify_ds_element(child, "Reference")?;
                if reference_nodes.len() == reference_limit {
                    return Err(crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
                        maximum: reference_limit,
                        actual: reference_limit.saturating_add(1),
                    }
                    .into());
                }
                reference_nodes.push(child);
                manifest_references += 1;
            }
            if manifest_references == 0 {
                return Err(SigningDigestError::MissingElement {
                    element: "Reference",
                });
            }
        }
    }
    if reference_nodes.len() > policy.resources.max_references {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
            maximum: policy.resources.max_references,
            actual: reference_nodes.len(),
        }
        .into());
    }

    Ok(reference_nodes)
}

/// Whether `view` was projected from an external tree, whose nodes carry no
/// source ranges.
fn view_is_tree_backed(view: crate::document::DocumentView<'_>) -> bool {
    #[cfg(feature = "external-tree")]
    return view.is_tree_backed();
    #[cfg(not(feature = "external-tree"))]
    {
        let _ = view;
        false
    }
}

fn generated_c14n_edit_for_reference(
    xml: &str,
    reference: Node<'_, '_>,
    structure: &SigningReferenceStructure<'_>,
) -> Result<SourceEdit, SigningDigestError> {
    let edit = if let Some(transforms_node) = structure.transforms_node {
        generated_c14n_edit_for_transforms(xml, transforms_node)?
    } else {
        let prefix = reference.prefix().unwrap_or_default();
        let qualifier = xml_qualifier(prefix);
        SourceEdit {
            range: structure.digest_method_node.range().start
                ..structure.digest_method_node.range().start,
            replacement: format!(
                "<{qualifier}Transforms><{qualifier}Transform Algorithm=\"{GENERATED_C14N_URI}\"/></{qualifier}Transforms>"
            ),
        }
    };
    Ok(edit)
}

fn materialize_generated_c14n_candidate(
    document: &XmlDocument,
    target_signature: usize,
    policy: &crate::policy::SigningPolicy,
    has_external_resources: bool,
) -> Result<Option<String>, SigningDigestError> {
    let generated = generated_c14n_edits(
        document,
        target_signature,
        (policy, &super::transforms::AdmittedCallers::default()),
        has_external_resources,
    )?;
    Ok((!generated.is_empty()).then(|| generated_c14n_candidate(document, generated)))
}

/// The serialization with every generated transform in place.
fn generated_c14n_candidate(document: &XmlDocument, generated: Vec<GeneratedC14n>) -> String {
    let mut candidate = document.as_xml().to_owned();
    let mut edits = generated
        .into_iter()
        .map(|generated| generated.edit)
        .collect::<Vec<_>>();
    edits.sort_unstable_by_key(|edit| core::cmp::Reverse(edit.range.start));
    for edit in edits {
        candidate.replace_range(edit.range, &edit.replacement);
    }
    candidate
}

/// The generated canonicalization each `Reference` still needs, as source
/// edits; `callers` are the operation's caller transforms with their shapes.
fn generated_c14n_edits(
    document: &XmlDocument,
    target_signature: usize,
    (policy, callers): (
        &crate::policy::SigningPolicy,
        &super::transforms::AdmittedCallers,
    ),
    has_external_resources: bool,
) -> Result<Vec<GeneratedC14n>, SigningDigestError> {
    let edits = document.with_view(|view| {
        let signature = find_signing_signature_node(
            view.document(),
            SigningSignatureTarget::Index(target_signature),
        )?;
        let signed_info = find_required_child(signature, "SignedInfo")?;
        let reference_nodes = generation_reference_nodes(signature, policy)?;

        let mut edits = Vec::new();
        for reference_node in reference_nodes {
            let structure = parse_signing_reference_structure(reference_node)?;
            validate_signing_reference_uri(structure.uri, policy)?;
            validate_signing_reference_request(structure.uri, has_external_resources)?;
            let digest_uri = required_algorithm_attr(structure.digest_method_node, "DigestMethod")?;
            let digest_method = DigestAlgorithm::from_uri(digest_uri).ok_or_else(|| {
                SigningDigestError::UnsupportedAlgorithm {
                    uri: digest_uri.to_owned(),
                }
            })?;
            policy.check_digest_algorithm(digest_method)?;

            let initial_binary = super::uri::dereferences_to_octets(structure.uri);
            let transform_uris =
                generation_transform_uris(structure.transforms_node, callers, structure.uri)?;
            if transform_uris.len() > policy.resources.max_transforms_per_reference {
                return Err(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                    maximum: policy.resources.max_transforms_per_reference,
                    actual: transform_uris.len(),
                }
                .into());
            }
            let admission = policy.transforms.admission();
            if let Some(disallowed) = transform_uris
                .iter()
                .find(|step| !admission.admits(step.algorithm))
            {
                return Err(crate::policy::PolicyViolation::Algorithm {
                    operation: "signing transform",
                    algorithm: disallowed.algorithm.to_owned(),
                }
                .into());
            }
            // An implicit conversion leaves a node set to Canonical XML 1.0,
            // which digesting applies (XMLDSig 1.1 section 4.4.3.2).
            if generation_chain_produces_binary(initial_binary, &transform_uris)
                || policy.transforms.generated_canonicalization
                    == crate::policy::GeneratedCanonicalization::Implicit
            {
                continue;
            }
            if transform_uris.len() >= policy.resources.max_transforms_per_reference {
                return Err(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                    maximum: policy.resources.max_transforms_per_reference,
                    actual: transform_uris.len().saturating_add(1),
                }
                .into());
            }
            if !admission.admits(GENERATED_C14N_URI) {
                return Err(crate::policy::PolicyViolation::Algorithm {
                    operation: "signing transform",
                    algorithm: GENERATED_C14N_URI.to_owned(),
                }
                .into());
            }

            // A tree-backed document has no source to splice: its commit
            // inserts the generated canonical form as a node edit instead.
            let edit = if view_is_tree_backed(view) {
                SourceEdit {
                    range: 0..0,
                    replacement: String::new(),
                }
            } else {
                generated_c14n_edit_for_reference(view.xml(), reference_node, &structure)?
            };
            edits.push(generated_c14n(
                signed_info,
                reference_node,
                &structure,
                edit,
            ));
        }
        Ok::<_, SigningDigestError>(edits)
    })?;
    if edits.is_empty() {
        return Ok(edits);
    }

    policy
        .resources
        .validate_xml_document_len(projected_generated_len(document, &edits)?)
        .map_err(SigningDigestError::Policy)?;
    Ok(edits)
}

/// The document's content length once every generated transform joins it.
fn projected_generated_len(
    document: &XmlDocument,
    edits: &[GeneratedC14n],
) -> Result<usize, SigningDigestError> {
    edits
        .iter()
        .try_fold(document.content_len(), |total, generated| {
            let edit = &generated.edit;
            // A tree's node edit inserts the canonical form, which no
            // source range stands for.
            let inserted = if edit.replacement.is_empty() {
                generated.canonical.len()
            } else {
                edit.replacement.len()
            };
            total
                .checked_sub(edit.range.len())
                .and_then(|value| value.checked_add(inserted))
                .ok_or_else(|| {
                    SigningDigestError::InvalidStructure("document length overflow".into())
                })
        })
}

/// How `edit` joins `reference`, and its canonical form.
fn generated_c14n(
    signed_info: Node<'_, '_>,
    reference: Node<'_, '_>,
    structure: &SigningReferenceStructure<'_>,
    edit: SourceEdit,
) -> GeneratedC14n {
    let owner = structure.transforms_node.unwrap_or(reference);
    let qualifier = xml_qualifier(owner.prefix().unwrap_or_default());
    let transform =
        format!("<{qualifier}Transform Algorithm=\"{GENERATED_C14N_URI}\"></{qualifier}Transform>");
    let appends = structure.transforms_node.is_some();
    let canonical_in_place = structure.transforms_node.is_none_or(|transforms| {
        core::iter::successors(transforms.next_sibling(), |node| node.next_sibling())
            .take_while(|node| node.id() != structure.digest_method_node.id())
            .all(|node| node.is_text())
    });
    GeneratedC14n {
        digest_value: structure.digest_value_node.id(),
        digest_method: structure.digest_method_node.id(),
        #[cfg(feature = "external-tree")]
        transforms: structure.transforms_node.map(Node::id),
        appends,
        canonical_in_place,
        in_signed_info: signed_info.subtree_contains_id(reference.id()),
        // Depth counts elements alone, as the parser's document metrics do.
        depth: reference.ancestors().filter(Node::is_element).count() + 2,
        edit,
        canonical: if appends {
            transform
        } else {
            format!("<{qualifier}Transforms>{transform}</{qualifier}Transforms>")
        },
    }
}

fn generated_c14n_edit_for_transforms(
    xml: &str,
    transforms_node: Node<'_, '_>,
) -> Result<SourceEdit, SigningDigestError> {
    let range = transforms_node.range();
    let source = xml.get(range.clone()).ok_or_else(|| {
        SigningDigestError::InvalidStructure("Transforms source range is unavailable".into())
    })?;
    let prefix = transforms_node.prefix().unwrap_or_default();
    let qualifier = xml_qualifier(prefix);
    let transform = format!("<{qualifier}Transform Algorithm=\"{GENERATED_C14N_URI}\"/>");
    if source.trim_end().ends_with("/>") {
        let trimmed = source.trim_end();
        let opening = trimmed.strip_suffix("/>").ok_or_else(|| {
            SigningDigestError::InvalidStructure(
                "self-closing Transforms source is unavailable".into(),
            )
        })?;
        let trailing = &source[trimmed.len()..];
        return Ok(SourceEdit {
            range,
            replacement: format!("{opening}>{transform}</{qualifier}Transforms>{trailing}"),
        });
    }
    let closing = source.rfind("</").ok_or_else(|| {
        SigningDigestError::InvalidStructure("Transforms closing tag is unavailable".into())
    })?;
    let offset = range.start + closing;
    Ok(SourceEdit {
        range: offset..offset,
        replacement: transform,
    })
}

/// One `Transform` of a template as generation reads it: its algorithm, and
/// the shape of the caller's transform of its element when the core does not
/// implement the algorithm.
#[derive(Clone, Copy)]
struct GenerationStep<'a> {
    algorithm: &'a str,
    caller: Option<super::caller::CallerTransformShape>,
}

/// The steps of a template's chain over what the `Reference` `uri` gives,
/// each caller step with the shape the chain parser gives it there.
fn generation_transform_uris<'a>(
    transforms_node: Option<Node<'a, 'a>>,
    callers: &super::transforms::AdmittedCallers,
    uri: &str,
) -> Result<Vec<GenerationStep<'a>>, SigningDigestError> {
    let Some(transforms_node) = transforms_node else {
        return Ok(Vec::new());
    };
    let mut kinds = super::transforms::ChainKinds::for_reference(
        Some(uri),
        super::transforms::names_caller_nodes(transforms_node.document().root()),
    );
    let mut algorithms = Vec::new();
    for child in element_children(transforms_node) {
        if algorithms.len() == MAX_TRANSFORMS_PER_REFERENCE {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                maximum: MAX_TRANSFORMS_PER_REFERENCE,
                actual: MAX_TRANSFORMS_PER_REFERENCE.saturating_add(1),
            }
            .into());
        }
        if !child.has_tag_name((XMLDSIG_NS, "Transform")) {
            return Err(TransformError::UnsupportedTransform(
                "unexpected child element of <ds:Transforms>; only <ds:Transform> is allowed"
                    .into(),
            )
            .into());
        }
        let algorithm = child.attribute("Algorithm").ok_or_else(|| {
            TransformError::UnsupportedTransform(
                "missing Algorithm attribute on <Transform>".into(),
            )
        })?;
        // A built-in algorithm keeps its own transform whatever the caller
        // lists; any other is the caller's transform of this element, with
        // the shape the chain parser gives it.
        let caller =
            if builtin_generation_transform(algorithm) {
                None
            } else {
                Some(kinds.resolve(
                    callers.shape(algorithm, child).ok_or_else(|| {
                        TransformError::UnsupportedTransform(algorithm.to_owned())
                    })?,
                ))
            };
        let step = GenerationStep { algorithm, caller };
        kinds.advance(
            generation_chain_produces_binary(kinds.binary(), core::slice::from_ref(&step)),
            caller.is_some_and(|shape| shape.output == super::caller::CallerDataKind::NodeSet),
        );
        algorithms.push(step);
    }
    Ok(algorithms)
}

fn generation_chain_produces_binary(initial_binary: bool, steps: &[GenerationStep<'_>]) -> bool {
    steps
        .last()
        .map_or(initial_binary, |step| match step.caller {
            Some(shape) => shape.output == super::caller::CallerDataKind::Octets,
            None => builtin_produces_binary(step.algorithm),
        })
}

/// Whether the core implements `algorithm` as a reference transform it
/// signs with.
fn builtin_generation_transform(algorithm: &str) -> bool {
    algorithm == ENVELOPED_SIGNATURE_URI
        || algorithm == BASE64_TRANSFORM_URI
        || algorithm == XPATH_TRANSFORM_URI
        || algorithm == XPATH_FILTER2_TRANSFORM_URI
        || algorithm == super::RELATIONSHIP_TRANSFORM_URI
        || (cfg!(feature = "xslt") && algorithm == super::XSLT_TRANSFORM_URI)
        || crate::c14n::C14nAlgorithm::from_uri(algorithm).is_some()
}

fn builtin_produces_binary(algorithm: &str) -> bool {
    algorithm == BASE64_TRANSFORM_URI
        || algorithm == super::RELATIONSHIP_TRANSFORM_URI
        || (cfg!(feature = "xslt") && algorithm == super::XSLT_TRANSFORM_URI)
        || crate::c14n::C14nAlgorithm::from_uri(algorithm).is_some()
}

#[cfg(test)]
mod generation_output_tests;

#[cfg(test)]
mod deferred_commit_tests;

#[cfg(test)]
mod generated_c14n_tests;

#[cfg(test)]
mod single_execution_tests;

fn xml_qualifier(prefix: &str) -> String {
    if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}:")
    }
}

fn parse_signing_document<'a>(
    xml: &'a str,
    policy: Option<&crate::policy::SigningPolicy>,
    budget: &XmlParseWorkBudget,
    backend: crate::XmlBackend,
) -> Result<Document<'a>, SigningDigestError> {
    let settings = policy
        .map(|policy| DocumentParseSettings::from_policy(policy.xml, &policy.resources))
        .unwrap_or_default()
        .with_backend(backend);
    super::mutation::parse_with_options_and_budget(xml, settings, Some(budget)).map_err(|error| {
        match error.into_policy_violation(settings) {
            Ok(error) => SigningDigestError::Policy(error),
            Err(XmlDocumentError::Parse(error)) => SigningDigestError::XmlParse(error),
            Err(error) => SigningDigestError::Document(error),
        }
    })
}

fn parse_private_key_pem(private_key_pem: &str) -> Result<Zeroizing<Vec<u8>>, SigningKeyError> {
    let pem = super::signature::PemBlock::decode(private_key_pem)
        .ok_or(SigningKeyError::InvalidKeyPem)?;
    if pem.label != "PRIVATE KEY" {
        return Err(SigningKeyError::InvalidKeyFormat { label: pem.label });
    }
    Ok(pem.contents)
}

#[derive(Clone, Copy)]
enum SigningSignatureTarget {
    First,
    Last,
    Index(usize),
}

fn find_signing_signature_node<'a>(
    doc: &'a Document<'a>,
    target: SigningSignatureTarget,
) -> Result<Node<'a, 'a>, SigningDigestError> {
    let mut signatures = doc.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "Signature"
            && node.tag_name().namespace() == Some(XMLDSIG_NS)
    });
    match target {
        SigningSignatureTarget::First => signatures.next(),
        SigningSignatureTarget::Last => signatures.next_back(),
        SigningSignatureTarget::Index(index) => signatures.nth(index),
    }
    .ok_or(SigningDigestError::MissingElement {
        element: "Signature",
    })
}

/// `encoded` Base64 text in lines of `size` characters separated by line
/// feeds, without a final one: RFC 2045 section 6.8 lets an encoder break
/// lines, and the decoder ignores the breaks (`XMLDSig` 1.1 section 6.2).
#[expect(
    clippy::expect_used,
    reason = "Base64 text is ASCII, so every chunk is UTF-8"
)]
fn wrap_base64(encoded: &str, size: core::num::NonZeroUsize) -> String {
    let size = size.get();
    // Base64 text is ASCII, so every byte is one character; one line feed
    // per line bounds the separators.
    let mut wrapped = String::with_capacity(encoded.len() + encoded.len().div_ceil(size));
    for (index, line) in encoded.as_bytes().chunks(size).enumerate() {
        if index > 0 {
            wrapped.push('\n');
        }
        wrapped.push_str(core::str::from_utf8(line).expect("Base64 text is ASCII"));
    }
    wrapped
}

fn signing_signature_index(
    view: crate::document::DocumentView<'_>,
    start_node_id: Option<&str>,
    id_attributes: &[crate::IdAttributeRegistration],
    selection: SignatureTemplateSelection,
) -> Result<usize, SigningDigestError> {
    let doc = view.document();
    let target = match selection {
        SignatureTemplateSelection::FirstDescendant => SigningSignatureTarget::First,
        SignatureTemplateSelection::LastDescendant => SigningSignatureTarget::Last,
        SignatureTemplateSelection::Exact(identity) => {
            let node = view
                .resolve_node(identity)
                .map_err(|error| SigningDigestError::InvalidStructure(error.to_string()))?;
            if !node.has_tag_name((XMLDSIG_NS, "Signature")) {
                return Err(SigningDigestError::InvalidStructure(
                    "the selected node is not a Signature element".to_owned(),
                ));
            }
            return signature_index(doc, node);
        }
    };
    let selected = if let Some(id) = start_node_id {
        let start = signing_start_node(doc, id, id_attributes)?;
        let mut signatures = start
            .descendants()
            .filter(|node| node.has_tag_name((XMLDSIG_NS, "Signature")));
        match target {
            SigningSignatureTarget::First => signatures.next(),
            SigningSignatureTarget::Last => signatures.next_back(),
            SigningSignatureTarget::Index(_) => unreachable!("public selection is not indexed"),
        }
        .ok_or_else(|| {
            SigningDigestError::InvalidStructure(format!(
                "selected node subtree has no Signature: {id}"
            ))
        })?
    } else {
        find_signing_signature_node(doc, target)?
    };
    signature_index(doc, selected)
}

fn signing_start_node<'a>(
    doc: &'a Document<'a>,
    id: &str,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<Node<'a, 'a>, SigningDigestError> {
    UriReferenceResolver::with_id_registrations(doc, id_attributes)
        .node_for_id(id)
        .ok_or_else(|| unavailable_start_node(id))
}

fn unavailable_start_node(id: &str) -> SigningDigestError {
    SigningDigestError::InvalidStructure(format!("selected node ID is missing or ambiguous: {id}"))
}

fn signature_index(
    doc: &Document<'_>,
    selected: Node<'_, '_>,
) -> Result<usize, SigningDigestError> {
    doc.descendants()
        .filter(|node| node.has_tag_name((XMLDSIG_NS, "Signature")))
        .position(|node| node == selected)
        .ok_or(SigningDigestError::MissingElement {
            element: "Signature",
        })
}

fn parse_signing_references(
    signed_info: Node<'_, '_>,
) -> Result<Vec<SigningReference>, SigningDigestError> {
    parse_signing_references_with_budget(signed_info, &mut XPathSignatureParseBudget::default())
}

fn parse_signing_references_with_budget(
    signed_info: Node<'_, '_>,
    xpath_budget: &mut XPathSignatureParseBudget,
) -> Result<Vec<SigningReference>, SigningDigestError> {
    verify_ds_element(signed_info, "SignedInfo")?;
    let mut children = element_children(signed_info);

    let c14n_node = children.next().ok_or(SigningDigestError::MissingElement {
        element: "CanonicalizationMethod",
    })?;
    verify_ds_element(c14n_node, "CanonicalizationMethod")?;
    required_algorithm_attr(c14n_node, "CanonicalizationMethod")?;

    let signature_method_node = children.next().ok_or(SigningDigestError::MissingElement {
        element: "SignatureMethod",
    })?;
    verify_ds_element(signature_method_node, "SignatureMethod")?;
    required_algorithm_attr(signature_method_node, "SignatureMethod")?;

    let mut references = Vec::new();
    for child in children {
        verify_ds_element(child, "Reference")?;
        if references.len() == MAX_REFERENCES_PER_SIGNATURE {
            return Err(SigningDigestError::InvalidStructure(format!(
                "SignedInfo contains more than {MAX_REFERENCES_PER_SIGNATURE} Reference elements"
            )));
        }
        references.push(parse_signing_reference(child, xpath_budget)?);
    }
    if references.is_empty() {
        return Err(SigningDigestError::MissingElement {
            element: "Reference",
        });
    }
    Ok(references)
}

fn parse_signing_manifest_references(
    signature: Node<'_, '_>,
    xpath_budget: &mut XPathSignatureParseBudget,
    mut remaining_capacity: usize,
    maximum_references: usize,
) -> Result<Vec<SigningReference>, SigningDigestError> {
    let mut references = Vec::new();
    for manifest in signature
        .children()
        .filter(|node| node.has_tag_name((XMLDSIG_NS, "Object")))
        .flat_map(|object| {
            object
                .children()
                .filter(|node| node.has_tag_name((XMLDSIG_NS, "Manifest")))
        })
    {
        let mut manifest_references = 0usize;
        for child in element_children(manifest) {
            verify_ds_element(child, "Reference")?;
            if remaining_capacity == 0 {
                return Err(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
                    maximum: maximum_references,
                    actual: maximum_references.saturating_add(1),
                }
                .into());
            }
            remaining_capacity -= 1;
            references.push(parse_signing_reference(child, xpath_budget)?);
            manifest_references += 1;
        }
        if manifest_references == 0 {
            return Err(SigningDigestError::MissingElement {
                element: "Reference",
            });
        }
    }
    Ok(references)
}

fn parse_signing_reference(
    reference_node: Node<'_, '_>,
    xpath_budget: &mut XPathSignatureParseBudget,
) -> Result<SigningReference, SigningDigestError> {
    let structure = parse_signing_reference_structure(reference_node)?;
    let transforms = structure.transforms_node.map_or_else(
        || Ok(Vec::new()),
        |node| parse_transforms_with_budget(node, xpath_budget),
    )?;
    let digest_uri = required_algorithm_attr(structure.digest_method_node, "DigestMethod")?;
    let digest_method = DigestAlgorithm::from_uri(digest_uri).ok_or_else(|| {
        SigningDigestError::UnsupportedAlgorithm {
            uri: digest_uri.to_string(),
        }
    })?;

    Ok(SigningReference {
        uri: structure.uri.to_owned(),
        origin_node_id: reference_node.id(),
        transforms,
        digest_method,
        digest_value_range: structure.digest_value_node.range(),
        digest_value_node_id: structure.digest_value_node.id(),
    })
}

struct SigningReferenceStructure<'a> {
    uri: &'a str,
    transforms_node: Option<Node<'a, 'a>>,
    digest_method_node: Node<'a, 'a>,
    digest_value_node: Node<'a, 'a>,
}

fn parse_signing_reference_structure<'a>(
    reference_node: Node<'a, 'a>,
) -> Result<SigningReferenceStructure<'a>, SigningDigestError> {
    let uri = reference_node.attribute("URI").ok_or_else(|| {
        SigningDigestError::InvalidStructure("signing Reference must include URI attribute".into())
    })?;
    let mut children = element_children(reference_node);
    let first = children.next().ok_or(SigningDigestError::MissingElement {
        element: "DigestMethod",
    })?;
    let (transforms_node, digest_method_node) = if first.has_tag_name((XMLDSIG_NS, "Transforms")) {
        (
            Some(first),
            children.next().ok_or(SigningDigestError::MissingElement {
                element: "DigestMethod",
            })?,
        )
    } else {
        (None, first)
    };
    verify_ds_element(digest_method_node, "DigestMethod")?;
    let digest_value_node = children.next().ok_or(SigningDigestError::MissingElement {
        element: "DigestValue",
    })?;
    verify_ds_element(digest_value_node, "DigestValue")?;
    if let Some(unexpected) = children.next() {
        return Err(SigningDigestError::InvalidStructure(format!(
            "unexpected element <{}> after <DigestValue> in <Reference>",
            unexpected.tag_name().name()
        )));
    }
    Ok(SigningReferenceStructure {
        uri,
        transforms_node,
        digest_method_node,
        digest_value_node,
    })
}

fn find_required_child<'a>(
    parent: Node<'a, 'a>,
    child_name: &'static str,
) -> Result<Node<'a, 'a>, SigningDigestError> {
    parent
        .children()
        .find(|node| {
            node.is_element()
                && node.tag_name().name() == child_name
                && node.tag_name().namespace() == Some(XMLDSIG_NS)
        })
        .ok_or(SigningDigestError::MissingElement {
            element: child_name,
        })
}

fn element_children<'a>(node: Node<'a, 'a>) -> impl Iterator<Item = Node<'a, 'a>> {
    node.children().filter(Node::is_element)
}

fn verify_ds_element(
    node: Node<'_, '_>,
    expected_name: &'static str,
) -> Result<(), SigningDigestError> {
    if !node.is_element() {
        return Err(SigningDigestError::InvalidStructure(format!(
            "expected element <{expected_name}>, got non-element node"
        )));
    }
    let tag = node.tag_name();
    if tag.name() != expected_name || tag.namespace() != Some(XMLDSIG_NS) {
        return Err(SigningDigestError::InvalidStructure(format!(
            "expected <ds:{expected_name}>, got <{}>",
            tag.name()
        )));
    }
    Ok(())
}

fn required_algorithm_attr<'a>(
    node: Node<'a, 'a>,
    element_name: &'static str,
) -> Result<&'a str, SigningDigestError> {
    node.attribute("Algorithm").ok_or_else(|| {
        SigningDigestError::InvalidStructure(format!(
            "missing Algorithm attribute on <{element_name}>"
        ))
    })
}

#[cfg(test)]
mod error_conversion_tests;
