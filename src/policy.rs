//! Immutable security policy snapshots shared by XML Security operations.
//!
//! Policy contains trusted, reusable decisions. Caller-owned keys, selected
//! document targets, tenant identity, and external resource bytes remain in
//! operation request contexts and are deliberately not stored here.

use alloc::{
    borrow::ToOwned,
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};

#[cfg(feature = "xmldsig")]
use crate::xmldsig::{DigestAlgorithm, SignatureAlgorithm, UriTypeSet, XPathHereSemantics};
#[cfg(feature = "xmlenc")]
use crate::xmlenc::{
    DataEncryptionAlgorithm, KeyTransportAlgorithm, KeyWrapAlgorithm, OaepDigestAlgorithm,
};

#[cfg(feature = "xmldsig")]
pub(crate) mod clock;
#[cfg(feature = "xmldsig")]
pub use clock::Instant;
#[cfg(all(feature = "xmldsig", any(feature = "std", test)))]
pub use clock::instant_from_system_time;

#[cfg(feature = "xmldsig")]
mod key_establishment;
#[cfg(feature = "xmldsig")]
pub use key_establishment::{
    KemContentAuthentication, KemSignatureTrust, KeyAgreementAlgorithm, KeyDerivationAlgorithm,
    KeyEstablishmentPolicy,
};

#[cfg(feature = "xmldsig")]
mod key_sources;
#[cfg(feature = "xmldsig")]
pub use key_sources::{KeySourceKind, KeySourcePolicy};

mod identity;
pub use identity::PolicyIdentity;

#[cfg(feature = "xmldsig")]
mod audit;
#[cfg(feature = "xmldsig")]
pub use audit::{
    AlgorithmRole, Audited, PolicyAudit, PolicyDecision, UNRECOGNIZED_ALGORITHM, UriRole,
};

#[cfg(feature = "xmldsig")]
mod profiles;
#[cfg(feature = "xmldsig")]
pub use profiles::{
    CompiledPolicies, Denials, LibxmlsecContextLimits, PolicyCompileContext, PolicyCompiler,
    PolicyProfile, PolicySet, PolicyValidity, SignatureConstraints,
};

/// Permission for the unbounded parameterized RSA-PSS family.
/// Exact permissions continue to use the signature algorithm allowlist.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RsaPssPermission {
    /// No additional family grant; existing allowlists and secure defaults apply.
    #[default]
    ExactOnly,
    /// Permit supported parameterized tuples using non-legacy hashes only.
    SecureSupported,
    /// Also permit SHA-1 as the message or MGF1 digest, never a digest that
    /// needs its own explicit permission (MD5, RIPEMD-160).
    Sha1Supported,
    /// Permit every supported tuple; capability and key restrictions still apply.
    AllSupported,
}

#[cfg(feature = "xmldsig")]
impl RsaPssPermission {
    fn permits(self, algorithm: SignatureAlgorithm) -> bool {
        // The family is the parameterized RFC 9231 RSA-PSS method only.
        let SignatureAlgorithm::RsaPss(parameters) = algorithm else {
            return false;
        };
        // A digest that needs its own permission (MD5, RIPEMD-160, GOST,
        // DSTU) is outside every graded grant, so each grant contains the
        // one below it and composition keeps the narrower.
        let explicit = [parameters.digest, parameters.mgf_digest]
            .into_iter()
            .any(DigestAlgorithm::requires_explicit_permission);
        match self {
            Self::ExactOnly => false,
            Self::SecureSupported => !explicit && algorithm.signing_allowed(),
            Self::Sha1Supported => !explicit,
            Self::AllSupported => true,
        }
    }
}

/// Canonical diagnostics for limits represented by [`ResourcePolicy`].
///
/// Validation and every enforcement point use the same names so callers can
/// match typed policy violations without operation-specific string drift.
pub(crate) mod resource_name {
    pub const XML_NODES: &str = "XML nodes";
    pub const XML_DEPTH: &str = "XML element depth";
    pub const XML_NAMESPACE_BINDINGS: &str = "XML namespace bindings";
    pub const SIGNATURE_REFERENCES: &str = "signature references";
    pub const ENCRYPTION_REFERENCES: &str = "encryption key references";
    pub const VERIFICATION_SIGNATURES: &str = "verification signatures";
    pub const REFERENCE_TRANSFORMS: &str = "reference transforms";
    pub const XML_BASE_COMPONENTS: &str = "XML Base components";
    pub const XML_BASE_RESOLUTION_BYTES: &str = "XML Base resolution bytes";
    pub const CANONICALIZED_BYTES: &str = "canonicalized bytes";
    pub const EXTERNAL_RESOURCE_BYTES: &str = "external resource bytes";
    pub const AGGREGATE_EXTERNAL_RESOURCE_BYTES: &str = "aggregate external resource bytes";
    pub const DETACHED_PAYLOAD_BYTES: &str = "streamed detached payload bytes";
    pub const AGGREGATE_DETACHED_PAYLOAD_BYTES: &str = "aggregate streamed detached payload bytes";
    pub const ENCRYPTION_PLAINTEXT_BYTES: &str = "encryption plaintext bytes";
    #[cfg(feature = "xmlenc")]
    pub const AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES: &str =
        "aggregate encryption CipherValue bytes";
    pub const XML_DOCUMENT: &str = "XML document";
    pub const XML_PARSE_WORK_BYTES: &str = "cumulative XML parse-work bytes";
    pub const STREAMED_DOCUMENT_BYTES: &str = "streamed document bytes";
    pub const STREAMING_WORK_BYTES: &str = "cumulative streaming work bytes";
    pub const STREAMED_MARKUP_BYTES: &str = "streamed markup construct bytes";
    pub const STREAMED_PREFIX_BYTES: &str = "retained streamed document prefix bytes";
    pub const STREAMED_ELEMENT_BYTES: &str = "retained streamed security element bytes";
    pub const DECRYPTION_STORAGE_BYTES: &str = "decryption storage bytes";
    pub const ENCRYPTION_RECIPIENTS: &str = "encryption recipients";
    pub const ENCRYPTION_METADATA_BYTES: &str = "encryption metadata bytes";
    pub const KEY_CANDIDATES: &str = "key candidates";
    pub const KEY_IMPORT_KDF_WORK: &str = "key import KDF work";
    pub const KEY_IMPORT_KDF_MEMORY: &str = "key import KDF memory bytes";
    pub const X509_WORK: &str = "X.509 work";
    pub const X509_WORKSPACE_BYTES: &str = "X.509 workspace bytes";
    #[cfg(feature = "xmldsig")]
    pub const KEY_ESTABLISHMENT_HASH_BLOCKS: &str = "key establishment hash blocks";
    #[cfg(feature = "xmldsig")]
    pub const KEY_ESTABLISHMENT_OWNED_BYTES: &str = "key establishment owned bytes";
    #[cfg(feature = "xmldsig")]
    pub const DH_MODULUS_BITS: &str = "DH modulus bits";
    #[cfg(feature = "xmldsig")]
    pub const DH_SUBGROUP_BITS: &str = "DH subgroup bits";
    #[cfg(feature = "xmldsig")]
    pub const KEY_ESTABLISHMENT_MODULAR_WORK: &str = "key establishment modular work";
    pub const KEY_INFO_REFERENCE_DEPTH: &str = "KeyInfoReference depth";
    pub const KEY_INFO_CHILDREN: &str = "KeyInfo children";
    pub const X509_DATA_CHILDREN: &str = "X509Data children";
    pub const BASE64_TRANSFORM_INPUT_BYTES: &str = "Base64 transform input bytes";
    pub const BASE64_TRANSFORM_OUTPUT_BYTES: &str = "Base64 transform output bytes";
    pub const BIG_INTEGER_BYTES: &str = "big integer bytes";
    pub const BIG_INTEGER_TEXT_BYTES: &str = "big integer text bytes";
    pub const XPATH_EXPRESSIONS: &str = "XPath expressions";
    pub const XPATH_EXPRESSION_BYTES: &str = "XPath expression bytes";
    pub const XPATH_EXPRESSION_COMPLEXITY: &str = "XPath expression complexity";
    pub const XPATH_CONTEXT_EVALUATIONS: &str = "XPath context evaluations";
    pub const XPATH_EVALUATION_WORK: &str = "XPath evaluation work";
    pub const XPATH_MIRROR_STRING_BYTES: &str = "XPath mirror string bytes";
    pub const XPATH_STRING_WORK_BYTES: &str = "XPath string-processing work bytes";
    pub const XPATH_NAMESPACE_BINDINGS: &str = "XPath namespace bindings";
    pub const XPATH_NAMESPACE_BYTES: &str = "XPath namespace bytes";
    pub const XPATH_FILTERS: &str = "XPath filters";
    pub const NODE_SET_FILTER_WORK: &str = "node-set filter work";
    pub const OPC_WORKSPACE_BYTES: &str = "OPC workspace bytes";
    pub const OPC_PARAMETER_BYTES: &str = "OPC parameter bytes";
    pub const RELATIONSHIP_SOURCE_IDS: &str = "relationship SourceId selectors";
    /// Element depth walked by a relationship transform.
    pub const RELATIONSHIP_DEPTH: &str = "relationship transform depth";
    pub const XSLT_WORK: &str = "XSLT work";
    pub const XSLT_WORKSPACE_BYTES: &str = "XSLT workspace bytes";
    pub const XSLT_OUTPUT_BYTES: &str = "XSLT output bytes";
    pub const XSLT_RECURSION_DEPTH: &str = "XSLT recursion depth";
    pub const NODE_SET_ENTRIES: &str = "node-set entries";
    pub const NODE_SET_OWNED_STRING_BYTES: &str = "node-set owned string bytes";
    pub const NODE_SET_CUMULATIVE_OWNED_STRING_BYTES: &str =
        "cumulative node-set owned string bytes";
}

/// A typed rejection produced by an operation policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyViolation {
    /// Contradictory policy layers or an unavailable compiled requirement.
    #[error("policy compilation failed: {reason}")]
    Configuration {
        /// Stable, non-secret diagnostic.
        reason: &'static str,
    },
    /// The immutable operation policy forbids executing Manifest references.
    #[cfg(feature = "xmldsig")]
    #[error("Manifest reference processing is disabled by policy")]
    ManifestProcessingDisabled,
    /// A request selected a value the policy does not list in its
    /// [`RequestSelections`].
    #[cfg(feature = "xmldsig")]
    #[error("policy does not let a request select its {setting}")]
    RequestSelection {
        /// The policy setting the request tried to select.
        setting: &'static str,
    },
    /// The policy refuses to digest a Reference whose transforms produce no
    /// octets ([`EmptyDigestInput::Refuse`]).
    #[cfg(feature = "xmldsig")]
    #[error("transform policy refuses to digest a Reference with no data")]
    EmptyDigestInput,
    /// The policy forbids completing a detached Reference with a digest the
    /// caller attests instead of bytes this operation digests.
    #[cfg(feature = "xmldsig")]
    #[error("verification policy forbids caller-attested detached digests")]
    AttestedDigestForbidden,
    /// A streaming operation needs bytes it no longer holds, and the policy
    /// forbids reading the source again ([`StreamingSourceReplay::Forbid`]).
    #[cfg(feature = "xmldsig")]
    #[error(
        "signed content starts before its signature in a document that has more than the {maximum} bytes held, and policy forbids reading the source again"
    )]
    SourceReplayForbidden {
        /// Effective [`max_streamed_prefix_bytes`](ResourcePolicy::max_streamed_prefix_bytes).
        maximum: usize,
    },
    /// Untrusted XML does not satisfy the selected signature profile.
    #[cfg(feature = "xmldsig")]
    #[error("{profile:?} signature profile rejects document: {reason}")]
    SignatureProfile {
        /// Compiled protocol constraint being enforced.
        profile: SignatureConstraints,
        /// Stable, non-secret explanation of the document defect.
        reason: &'static str,
    },
    /// An explicitly authorized exception is not valid at operation time.
    #[error("policy authorization is outside its validity interval")]
    AuthorizationExpired,
    /// An algorithm is outside the operation allowlist.
    #[error("{operation} policy rejects algorithm {algorithm}")]
    Algorithm {
        /// Operation evaluating the algorithm.
        operation: &'static str,
        /// Stable algorithm URI or diagnostic name.
        algorithm: String,
    },
    /// An HMAC output length is outside the operation's configured bounds.
    #[cfg(feature = "xmldsig")]
    #[error("HMAC output length must be between {minimum} and {maximum} bits: got {actual}")]
    HmacOutputLength {
        /// Minimum output length selected by policy.
        minimum: usize,
        /// Full output width of the selected HMAC algorithm.
        maximum: usize,
        /// Parsed output length.
        actual: usize,
    },
    /// An input exceeds a configured resource ceiling.
    #[error("{resource} exceeds policy maximum {maximum}: got {actual}")]
    ResourceLimit {
        /// Resource whose consumption was rejected.
        resource: &'static str,
        /// Effective policy ceiling.
        maximum: usize,
        /// Observed consumption.
        actual: usize,
    },
    /// An import exceeded a resource ceiling, but its parser did not expose the measured value.
    #[error("{resource} exceeds policy maximum {maximum}")]
    ResourceLimitExceeded {
        /// Resource whose consumption was rejected.
        resource: &'static str,
        /// Effective policy ceiling.
        maximum: usize,
    },
    /// A protected import supplied zero or too many KDF iterations; the parser did not expose the count.
    #[error("key import KDF iterations must be between 1 and {maximum}")]
    KdfIterationsOutsideLimit {
        /// Effective iteration ceiling.
        maximum: usize,
    },
    /// A configured resource limit violates a structural policy requirement.
    #[error("{resource} has invalid policy limit {actual}: {requirement}")]
    InvalidResourceLimit {
        /// Resource whose configured limit was rejected.
        resource: &'static str,
        /// Required property of the configured limit.
        requirement: &'static str,
        /// Rejected configured value.
        actual: usize,
    },
    /// The selected key source or trust mode is disallowed.
    #[error("key/trust policy rejected the operation: {reason}")]
    KeyTrust {
        /// Non-secret reason suitable for diagnostics.
        reason: &'static str,
    },
    /// XML parser behavior is disallowed.
    #[error("XML input policy rejected the operation: {reason}")]
    XmlInput {
        /// Non-secret reason suitable for diagnostics.
        reason: &'static str,
    },
    /// A URI class is outside the operation policy.
    #[error("{operation} URI policy rejected the operation: {reason}")]
    Uri {
        /// Operation evaluating the URI.
        operation: &'static str,
        /// Non-sensitive reason suitable for diagnostics.
        reason: &'static str,
    },
    /// An asymmetric key/domain falls outside the operation's strength range.
    #[error(
        "{operation} policy requires {key_type} keys between {minimum_bits} and {maximum_bits} bits: got {actual_bits}"
    )]
    KeySize {
        /// Operation evaluating the key.
        operation: &'static str,
        /// Stable key-family diagnostic.
        key_type: &'static str,
        /// Configured minimum width of the named key/domain component.
        minimum_bits: usize,
        /// Effective maximum, bounded by the implementation ceiling.
        maximum_bits: usize,
        /// Observed normalized width of the named key/domain component.
        actual_bits: usize,
    },
    /// RSA key material is structurally invalid.
    #[error("{operation} policy rejects invalid {key_type} key material: {reason}")]
    InvalidKeyMaterial {
        /// Operation evaluating the key.
        operation: &'static str,
        /// Stable key-family diagnostic.
        key_type: &'static str,
        /// Non-secret structural rejection reason.
        reason: &'static str,
    },
}

/// HMAC key-strength and truncation requirements shared by signing and verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HmacPolicy {
    /// Minimum caller-owned secret length in bits.
    pub minimum_key_bits: usize,
    /// Minimum emitted or accepted MAC length in bits.
    pub minimum_output_bits: usize,
}

#[cfg(feature = "xmldsig")]
impl Default for HmacPolicy {
    fn default() -> Self {
        Self {
            minimum_key_bits: 128,
            minimum_output_bits: 128,
        }
    }
}

#[cfg(feature = "xmldsig")]
impl HmacPolicy {
    /// The largest minimum output length libxmlsec1's setter keeps, in bits:
    /// its largest accepted HMAC output (128 octets). A bigger minimum would
    /// refuse every document.
    pub const LIBXMLSEC1_MINIMUM_OUTPUT_CEILING_BITS: usize = 128 * 8;

    /// Sets the minimum output length as libxmlsec1's
    /// `xmlSecTransformHmacSetMinOutputBitsSize` does: a value above
    /// [`Self::LIBXMLSEC1_MINIMUM_OUTPUT_CEILING_BITS`] is capped there, and
    /// zero, which libxmlsec1 reads as no minimum, becomes one, the least
    /// value the policy holds. The `XMLDSig` floor (80 bits and half the
    /// digest) still applies below it.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::policy::HmacPolicy;
    ///
    /// let mut policy = HmacPolicy::default();
    /// policy.set_libxmlsec1_minimum_output_bits(5000);
    /// assert_eq!(policy.minimum_output_bits, 1024);
    /// policy.set_libxmlsec1_minimum_output_bits(0);
    /// assert_eq!(policy.minimum_output_bits, 1);
    /// ```
    pub fn set_libxmlsec1_minimum_output_bits(&mut self, bits: usize) {
        self.minimum_output_bits = bits.clamp(1, Self::LIBXMLSEC1_MINIMUM_OUTPUT_CEILING_BITS);
    }

    pub(crate) fn validate(self) -> Result<(), PolicyViolation> {
        if self.minimum_key_bits == 0 || self.minimum_output_bits == 0 {
            return Err(PolicyViolation::KeyTrust {
                reason: "HMAC minimum key and output lengths must be nonzero",
            });
        }
        Ok(())
    }

    /// Check an HMAC secret of `key_bytes` bytes against the configured
    /// minimum key length.
    ///
    /// # Errors
    /// [`PolicyViolation::InvalidKeyMaterial`] for a shorter secret.
    pub fn validate_key_bytes(self, key_bytes: usize) -> Result<(), PolicyViolation> {
        self.validate_key_bits(key_bytes.saturating_mul(8))
    }

    pub(crate) fn validate_key_bits(self, key_bits: usize) -> Result<(), PolicyViolation> {
        if key_bits < self.minimum_key_bits {
            return Err(PolicyViolation::InvalidKeyMaterial {
                operation: "HMAC",
                key_type: "symmetric",
                reason: "secret is shorter than the configured minimum",
            });
        }
        Ok(())
    }

    /// Check a selected HMAC output length of `algorithm` against this policy
    /// and the `XMLDSig` floor: at least the configured minimum, 80 bits and
    /// half the digest width, and at most the digest width.
    ///
    /// # Errors
    /// [`PolicyViolation::Algorithm`] for a method that is no HMAC,
    /// [`PolicyViolation::HmacOutputLength`] for a length out of range.
    pub fn validate_output(
        self,
        algorithm: SignatureAlgorithm,
        selected_bits: usize,
    ) -> Result<(), PolicyViolation> {
        let maximum = algorithm
            .hmac_output_bits()
            .ok_or_else(|| PolicyViolation::Algorithm {
                operation: "HMAC",
                algorithm: algorithm.uri().to_owned(),
            })?;
        // XMLDSig 1.1 section 4.4.2 makes this a protocol floor, not a
        // deployment preference: truncation is at least 80 bits and at least
        // half the underlying digest width. Caller policy may only tighten it.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-SignatureMethod
        let minimum = self.minimum_output_bits.max(80).max(maximum / 2);
        if selected_bits < minimum || selected_bits > maximum {
            return Err(PolicyViolation::HmacOutputLength {
                minimum,
                maximum,
                actual: selected_bits,
            });
        }
        Ok(())
    }
}

/// RSA strength and structural requirements for cryptographic operations.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaKeyPolicy {
    /// Minimum mathematical RSA modulus bit length accepted by the operation.
    pub minimum_modulus_bits: usize,
}

/// DSA strength requirements for legacy signature verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsaKeyPolicy {
    /// Minimum prime-modulus width accepted for DSA verification.
    pub minimum_modulus_bits: usize,
}

#[cfg(feature = "xmldsig")]
impl Default for DsaKeyPolicy {
    fn default() -> Self {
        Self {
            minimum_modulus_bits: 2048,
        }
    }
}

#[cfg(feature = "xmldsig")]
impl DsaKeyPolicy {
    /// Validate the configured minimum against the implementation ceiling.
    ///
    /// # Errors
    /// Returns `InvalidResourceLimit` for a zero or non-64-bit-aligned minimum,
    /// and `ResourceLimit` for an above-ceiling minimum.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        validate_modulus_minimum(
            "minimum DSA modulus bits",
            self.minimum_modulus_bits,
            64,
            "minimum must be a nonzero multiple of 64 bits",
            crate::hard_limits::DSA_MODULUS_BIT_CEILING,
        )
    }

    pub(crate) fn validate_modulus_bits(self, actual_bits: usize) -> Result<(), PolicyViolation> {
        self.validate()?;
        if !(self.minimum_modulus_bits..=crate::hard_limits::DSA_MODULUS_BIT_CEILING)
            .contains(&actual_bits)
        {
            return Err(PolicyViolation::KeySize {
                operation: "verification",
                key_type: "DSA",
                minimum_bits: self.minimum_modulus_bits,
                maximum_bits: crate::hard_limits::DSA_MODULUS_BIT_CEILING,
                actual_bits,
            });
        }
        Ok(())
    }
}

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
impl Default for RsaKeyPolicy {
    fn default() -> Self {
        Self {
            minimum_modulus_bits: 2048,
        }
    }
}

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
impl RsaKeyPolicy {
    /// Validate the configured minimum against the implementation ceiling.
    ///
    /// # Errors
    /// Returns `InvalidResourceLimit` for a zero or non-byte-aligned minimum,
    /// and `ResourceLimit` for an above-ceiling minimum.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        validate_modulus_minimum(
            "minimum RSA modulus bits",
            self.minimum_modulus_bits,
            8,
            "minimum must be a nonzero whole-byte width",
            crate::hard_limits::RSA_MODULUS_BIT_CEILING,
        )
    }

    pub(crate) fn validate_components(
        self,
        operation: &'static str,
        modulus: &[u8],
        exponent: &[u8],
    ) -> Result<usize, PolicyViolation> {
        self.validate()?;
        let modulus = modulus
            .iter()
            .position(|byte| *byte != 0)
            .map(|start| &modulus[start..])
            .ok_or(PolicyViolation::InvalidKeyMaterial {
                operation,
                key_type: "RSA",
                reason: "modulus is zero",
            })?;
        let modulus_bits = modulus
            .len()
            .checked_mul(8)
            .and_then(|width| width.checked_sub(modulus[0].leading_zeros() as usize))
            .ok_or(PolicyViolation::InvalidKeyMaterial {
                operation,
                key_type: "RSA",
                reason: "modulus width overflows",
            })?;
        let exponent = if exponent.is_empty() || exponent.len() > 8 {
            None
        } else {
            let mut bytes = [0_u8; 8];
            bytes[8 - exponent.len()..].copy_from_slice(exponent);
            Some(u64::from_be_bytes(bytes))
        };
        self.validate_public_metadata(operation, modulus_bits, exponent)
    }

    pub(crate) fn validate_public_metadata(
        self,
        operation: &'static str,
        modulus_bits: usize,
        exponent: Option<u64>,
    ) -> Result<usize, PolicyViolation> {
        self.validate()?;
        if modulus_bits == 0 {
            return Err(PolicyViolation::InvalidKeyMaterial {
                operation,
                key_type: "RSA",
                reason: "modulus is zero",
            });
        }
        if !(self.minimum_modulus_bits..=crate::hard_limits::RSA_MODULUS_BIT_CEILING)
            .contains(&modulus_bits)
        {
            return Err(PolicyViolation::KeySize {
                operation,
                key_type: "RSA",
                minimum_bits: self.minimum_modulus_bits,
                maximum_bits: crate::hard_limits::RSA_MODULUS_BIT_CEILING,
                actual_bits: modulus_bits,
            });
        }
        let exponent = exponent.ok_or(PolicyViolation::InvalidKeyMaterial {
            operation,
            key_type: "RSA",
            reason: "public exponent has invalid encoding",
        })?;
        if !(3..=((1_u64 << 33) - 1)).contains(&exponent) || exponent % 2 == 0 {
            return Err(PolicyViolation::InvalidKeyMaterial {
                operation,
                key_type: "RSA",
                reason: "public exponent is outside the supported odd range",
            });
        }
        Ok(modulus_bits.div_ceil(8))
    }
}

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
fn validate_modulus_minimum(
    resource: &'static str,
    minimum_bits: usize,
    alignment_bits: usize,
    requirement: &'static str,
    ceiling: usize,
) -> Result<(), PolicyViolation> {
    if minimum_bits == 0 || !minimum_bits.is_multiple_of(alignment_bits) {
        return Err(PolicyViolation::InvalidResourceLimit {
            resource,
            requirement,
            actual: minimum_bits,
        });
    }
    ResourcePolicy::within(resource, minimum_bits, ceiling)
}

/// Resource ceilings shared by parsing, transforms, and cryptographic output.
///
/// The `max_xml_document_bytes`, `max_xml_nodes` and
/// `max_xml_parse_work_bytes` limits bound documents that become trees. A
/// streaming operation applies them to the parts it makes trees of: the
/// signature, the encrypted data with its keys, a plaintext held in memory, a
/// key document. Lowering them does not bound the document it reads;
/// `max_streamed_document_bytes` and `max_streaming_work_bytes` do. Nor does it
/// bound the plaintext of a decryption with storage, which is checked while it
/// is read; `max_encryption_plaintext_bytes`, `max_streaming_work_bytes` and
/// `max_decryption_storage_bytes` do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePolicy {
    /// Maximum XML nodes in one parsed document. Defaults to the ceiling,
    /// 1,000,000, which costs up to 300 MiB; lower it where memory is short.
    pub max_xml_nodes: usize,
    /// Maximum element nesting depth in one parsed document.
    pub max_xml_depth: usize,
    /// Maximum namespace prefixes simultaneously bound while parsing XML.
    /// Node and depth limits alone do not bound declarations on one element.
    pub max_xml_namespace_bindings: usize,
    /// Maximum references in one signature or manifest.
    pub max_references: usize,
    /// Maximum signatures examined and retained in one verification request.
    pub max_signatures: usize,
    /// Maximum transforms in one reference.
    pub max_transforms_per_reference: usize,
    /// Maximum inherited `xml:base` components in one URI resolution.
    pub max_xml_base_components: usize,
    /// Maximum cumulative bytes processed while resolving `xml:base` URIs.
    pub max_xml_base_resolution_bytes: usize,
    /// Maximum canonical bytes retained across one signature operation.
    pub max_canonicalized_bytes: usize,
    /// Maximum decoded external resource bytes.
    pub max_external_resource_bytes: usize,
    /// Maximum bytes in the complete external map and cumulatively dereferenced.
    pub max_external_resource_total_bytes: usize,
    /// Maximum caller-streamed bytes of one detached payload. Streaming keeps
    /// no input resident, so this bounds hashing work, not memory.
    pub max_detached_payload_bytes: usize,
    /// Maximum caller-streamed detached payload bytes in one verified session.
    pub max_detached_payload_total_bytes: usize,
    /// Maximum `XMLEnc` plaintext bytes. Defaults to 12 MiB minus 32 bytes; a
    /// policy may raise it for one-pass processing up to the ceiling of
    /// [`max_streamed_document_bytes`](Self::max_streamed_document_bytes). It
    /// bounds the length of the content and reserves nothing. Operations that
    /// hold the plaintext keep
    /// [`max_resident_plaintext_bytes`](Self::max_resident_plaintext_bytes).
    pub max_encryption_plaintext_bytes: usize,
    /// Maximum caller-owned XML bytes accepted by any document operation.
    pub max_xml_document_bytes: usize,
    /// Maximum cumulative XML bytes parsed by one operation.
    pub max_xml_parse_work_bytes: usize,
    /// Maximum bytes of one document processed in one pass. The pass does not
    /// hold the document, so this bounds work, not memory;
    /// [`max_xml_document_bytes`](Self::max_xml_document_bytes) bounds
    /// documents that are held whole. A signed document is measured with its
    /// signature too, before any of it is handed over.
    pub max_streamed_document_bytes: usize,
    /// Maximum bytes one streaming operation processes in total: each reading,
    /// decoding, canonicalization, digest, encryption and parsing of a byte
    /// counts, repeated reads, overlapping References and every attempt to
    /// decrypt included. A document signed as a whole takes about five times
    /// its length.
    pub max_streaming_work_bytes: usize,
    /// Maximum bytes of one tag, comment, processing instruction or reference
    /// in a streamed document; each is held whole while it is read. Character
    /// data and CDATA sections are read in pieces and have no such bound. The
    /// signature added to a document is held to it as well.
    pub max_streamed_markup_bytes: usize,
    /// Maximum bytes of a streamed document held at one time because they are
    /// needed later: what precedes the end of a signature until that is
    /// authenticated, what must not be written yet, the ciphertext to decrypt
    /// and the encrypted data to be put into the document. Defaults to
    /// 16 MiB; a policy may raise it to the absolute ceiling of 256 MiB.
    ///
    /// No signature that ends beyond it has its content taken from memory. The
    /// text of the read that passes it is held as well until the next one:
    /// what 32 KiB of the document decode to, or an XML declaration longer than
    /// that. The IDs met up to the end of the signature, or in all of a
    /// document that is encrypted or decrypted, are held apart from the text,
    /// within as many bytes again.
    pub max_streamed_prefix_bytes: usize,
    /// Maximum bytes of one `Signature` or `EncryptedData` element that a
    /// streaming operation holds whole, ciphertext excluded and what is held
    /// with it, such as the tags of the elements around it and the encrypted
    /// keys elsewhere in the document, included. A
    /// signature is measured with its values, before the key is used. The start
    /// tags open at any place before the signature are held as well and may not
    /// take more either.
    pub max_streamed_element_bytes: usize,
    /// Maximum bytes that the stores of one decryption hold together at any
    /// time, the 16 bytes more that each 32 KiB take there included. An
    /// operation that is given no storage has no use for it.
    pub max_decryption_storage_bytes: usize,
    /// Maximum independently wrapped recipients.
    pub max_encryption_recipients: usize,
    /// Maximum `DataReference` and `KeyReference` entries of one `XMLEnc`
    /// `ReferenceList`, counted apart from the references of a signature: a
    /// key may be shared by more objects than one signature should cover, so
    /// a lowered [`max_references`](Self::max_references) does not carry over
    /// and a policy that bounds these lists sets this field.
    pub max_encryption_references: usize,
    /// Maximum caller-controlled `XMLEnc` metadata bytes per field.
    pub max_encryption_metadata_bytes: usize,
    /// Maximum key-source expansion work and concrete key or certificate
    /// candidates inspected by one operation stage.
    pub max_key_candidates: usize,
    /// Maximum cumulative work charged by the shared certificate mechanism
    /// in a processing session, across its candidates and nested decodes.
    /// A PKCS#12 import charges its shared container reading here too.
    pub max_x509_work: usize,
    /// Maximum live allocation capacity retained by the shared certificate
    /// mechanism, including path search, Name processing and CRL evaluation.
    pub max_x509_workspace_bytes: usize,
    /// Maximum aggregate key-derivation work during key import: hash rounds
    /// times output blocks for PBKDF2 and the PKCS#12 KDF, N·r·p for scrypt,
    /// and password-hashing work units, from the parameters the shared
    /// password engine states before any password is used.
    pub max_key_import_kdf_work: usize,
    /// Maximum estimated scrypt or PKCS#12 KDF workspace bytes during key import.
    pub max_key_import_kdf_memory_bytes: usize,
    /// Maximum nesting of the key references one `KeyInfo` read dereferences:
    /// `KeyInfoReference`, and `RetrievalMethod` where a reader follows it.
    pub max_key_info_reference_depth: usize,
    /// Maximum child elements of one `KeyInfo`, known or not, read for a key.
    /// Every child is read before a key is selected, so all of them count.
    pub max_key_info_children: usize,
    /// Maximum child elements of one `X509Data`, known or not, empty or not.
    pub max_x509_data_children: usize,
    /// Maximum bytes accepted by Base64 transforms before decoding.
    pub max_base64_transform_input_bytes: usize,
    /// Maximum cumulative bytes emitted by Base64 transforms in one operation.
    pub max_base64_transform_output_bytes: usize,
    /// Maximum octets of an integer written as digits
    /// ([`crate::integer::to_digits`]); the work is the square of the length.
    pub max_big_integer_bytes: usize,
    /// Maximum bytes of a digit string read as an integer
    /// ([`crate::integer::from_digits`]); the work is the square of the length.
    pub max_big_integer_text_bytes: usize,
    /// Maximum `XPath` expressions evaluated by one signature operation.
    pub max_xpath_expressions: usize,
    /// Maximum UTF-8 bytes in one `XPath` expression.
    pub max_xpath_expression_bytes: usize,
    /// Maximum structural complexity accepted for one `XPath` expression.
    pub max_xpath_expression_complexity: usize,
    /// Maximum context-node evaluations for one ordinary `XPath` transform.
    pub max_xpath_context_evaluations: usize,
    /// Maximum conservative `XPath` node-evaluation work per operation.
    pub max_xpath_evaluation_work: usize,
    /// Maximum source strings copied into the `XPath` mirror.
    pub max_xpath_mirror_string_bytes: usize,
    /// Maximum conservative `XPath` string-processing work per operation.
    pub max_xpath_string_work_bytes: usize,
    /// Maximum namespace bindings captured by one `XPath` expression.
    pub max_xpath_namespace_bindings: usize,
    /// Maximum aggregate namespace prefix and URI bytes per `XPath` expression.
    pub max_xpath_namespace_bytes: usize,
    /// Maximum filters in one `XPath` Filter 2.0 transform.
    pub max_xpath_filters: usize,
    /// Maximum cumulative node-set entries visited by filtering transforms.
    pub max_node_set_filter_work: usize,
    /// Maximum tree, attribute and namespace nodes in one exact node set,
    /// whether it is stored as a document range or explicitly. Every element
    /// counts each namespace in scope. Defaults to the ceiling, 4,000,000.
    pub max_node_set_entries: usize,
    /// Maximum attribute and namespace name bytes covered by one node set.
    pub max_node_set_owned_string_bytes: usize,
    /// Maximum cumulative node-set name bytes per operation.
    pub max_node_set_cumulative_owned_string_bytes: usize,
    /// Maximum cumulative OPC parameter allocations retained during signature parsing.
    pub max_opc_parameter_bytes: usize,
    /// Maximum cumulative OPC normalization workspace allocations during execution.
    pub max_opc_workspace_bytes: usize,
    /// Maximum `SourceId` selectors (`RelationshipReference` elements) of one
    /// relationship transform.
    pub max_relationship_source_ids: usize,
    /// Maximum element depth a relationship transform walks below the part's
    /// root (the root's children are at depth 1). It bounds the transform's
    /// recursion on its own, as libxmlsec1's transform-context `maxDepth`
    /// does; the document's depth limit still applies.
    pub max_relationship_depth: usize,
    /// Maximum XSLT work of each kind per operation: stylesheet serialization,
    /// `XPath` evaluations and steps,
    /// extension calls, pattern tests, template applications, sort comparisons,
    /// key entries, result nodes and messages.
    pub max_xslt_work: usize,
    /// Maximum memory owned at once by one stylesheet compilation or execution.
    pub max_xslt_workspace_bytes: usize,
    /// Maximum cumulative bytes serialized by XSLT transforms in one operation.
    pub max_xslt_output_bytes: usize,
    /// Maximum XSLT compilation and template recursion depth.
    pub max_xslt_recursion_depth: usize,
}

impl Default for ResourcePolicy {
    #[expect(
        clippy::expect_used,
        reason = "the key import work ceiling fits usize on every supported 32-bit and 64-bit target"
    )]
    fn default() -> Self {
        Self {
            // Published documents, such as national trusted lists, are read
            // without configuration. The memory of the largest tree is the
            // price; a service that has less of it sets a lower limit.
            max_xml_nodes: crate::hard_limits::XML_DOCUMENT_NODE_CEILING as usize,
            max_xml_depth: crate::hard_limits::XML_DOCUMENT_DEPTH_CEILING,
            max_xml_namespace_bindings: crate::hard_limits::XML_NAMESPACE_BINDING_CEILING,
            max_references: crate::hard_limits::SIGNATURE_REFERENCE_CEILING,
            max_signatures: crate::hard_limits::VERIFICATION_SIGNATURE_CEILING,
            max_transforms_per_reference: crate::hard_limits::REFERENCE_TRANSFORM_CEILING,
            max_xml_base_components: crate::hard_limits::XML_BASE_COMPONENT_CEILING,
            max_xml_base_resolution_bytes: crate::hard_limits::XML_BASE_RESOLUTION_BYTE_CEILING,
            max_canonicalized_bytes: crate::hard_limits::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING,
            max_external_resource_bytes: crate::hard_limits::EXTERNAL_RESOURCE_BYTE_CEILING,
            max_external_resource_total_bytes:
                crate::hard_limits::EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING,
            max_detached_payload_bytes: crate::hard_limits::DETACHED_PAYLOAD_BYTE_CEILING,
            max_detached_payload_total_bytes:
                crate::hard_limits::DETACHED_PAYLOAD_TOTAL_BYTE_CEILING,
            max_encryption_plaintext_bytes: crate::hard_limits::ENCRYPTION_PLAINTEXT_BYTE_CEILING,
            max_xml_document_bytes: crate::hard_limits::XML_DOCUMENT_BYTE_CEILING,
            max_xml_parse_work_bytes: crate::hard_limits::XML_PARSE_WORK_BYTE_CEILING,
            max_streamed_document_bytes: crate::hard_limits::STREAMED_DOCUMENT_BYTE_CEILING,
            max_streaming_work_bytes: crate::hard_limits::STREAMING_WORK_BYTE_CEILING,
            max_streamed_markup_bytes: crate::hard_limits::STREAMED_MARKUP_BYTE_CEILING,
            max_streamed_prefix_bytes: 16 * 1024 * 1024,
            max_streamed_element_bytes: crate::hard_limits::STREAMED_ELEMENT_BYTE_CEILING,
            max_decryption_storage_bytes: crate::hard_limits::DECRYPTION_STORAGE_BYTE_CEILING,
            max_encryption_recipients: crate::hard_limits::ENCRYPTION_RECIPIENT_CEILING,
            max_encryption_references: crate::hard_limits::ENCRYPTION_REFERENCE_CEILING,
            max_encryption_metadata_bytes: crate::hard_limits::ENCRYPTION_METADATA_BYTE_CEILING,
            max_key_candidates: crate::hard_limits::KEY_CANDIDATE_CEILING,
            max_x509_work: crate::hard_limits::X509_WORK_CEILING,
            max_x509_workspace_bytes: crate::hard_limits::X509_WORKSPACE_BYTE_CEILING,
            max_key_import_kdf_work: usize::try_from(
                crate::hard_limits::KEY_IMPORT_KDF_WORK_CEILING,
            )
            .expect("key import work ceiling fits supported 32-bit and 64-bit targets"),
            max_key_import_kdf_memory_bytes: crate::hard_limits::KEY_IMPORT_KDF_MEMORY_CEILING,
            max_key_info_reference_depth: crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING,
            max_key_info_children: crate::hard_limits::KEY_INFO_CHILD_CEILING,
            max_x509_data_children: crate::hard_limits::X509_DATA_CHILD_CEILING,
            max_base64_transform_input_bytes:
                crate::hard_limits::BASE64_TRANSFORM_INPUT_BYTE_CEILING,
            max_base64_transform_output_bytes:
                crate::hard_limits::BASE64_TRANSFORM_OUTPUT_BYTE_CEILING,
            max_big_integer_bytes: crate::hard_limits::BIG_INTEGER_BYTE_CEILING,
            max_big_integer_text_bytes: crate::hard_limits::BIG_INTEGER_TEXT_BYTE_CEILING,
            max_xpath_expressions: crate::hard_limits::XPATH_EXPRESSION_COUNT_CEILING,
            max_xpath_expression_bytes: crate::hard_limits::XPATH_EXPRESSION_BYTE_CEILING,
            max_xpath_expression_complexity:
                crate::hard_limits::XPATH_EXPRESSION_COMPLEXITY_CEILING,
            max_xpath_context_evaluations: crate::hard_limits::XPATH_CONTEXT_EVALUATION_CEILING,
            max_xpath_evaluation_work: crate::hard_limits::XPATH_EVALUATION_WORK_CEILING,
            max_xpath_mirror_string_bytes: crate::hard_limits::XPATH_MIRROR_STRING_BYTE_CEILING,
            max_xpath_string_work_bytes: crate::hard_limits::XPATH_STRING_WORK_BYTE_CEILING,
            max_xpath_namespace_bindings: crate::hard_limits::XPATH_NAMESPACE_BINDING_CEILING,
            max_xpath_namespace_bytes: crate::hard_limits::XPATH_NAMESPACE_BYTE_CEILING,
            max_xpath_filters: crate::hard_limits::XPATH_FILTER_COUNT_CEILING,
            max_node_set_filter_work: crate::hard_limits::NODE_SET_FILTER_WORK_CEILING,
            max_node_set_entries: crate::hard_limits::NODE_SET_ENTRY_CEILING,
            max_node_set_owned_string_bytes: crate::hard_limits::NODE_SET_OWNED_STRING_BYTE_CEILING,
            max_node_set_cumulative_owned_string_bytes:
                crate::hard_limits::NODE_SET_CUMULATIVE_OWNED_STRING_BYTE_CEILING,
            max_opc_workspace_bytes: crate::hard_limits::OPC_WORKSPACE_BYTE_CEILING,
            max_opc_parameter_bytes: crate::hard_limits::OPC_PARAMETER_BYTE_CEILING,
            max_relationship_source_ids: crate::hard_limits::RELATIONSHIP_SOURCE_ID_CEILING,
            max_relationship_depth: crate::hard_limits::XML_DOCUMENT_DEPTH_CEILING,
            max_xslt_work: crate::hard_limits::XSLT_WORK_CEILING,
            max_xslt_workspace_bytes: crate::hard_limits::XSLT_WORKSPACE_BYTE_CEILING,
            max_xslt_output_bytes: crate::hard_limits::XSLT_OUTPUT_BYTE_CEILING,
            max_xslt_recursion_depth: crate::hard_limits::XSLT_RECURSION_DEPTH_CEILING,
        }
    }
}

impl ResourcePolicy {
    /// Validate policy values against non-configurable implementation ceilings.
    ///
    /// # Errors
    /// Returns `ResourceLimit` for the first configured value exceeding its
    /// implementation ceiling, in XML, streaming, material, `XPath`, then
    /// transform order.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        self.validate_xml_limits()?;
        self.validate_streaming_limits()?;
        self.validate_material_limits()?;
        self.validate_xpath_limits()?;
        self.validate_transform_limits()
    }

    /// The most `XMLEnc` plaintext bytes an operation takes that holds them
    /// whole: [`max_encryption_plaintext_bytes`](Self::max_encryption_plaintext_bytes),
    /// but never more than 12 MiB minus 32 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::policy::ResourcePolicy;
    ///
    /// let mut resources = ResourcePolicy::default();
    /// let resident = resources.max_resident_plaintext_bytes();
    /// resources.max_encryption_plaintext_bytes = 1 << 30;
    /// assert_eq!(resources.max_resident_plaintext_bytes(), resident);
    /// resources.max_encryption_plaintext_bytes = 1024;
    /// assert_eq!(resources.max_resident_plaintext_bytes(), 1024);
    /// ```
    #[must_use]
    pub fn max_resident_plaintext_bytes(&self) -> usize {
        self.max_encryption_plaintext_bytes
            .min(crate::hard_limits::ENCRYPTION_PLAINTEXT_BYTE_CEILING)
    }

    fn validate_xml_limits(&self) -> Result<(), PolicyViolation> {
        Self::within(
            resource_name::XML_NODES,
            self.max_xml_nodes,
            crate::hard_limits::XML_DOCUMENT_NODE_CEILING as usize,
        )?;
        Self::within(
            resource_name::XML_DEPTH,
            self.max_xml_depth,
            crate::hard_limits::XML_DOCUMENT_DEPTH_CEILING,
        )?;
        Self::within(
            resource_name::XML_NAMESPACE_BINDINGS,
            self.max_xml_namespace_bindings,
            crate::hard_limits::XML_NAMESPACE_BINDING_CEILING,
        )?;
        Self::within(
            resource_name::CANONICALIZED_BYTES,
            self.max_canonicalized_bytes,
            crate::hard_limits::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::SIGNATURE_REFERENCES,
            self.max_references,
            crate::hard_limits::SIGNATURE_REFERENCE_CEILING,
        )?;
        Self::within(
            resource_name::VERIFICATION_SIGNATURES,
            self.max_signatures,
            crate::hard_limits::VERIFICATION_SIGNATURE_CEILING,
        )?;
        Self::within(
            resource_name::REFERENCE_TRANSFORMS,
            self.max_transforms_per_reference,
            crate::hard_limits::REFERENCE_TRANSFORM_CEILING,
        )?;
        Self::within(
            resource_name::XML_BASE_COMPONENTS,
            self.max_xml_base_components,
            crate::hard_limits::XML_BASE_COMPONENT_CEILING,
        )?;
        Self::within(
            resource_name::XML_BASE_RESOLUTION_BYTES,
            self.max_xml_base_resolution_bytes,
            crate::hard_limits::XML_BASE_RESOLUTION_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::XML_DOCUMENT,
            self.max_xml_document_bytes,
            crate::hard_limits::XML_DOCUMENT_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::XML_PARSE_WORK_BYTES,
            self.max_xml_parse_work_bytes,
            crate::hard_limits::XML_PARSE_WORK_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::EXTERNAL_RESOURCE_BYTES,
            self.max_external_resource_bytes,
            crate::hard_limits::EXTERNAL_RESOURCE_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
            self.max_external_resource_total_bytes,
            crate::hard_limits::EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::DETACHED_PAYLOAD_BYTES,
            self.max_detached_payload_bytes,
            crate::hard_limits::DETACHED_PAYLOAD_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::AGGREGATE_DETACHED_PAYLOAD_BYTES,
            self.max_detached_payload_total_bytes,
            crate::hard_limits::DETACHED_PAYLOAD_TOTAL_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::ENCRYPTION_PLAINTEXT_BYTES,
            self.max_encryption_plaintext_bytes,
            crate::hard_limits::STREAMED_DOCUMENT_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::ENCRYPTION_RECIPIENTS,
            self.max_encryption_recipients,
            crate::hard_limits::ENCRYPTION_RECIPIENT_CEILING,
        )?;
        Self::within(
            resource_name::ENCRYPTION_REFERENCES,
            self.max_encryption_references,
            crate::hard_limits::ENCRYPTION_REFERENCE_CEILING,
        )?;
        Self::within(
            resource_name::ENCRYPTION_METADATA_BYTES,
            self.max_encryption_metadata_bytes,
            crate::hard_limits::ENCRYPTION_METADATA_BYTE_CEILING,
        )?;
        Ok(())
    }

    fn validate_streaming_limits(&self) -> Result<(), PolicyViolation> {
        for (resource, selected, ceiling) in [
            (
                resource_name::STREAMED_DOCUMENT_BYTES,
                self.max_streamed_document_bytes,
                crate::hard_limits::STREAMED_DOCUMENT_BYTE_CEILING,
            ),
            (
                resource_name::STREAMING_WORK_BYTES,
                self.max_streaming_work_bytes,
                crate::hard_limits::STREAMING_WORK_BYTE_CEILING,
            ),
            (
                resource_name::STREAMED_MARKUP_BYTES,
                self.max_streamed_markup_bytes,
                crate::hard_limits::STREAMED_MARKUP_BYTE_CEILING,
            ),
            (
                resource_name::STREAMED_PREFIX_BYTES,
                self.max_streamed_prefix_bytes,
                crate::hard_limits::STREAMED_PREFIX_BYTE_CEILING,
            ),
            (
                resource_name::STREAMED_ELEMENT_BYTES,
                self.max_streamed_element_bytes,
                crate::hard_limits::STREAMED_ELEMENT_BYTE_CEILING,
            ),
            (
                resource_name::DECRYPTION_STORAGE_BYTES,
                self.max_decryption_storage_bytes,
                crate::hard_limits::DECRYPTION_STORAGE_BYTE_CEILING,
            ),
        ] {
            Self::within(resource, selected, ceiling)?;
        }
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "the key import work ceiling fits usize on every supported 32-bit and 64-bit target"
    )]
    fn validate_material_limits(&self) -> Result<(), PolicyViolation> {
        for (resource, selected, ceiling) in [
            (
                resource_name::X509_WORK,
                self.max_x509_work,
                crate::hard_limits::X509_WORK_CEILING,
            ),
            (
                resource_name::X509_WORKSPACE_BYTES,
                self.max_x509_workspace_bytes,
                crate::hard_limits::X509_WORKSPACE_BYTE_CEILING,
            ),
            (
                resource_name::KEY_CANDIDATES,
                self.max_key_candidates,
                crate::hard_limits::KEY_CANDIDATE_CEILING,
            ),
            (
                resource_name::KEY_IMPORT_KDF_WORK,
                self.max_key_import_kdf_work,
                usize::try_from(crate::hard_limits::KEY_IMPORT_KDF_WORK_CEILING)
                    .expect("key import work ceiling fits supported 32-bit and 64-bit targets"),
            ),
            (
                resource_name::KEY_IMPORT_KDF_MEMORY,
                self.max_key_import_kdf_memory_bytes,
                crate::hard_limits::KEY_IMPORT_KDF_MEMORY_CEILING,
            ),
            (
                resource_name::KEY_INFO_REFERENCE_DEPTH,
                self.max_key_info_reference_depth,
                crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING,
            ),
            (
                resource_name::KEY_INFO_CHILDREN,
                self.max_key_info_children,
                crate::hard_limits::KEY_INFO_CHILD_CEILING,
            ),
            (
                resource_name::X509_DATA_CHILDREN,
                self.max_x509_data_children,
                crate::hard_limits::X509_DATA_CHILD_CEILING,
            ),
            (
                resource_name::BASE64_TRANSFORM_INPUT_BYTES,
                self.max_base64_transform_input_bytes,
                crate::hard_limits::BASE64_TRANSFORM_INPUT_BYTE_CEILING,
            ),
            (
                resource_name::BASE64_TRANSFORM_OUTPUT_BYTES,
                self.max_base64_transform_output_bytes,
                crate::hard_limits::BASE64_TRANSFORM_OUTPUT_BYTE_CEILING,
            ),
            (
                resource_name::BIG_INTEGER_BYTES,
                self.max_big_integer_bytes,
                crate::hard_limits::BIG_INTEGER_BYTE_CEILING,
            ),
            (
                resource_name::BIG_INTEGER_TEXT_BYTES,
                self.max_big_integer_text_bytes,
                crate::hard_limits::BIG_INTEGER_TEXT_BYTE_CEILING,
            ),
        ] {
            Self::within(resource, selected, ceiling)?;
        }
        Ok(())
    }

    fn validate_xpath_limits(&self) -> Result<(), PolicyViolation> {
        for (resource, selected, ceiling) in [
            (
                resource_name::XPATH_EXPRESSIONS,
                self.max_xpath_expressions,
                crate::hard_limits::XPATH_EXPRESSION_COUNT_CEILING,
            ),
            (
                resource_name::XPATH_EXPRESSION_BYTES,
                self.max_xpath_expression_bytes,
                crate::hard_limits::XPATH_EXPRESSION_BYTE_CEILING,
            ),
            (
                resource_name::XPATH_EXPRESSION_COMPLEXITY,
                self.max_xpath_expression_complexity,
                crate::hard_limits::XPATH_EXPRESSION_COMPLEXITY_CEILING,
            ),
            (
                resource_name::XPATH_CONTEXT_EVALUATIONS,
                self.max_xpath_context_evaluations,
                crate::hard_limits::XPATH_CONTEXT_EVALUATION_CEILING,
            ),
            (
                resource_name::XPATH_EVALUATION_WORK,
                self.max_xpath_evaluation_work,
                crate::hard_limits::XPATH_EVALUATION_WORK_CEILING,
            ),
            (
                resource_name::XPATH_MIRROR_STRING_BYTES,
                self.max_xpath_mirror_string_bytes,
                crate::hard_limits::XPATH_MIRROR_STRING_BYTE_CEILING,
            ),
            (
                resource_name::XPATH_STRING_WORK_BYTES,
                self.max_xpath_string_work_bytes,
                crate::hard_limits::XPATH_STRING_WORK_BYTE_CEILING,
            ),
            (
                resource_name::XPATH_NAMESPACE_BINDINGS,
                self.max_xpath_namespace_bindings,
                crate::hard_limits::XPATH_NAMESPACE_BINDING_CEILING,
            ),
            (
                resource_name::XPATH_NAMESPACE_BYTES,
                self.max_xpath_namespace_bytes,
                crate::hard_limits::XPATH_NAMESPACE_BYTE_CEILING,
            ),
            (
                resource_name::XPATH_FILTERS,
                self.max_xpath_filters,
                crate::hard_limits::XPATH_FILTER_COUNT_CEILING,
            ),
            (
                resource_name::NODE_SET_FILTER_WORK,
                self.max_node_set_filter_work,
                crate::hard_limits::NODE_SET_FILTER_WORK_CEILING,
            ),
            (
                resource_name::NODE_SET_ENTRIES,
                self.max_node_set_entries,
                crate::hard_limits::NODE_SET_ENTRY_CEILING,
            ),
            (
                resource_name::NODE_SET_OWNED_STRING_BYTES,
                self.max_node_set_owned_string_bytes,
                crate::hard_limits::NODE_SET_OWNED_STRING_BYTE_CEILING,
            ),
            (
                resource_name::NODE_SET_CUMULATIVE_OWNED_STRING_BYTES,
                self.max_node_set_cumulative_owned_string_bytes,
                crate::hard_limits::NODE_SET_CUMULATIVE_OWNED_STRING_BYTE_CEILING,
            ),
        ] {
            Self::within(resource, selected, ceiling)?;
        }
        Ok(())
    }

    fn validate_transform_limits(&self) -> Result<(), PolicyViolation> {
        Self::within(
            resource_name::OPC_WORKSPACE_BYTES,
            self.max_opc_workspace_bytes,
            crate::hard_limits::OPC_WORKSPACE_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::OPC_PARAMETER_BYTES,
            self.max_opc_parameter_bytes,
            crate::hard_limits::OPC_PARAMETER_BYTE_CEILING,
        )?;
        Self::within(
            resource_name::RELATIONSHIP_SOURCE_IDS,
            self.max_relationship_source_ids,
            crate::hard_limits::RELATIONSHIP_SOURCE_ID_CEILING,
        )?;
        Self::within(
            resource_name::RELATIONSHIP_DEPTH,
            self.max_relationship_depth,
            crate::hard_limits::XML_DOCUMENT_DEPTH_CEILING,
        )?;
        for (resource, selected, ceiling) in [
            (
                resource_name::XSLT_WORK,
                self.max_xslt_work,
                crate::hard_limits::XSLT_WORK_CEILING,
            ),
            (
                resource_name::XSLT_WORKSPACE_BYTES,
                self.max_xslt_workspace_bytes,
                crate::hard_limits::XSLT_WORKSPACE_BYTE_CEILING,
            ),
            (
                resource_name::XSLT_OUTPUT_BYTES,
                self.max_xslt_output_bytes,
                crate::hard_limits::XSLT_OUTPUT_BYTE_CEILING,
            ),
            (
                resource_name::XSLT_RECURSION_DEPTH,
                self.max_xslt_recursion_depth,
                crate::hard_limits::XSLT_RECURSION_DEPTH_CEILING,
            ),
        ] {
            Self::within(resource, selected, ceiling)?;
        }
        Ok(())
    }

    pub(crate) fn validate_xml_document_len(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_xml_document_bytes {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_DOCUMENT,
                maximum: self.max_xml_document_bytes,
                actual,
            });
        }
        Ok(())
    }

    /// Reject a signature of `actual` references, the `SignedInfo` ones and
    /// any processed `Manifest` ones together, beyond this policy snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` for counts above `max_references`.
    ///
    /// # Examples
    ///
    /// ```
    /// let resources = xml_sec::policy::ResourcePolicy::default();
    /// assert!(resources.validate_reference_count(1).is_ok());
    /// assert!(resources.validate_reference_count(usize::MAX).is_err());
    /// ```
    pub fn validate_reference_count(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_references {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::SIGNATURE_REFERENCES,
                maximum: self.max_references,
                actual,
            });
        }
        Ok(())
    }

    /// Reject a transform chain of `actual` transforms beyond this policy
    /// snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` for counts above `max_transforms_per_reference`.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut resources = xml_sec::policy::ResourcePolicy::default();
    /// resources.max_transforms_per_reference = 2;
    /// assert!(resources.validate_transform_count(2).is_ok());
    /// assert!(resources.validate_transform_count(3).is_err());
    /// ```
    #[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
    pub fn validate_transform_count(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_transforms_per_reference {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::REFERENCE_TRANSFORMS,
                maximum: self.max_transforms_per_reference,
                actual,
            });
        }
        Ok(())
    }

    #[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
    /// Reject aggregate key-candidate work beyond this policy snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` for candidate counts above `max_key_candidates`.
    pub fn validate_key_candidates(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_key_candidates {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::KEY_CANDIDATES,
                maximum: self.max_key_candidates,
                actual,
            });
        }
        Ok(())
    }

    /// Reject key-reference nesting (`KeyInfoReference`, `RetrievalMethod`)
    /// beyond this policy snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` when traversal exceeds `max_key_info_reference_depth`.
    #[cfg(feature = "xmldsig")]
    pub fn validate_key_info_reference_depth(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_key_info_reference_depth {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::KEY_INFO_REFERENCE_DEPTH,
                maximum: self.max_key_info_reference_depth,
                actual,
            });
        }
        Ok(())
    }

    /// Reject the `actual`-th child element of one `KeyInfo` beyond this
    /// policy snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` when `actual` exceeds `max_key_info_children`.
    #[cfg(feature = "xmldsig")]
    pub fn validate_key_info_children(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_key_info_children {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::KEY_INFO_CHILDREN,
                maximum: self.max_key_info_children,
                actual,
            });
        }
        Ok(())
    }

    /// Reject the `actual`-th child element of one `X509Data` beyond this
    /// policy snapshot.
    ///
    /// # Errors
    /// Returns a `ResourceLimit` when `actual` exceeds `max_x509_data_children`.
    #[cfg(feature = "xmldsig")]
    pub fn validate_x509_data_children(&self, actual: usize) -> Result<(), PolicyViolation> {
        if actual > self.max_x509_data_children {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::X509_DATA_CHILDREN,
                maximum: self.max_x509_data_children,
                actual,
            });
        }
        Ok(())
    }

    pub(crate) fn effective_xml_nodes(&self) -> u32 {
        u32::try_from(self.max_xml_nodes)
            .unwrap_or(crate::hard_limits::XML_DOCUMENT_NODE_CEILING)
            .min(crate::hard_limits::XML_DOCUMENT_NODE_CEILING)
    }

    #[cfg(feature = "xmldsig")]
    pub(crate) fn effective_canonicalized_bytes(&self) -> usize {
        self.max_canonicalized_bytes
            .min(crate::hard_limits::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING)
    }

    #[cfg(feature = "xmldsig")]
    pub(crate) fn effective_xml_base_components(&self) -> usize {
        self.max_xml_base_components
            .min(crate::hard_limits::XML_BASE_COMPONENT_CEILING)
    }

    #[cfg(feature = "xmldsig")]
    pub(crate) fn effective_xml_base_resolution_bytes(&self) -> usize {
        self.max_xml_base_resolution_bytes
            .min(crate::hard_limits::XML_BASE_RESOLUTION_BYTE_CEILING)
    }

    fn within(
        resource: &'static str,
        selected: usize,
        ceiling: usize,
    ) -> Result<(), PolicyViolation> {
        if selected > ceiling {
            return Err(PolicyViolation::ResourceLimit {
                resource,
                maximum: ceiling,
                actual: selected,
            });
        }
        Ok(())
    }

    #[cfg(feature = "xmldsig")]
    fn nonzero_within(
        resource: &'static str,
        selected: usize,
        ceiling: usize,
    ) -> Result<(), PolicyViolation> {
        if selected == 0 {
            return Err(PolicyViolation::InvalidResourceLimit {
                resource,
                requirement: "limit must be nonzero",
                actual: selected,
            });
        }
        Self::within(resource, selected, ceiling)
    }
}

/// XML parsing decisions shared by all operation policies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XmlInputPolicy {
    /// Permit bounded internal DTD declarations. External resolution stays off.
    pub allow_internal_dtd: bool,
    /// How the text of a key name element becomes the name it carries.
    pub key_names: KeyNameSemantics,
    /// The syntax `X509SubjectName` and `X509IssuerName` lookup identifiers
    /// are read in.
    pub x509_name_syntax: X509NameSyntax,
    /// Which `DHKeyValue` domain components travel together.
    pub dh_key_value_group: DhKeyValueGroup,
    /// What an empty `X509Certificate`, `X509CRL`, `X509SKI` or `X509Digest`
    /// is, and an `X509IssuerSerial` with an empty component.
    pub empty_x509_values: EmptyX509Values,
    /// What an Exclusive C14N `InclusiveNamespaces` without an unqualified
    /// `PrefixList` is.
    pub absent_prefix_list: AbsentPrefixList,
    /// Whether a streaming operation may read its document a second time.
    pub streaming_source_replay: StreamingSourceReplay,
}

/// Whether a streaming operation may read its document from the source again
/// when the bytes it held are not enough: a signature after the content it
/// covers, with that content over
/// [`max_streamed_prefix_bytes`](ResourcePolicy::max_streamed_prefix_bytes).
/// Reading bytes the operation still holds is not a repeated read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamingSourceReplay {
    /// The source is read once; a document that needs more is refused.
    #[default]
    Forbid,
    /// One repeated read of a source the caller declares rereadable. The
    /// operation compares both reads and refuses a source that changed.
    AllowOnce,
}

/// What an Exclusive C14N `InclusiveNamespaces` parameter without an
/// unqualified `PrefixList` attribute is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AbsentPrefixList {
    /// Refused: the Exclusive C14N DTD declares `PrefixList` `#REQUIRED` and
    /// section 4 describes the parameter as the element with that attribute;
    /// only its value may be empty.
    #[default]
    Refuse,
    /// libxmlsec1: the parameter names no prefix, as an empty `PrefixList`.
    NoPrefix,
}

impl AbsentPrefixList {
    /// The `PrefixList` of an `InclusiveNamespaces` element whose unqualified
    /// attribute is `attribute`, or `None` when the parameter is refused.
    #[must_use]
    pub fn prefix_list(self, attribute: Option<&str>) -> Option<&str> {
        match (attribute, self) {
            (Some(list), _) => Some(list),
            (None, Self::NoPrefix) => Some(""),
            (None, Self::Refuse) => None,
        }
    }
}

/// What an `X509Data` child that carries no value is: an empty
/// `X509Certificate`, `X509CRL`, `X509SKI` or `X509Digest`, or an
/// `X509IssuerSerial` whose `X509IssuerName` or `X509SerialNumber` is empty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EmptyX509Values {
    /// Refused: `XMLDSig` 1.1 section 4.5.4 gives each a `base64Binary`
    /// certificate, revocation list, key identifier or digest, and an issuer
    /// name with an integer serial number, which an empty element does not
    /// carry.
    #[default]
    Refuse,
    /// libxmlsec1: skipped as an absent value, so an `X509Data` that holds
    /// nothing else names no certificate.
    Ignore,
}

/// How the text of `ds:KeyName`, `CarriedKeyName`, `DerivedKeyName` and
/// `MasterKeyName` becomes the name matched against keys and references.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyNameSemantics {
    /// The text exactly: white space is significant in `KeyName` (`XMLDSig`
    /// 1.1 section 4.5.1) and so in `CarriedKeyName` and `DerivedKeyName`
    /// (`XMLEnc` 1.1 sections 3.5.1 and 3.5.2); `MasterKeyName`, a label of the
    /// same kind, is read the same way.
    #[default]
    Specification,
    /// libxmlsec1: leading and trailing white space (C `isspace`) is removed
    /// first, so documents with padded names find the keys libxmlsec1 finds.
    Libxmlsec1,
}

impl KeyNameSemantics {
    /// The name the content `text` of a key name element carries.
    #[must_use]
    pub fn name(self, text: &str) -> &str {
        match self {
            Self::Specification => text,
            Self::Libxmlsec1 => {
                text.trim_matches(|character| u8::try_from(character).is_ok_and(Self::is_space))
            }
        }
    }

    /// [`Self::name`] of an owned text, reusing it when nothing is removed.
    #[cfg(feature = "xmldsig")]
    pub(crate) fn owned_name(self, text: String) -> String {
        let name = self.name(&text);
        if name.len() == text.len() {
            text
        } else {
            name.to_owned()
        }
    }

    /// Whether the text split into `parts` carries `name`, a name this
    /// semantics produced, without joining the parts.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn carries<'t>(self, parts: impl Iterator<Item = &'t str>, name: &str) -> bool {
        let mut bytes = parts.flat_map(str::bytes).peekable();
        if self == Self::Libxmlsec1 {
            while bytes.next_if(|byte| Self::is_space(*byte)).is_some() {}
        }
        for expected in name.bytes() {
            if bytes.next() != Some(expected) {
                return false;
            }
        }
        match self {
            Self::Specification => bytes.next().is_none(),
            // `name` has no white space at its end, so only padding remains.
            Self::Libxmlsec1 => bytes.all(Self::is_space),
        }
    }

    /// C `isspace` in the "C" locale, which libxmlsec1 trims names with.
    fn is_space(byte: u8) -> bool {
        matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
    }
}

/// Trusted edition of relationship selection and normalization.
/// This is not an OPC package-conformance profile: signature placement and
/// package-wide part identity constraints require a package validator.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpcRelationshipEdition {
    /// ECMA-376 Part 2 (2012), including libxmlsec1's case-sensitive selection.
    Ecma2012,
    /// ECMA-376 Part 2 (2021) section 10.6, ASCII-insensitive selection.
    #[default]
    Ecma2021,
    /// libxmlsec1's historical output, which signatures made by older xmlsec
    /// versions digest (its `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY`):
    /// no markup compatibility processing; every node of the part written,
    /// text, comment and processing instruction nodes as empty elements of
    /// their libxml2 names; foreign elements, attributes and `Relationship`
    /// content kept; one unprefixed `xmlns` per element for the first
    /// namespace it declares. Selection compares exactly, as in 2012.
    XmlSecHistorical,
}

/// `XMLDSig` transform and canonicalization decisions shared by signing and verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SameDocumentIdSemantics {
    /// Require bare fragment identifiers to satisfy the XML `NCName` grammar.
    #[default]
    Specification,
    /// Apply libxmlsec1's default barename compatibility grammar.
    ///
    /// Registered non-NCName values are accepted unless a single quote makes
    /// them unrepresentable in the donor's single-quoted `XPointer` expression.
    /// The resulting node set retains barename semantics and excludes comments.
    XmlSecBarename,
    /// Resolve the fragment text directly as an ID, including non-NCName values.
    ///
    /// This reproduces libxmlsec1's explicit `Visa3D` compatibility flag.
    XmlSecVisa3d,
}

/// How the stylesheet of an XSLT transform is read from its `<Transform>`.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XsltStylesheetSemantics {
    /// The stylesheet is an element of the signed document: every namespace in
    /// scope at it, including those declared on its ancestors (Namespaces in XML
    /// section 6.1), applies and is copied into literal result elements, and a
    /// prefix bound nowhere in `exclude-result-prefixes` or
    /// `extension-element-prefixes` is a stylesheet error (XSLT 1.0 section 7.1.1).
    #[default]
    Specification,
    /// libxmlsec1: the stylesheet is the serialized `<Transform>` content, so
    /// namespaces declared on its ancestors are lost, and libxslt skips an
    /// unbound prefix in a prefix list after a warning.
    Libxmlsec1,
}

/// How the Relationship transform reads a `Relationship` attribute bound to
/// the Relationships namespace (`rel:TargetMode`, `rel:Id`, `rel:Type`,
/// `rel:Target`).
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RelationshipTargetModeSemantics {
    /// ECMA-376 Part 2 schema: the attributes of `CT_Relationship` are
    /// unqualified and no `anyAttribute` is declared, so a qualified one is
    /// an unexpected attribute and the part is refused.
    #[default]
    Specification,
    /// libxmlsec1: a Relationships-namespace `TargetMode`, `Id`, `Type` or
    /// `Target` is that attribute; an unprefixed one present on the same
    /// element takes precedence, and the output carries it unprefixed.
    Libxmlsec1,
}

/// Wire representation used for ECDSA `SignatureValue` bytes.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum EcdsaSignatureValueEncoding {
    /// `XMLDSig` fixed-width `r || s` representation.
    #[default]
    XmlDsig,
    /// ASN.1 DER `SEQUENCE(INTEGER(r), INTEGER(s))` compatibility representation.
    XmlSecAsn1Der,
}

/// The `DigestInfo` encodings an RSASSA-PKCS1-v1_5 signature value may carry
/// when it is verified.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum RsaPkcs1DigestInfo {
    /// The digest algorithm's parameters are ASN.1 NULL, as RFC 8017
    /// section 9.2 encodes them.
    #[default]
    NullParameters,
    /// Also a `DigestInfo` without the parameters, as some older
    /// implementations wrote it; the rest must be the exact DER encoding of
    /// the expected digest. Built-in verification only.
    AbsentParametersAccepted,
}

/// Whether a Reference whose transforms produce no octets is digested.
///
/// `XMLDSig` 1.1 section 4.4.3.2 digests whatever octets the transforms
/// produce and is silent on an empty result, so this is a product decision:
/// a chain that selects nothing signs nothing a relying party can see.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EmptyDigestInput {
    /// Digest the empty octet string.
    #[default]
    Accept,
    /// Refuse the Reference with [`PolicyViolation::EmptyDigestInput`].
    Refuse,
}

/// Whether a `Reference` to an external resource may select part of it with a
/// fragment (`doc.xml#id`, `doc.xml#xpointer(id('id'))`).
///
/// `XMLDSig` 1.1 section 4.4.3.2 makes this support optional ("especially all
/// support for shortname and other `XPointers` in external resources since the
/// application may not have control over how the document is generated").
/// An empty fragment (`doc.xml#`) names the whole resource either way.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExternalResourceFragments {
    /// Refuse the reference with a typed error rather than cover the whole
    /// resource and ignore the fragment.
    #[default]
    Refuse,
    /// Parse the caller-supplied resource under the operation's XML input
    /// policy and parse work budget, and select the fragment in it as a
    /// same-document fragment selects in the signed document, as libxmlsec1
    /// does.
    Dereference,
}

/// How signing completes a `Reference` whose transform chain ends in a node
/// set. Verification reads both forms: the node set's conversion to octets
/// with Canonical XML 1.0 is mandatory (`XMLDSig` 1.1 section 4.4.3.2).
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GeneratedCanonicalization {
    /// Write an explicit Exclusive C14N `Transform`, so the conversion is part
    /// of what `SignedInfo` authenticates (`XMLDSig` 1.1 section 3.1.1
    /// recommends not relying on the implicit one when generating; it asks
    /// for Canonical XML 1.1 only where inclusive canonicalization is
    /// desired). Exclusive C14N keeps a signed subset independent of its
    /// ancestors' namespaces and `xml:*` attributes (section 7.3).
    #[default]
    ExplicitExclusiveC14n,
    /// Write nothing and leave the node set to the implicit Canonical XML 1.0
    /// conversion, as libxmlsec1 signs a template.
    Implicit,
}

/// `XMLDSig` transform and canonicalization decisions shared by signing and verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransformPolicy {
    /// Allowed transform and canonicalization URIs; `None` accepts every implemented algorithm
    /// and every algorithm of an operation's caller transforms.
    pub allowed_algorithms: Option<BTreeSet<String>>,
    /// Transform and canonicalization URIs refused whatever
    /// [`Self::allowed_algorithms`] admits: a denial withdraws only these.
    pub denied_algorithms: BTreeSet<String>,
    /// Node selected for the `XPath` `here()` extension function.
    pub xpath_here_semantics: XPathHereSemantics,
    /// Interpretation of bare same-document ID fragments.
    pub same_document_id_semantics: SameDocumentIdSemantics,
    /// Whether a fragment may select part of an external resource.
    pub external_resource_fragments: ExternalResourceFragments,
    /// Trusted normalization edition, not package validation; never inferred from XML.
    pub opc_relationship_edition: OpcRelationshipEdition,
    /// How a Relationships-namespace `TargetMode` is read.
    pub relationship_target_mode_semantics: RelationshipTargetModeSemantics,
    /// How XSLT stylesheets are read; applies to builds with `xslt`.
    pub xslt_stylesheet_semantics: XsltStylesheetSemantics,
    /// Whether a Reference whose transforms produce no octets is digested.
    pub empty_digest_input: EmptyDigestInput,
    /// How signing completes a Reference whose chain ends in a node set.
    pub generated_canonicalization: GeneratedCanonicalization,
}

#[cfg(feature = "xmldsig")]
impl TransformPolicy {
    /// Which transform and canonicalization URIs this policy admits.
    #[must_use]
    pub fn admission(&self) -> TransformAdmission<'_> {
        TransformAdmission {
            allowed: self.allowed_algorithms.as_ref(),
            denied: &self.denied_algorithms,
        }
    }
}

/// The transform and canonicalization URIs a [`TransformPolicy`] admits: those
/// its allowlist holds (every one without an allowlist) and it does not deny.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransformAdmission<'a> {
    allowed: Option<&'a BTreeSet<String>>,
    denied: &'a BTreeSet<String>,
}

#[cfg(feature = "xmldsig")]
impl Default for TransformAdmission<'_> {
    fn default() -> Self {
        Self::all()
    }
}

#[cfg(feature = "xmldsig")]
impl<'a> TransformAdmission<'a> {
    /// Admits every algorithm.
    #[must_use]
    pub fn all() -> Self {
        static NONE: BTreeSet<String> = BTreeSet::new();
        Self {
            allowed: None,
            denied: &NONE,
        }
    }

    /// Admits exactly `allowed`, or every algorithm with `None`.
    #[must_use]
    pub fn allowing(allowed: Option<&'a BTreeSet<String>>) -> Self {
        Self {
            allowed,
            ..Self::all()
        }
    }

    /// Whether `uri` is admitted.
    #[must_use]
    pub fn admits(&self, uri: &str) -> bool {
        self.allowed.is_none_or(|allowed| allowed.contains(uri)) && !self.denied.contains(uri)
    }

    /// Whether every algorithm is admitted: no allowlist and no denial.
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        self.allowed.is_none() && self.denied.is_empty()
    }
}

/// URI-class decisions shared by `XMLDSig` reference and key retrieval processing.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriPolicy {
    /// URI classes accepted by `SignedInfo` and Manifest references.
    pub references: UriTypeSet,
    /// URI classes accepted by `RetrievalMethod` processing.
    pub retrieval_methods: UriTypeSet,
    /// URI classes accepted by `XMLDSig` 1.1 `KeyInfoReference` processing.
    pub key_info_references: UriTypeSet,
    /// External locations an XSLT transform's stylesheet may read through
    /// `xsl:import`, `xsl:include` and `document()`, checked on the URI as
    /// resolved and read only from the operation's stylesheet resource
    /// source. Only the external locations of the set are consulted: a
    /// stylesheet's own document is no resource. None by default.
    pub stylesheet_resources: UriTypeSet,
}

#[cfg(feature = "xmldsig")]
impl UriPolicy {
    /// These URI classes with the external resources libxmlsec1 reads when
    /// its application supplies them through its input callbacks: every
    /// `Reference` URI class, and stylesheets reading local and remote
    /// locations. `RetrievalMethod` and `KeyInfoReference` keep their
    /// classes.
    ///
    /// A compatibility selection, not a profile default: it is valid only
    /// under the external-resources compile context, which is the caller's
    /// promise to supply the bytes, and that context alone grants nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::policy::UriPolicy;
    /// use xml_sec::xmldsig::{ExternalUriLocation, UriTypeSet};
    ///
    /// let uris = UriPolicy::default().with_xmlsec1_caller_resources();
    /// assert_eq!(uris.references, UriTypeSet::ALL);
    /// assert!(uris.stylesheet_resources.allows_location(ExternalUriLocation::Remote));
    /// assert_eq!(uris.retrieval_methods, UriPolicy::default().retrieval_methods);
    /// ```
    #[must_use]
    pub const fn with_xmlsec1_caller_resources(mut self) -> Self {
        self.references = UriTypeSet::ALL;
        self.stylesheet_resources = UriTypeSet::NONE.with_external_locations(true, true);
        self
    }
}

#[cfg(feature = "xmldsig")]
impl Default for UriPolicy {
    fn default() -> Self {
        Self {
            references: UriTypeSet::SAME_DOCUMENT,
            retrieval_methods: UriTypeSet::SAME_DOCUMENT,
            key_info_references: UriTypeSet::SAME_DOCUMENT,
            stylesheet_resources: UriTypeSet::NONE,
        }
    }
}

/// An RFC 5280 extended-key-purpose identifier accepted for XML signing.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ExtendedKeyPurpose {
    /// TLS server authentication (`id-kp-serverAuth`).
    ServerAuth,
    /// TLS client authentication (`id-kp-clientAuth`).
    ClientAuth,
    /// Executable code signing (`id-kp-codeSigning`).
    CodeSigning,
    /// Email protection (`id-kp-emailProtection`).
    EmailProtection,
    /// Trusted timestamping (`id-kp-timeStamping`).
    TimeStamping,
    /// OCSP response signing (`id-kp-OCSPSigning`).
    OcspSigning,
    /// Application-defined purpose represented as OID arcs.
    Other(Vec<u64>),
}

/// Whether verification must establish signer authorization in addition to mathematics.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum VerificationTrustMode {
    /// Require path validation or an explicit caller trust declaration.
    #[default]
    RequireTrustedKey,
    /// Check mathematical validity without authenticating the signer.
    CryptographicOnly,
}

/// Which `X509Data` children a lookup that stops on an unknown certificate
/// refuses when they yield no certificate.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnknownX509CertificateSemantics {
    /// Only a child that names a certificate (`X509IssuerSerial`, `X509SKI`,
    /// `X509SubjectName`, `X509Digest`) no store holds, as libxmlsec1
    /// documents `XMLSEC_KEYINFO_FLAGS_X509DATA_STOP_ON_UNKNOWN_CERT`; an
    /// `X509CRL` or an ignored child names none.
    #[default]
    References,
    /// libxmlsec1's implementation: every child that yields no certificate,
    /// an `X509CRL` and an ignored child included.
    Libxmlsec1,
}

/// The textual distinguished-name syntax an `X509SubjectName` or
/// `X509IssuerName` lookup identifier is read in. Each form is rewritten to
/// RFC 4514 before the one strict reader and the RFC 4518 match; the forms
/// are exclusive where they read `;` differently.
/// <https://www.rfc-editor.org/rfc/rfc4514.html#section-3>
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum X509NameSyntax {
    /// RFC 4514, with the XML formatting whitespace (space, tab, CR, LF) of
    /// the element's ends and around `,` and `+` ignored: RFC 4514 3 lets a
    /// reader recognize other representations, and no valid RFC 4514 string
    /// has whitespace there.
    #[default]
    Rfc4514,
    /// [`Self::Rfc4514`] with libxmlsec1's additions: spaces between an
    /// attribute type and `=`, quoted values, and `;` read as a value
    /// character rather than a separator. A tab or line feed after a
    /// separator, which libxmlsec1 refuses, stays accepted as the XML
    /// formatting every syntax ignores there.
    XmlSec,
    /// [`Self::Rfc4514`] read as EU DSS reads it: DSS parses a lookup name
    /// with Java's `X500Principal`, which also takes the RFC 1779 forms
    /// (whitespace around `=`, `;` as a separator, quoted values and the
    /// `OID.` type prefix).
    /// <https://www.rfc-editor.org/rfc/rfc1779.html#section-2.3>
    EuDss,
}

/// Which `DHKeyValue` domain components travel together.
/// <https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-DHKeyValue>
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DhKeyValueGroup {
    /// XML Encryption 1.1 section 5.6.1: `P`, `Q` and `Generator` are one
    /// optional sequence, present or absent together.
    #[default]
    Specification,
    /// libxmlsec1's reading: `P` and `Generator` travel together and `Q` is
    /// optional, as PKCS#3 domain parameters carry no `q`. The group of an
    /// agreement and its subgroup order stay those of the local key, which
    /// the peer's `P` and `Generator` must match.
    Libxmlsec1,
}

/// How X.509 validation treats a signing certificate that is itself one of
/// the caller's trust anchors (ETSI EN 319 102-1 V1.4.1 5.2.6.4 step 1).
/// <https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf>
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrustAnchorSigner {
    /// Validated as the one-certificate path it forms, its validity period
    /// included (step 1 "go to the next step", then step 7).
    #[default]
    Validated,
    /// Accepted as trusted without further checks, the anchor's validity
    /// period included (step 1(b), as RFC 5280 6.1.1(d) leaves an anchor's
    /// validity to the relying party).
    Accepted,
}

/// When X.509 validation holds each issuing certificate of a path to its
/// validity period, the validation constraint ETSI EN 319 102-1 V1.4.1
/// 5.2.6.4 step 4 selects. The signing certificate is always held to the
/// validation time.
/// <https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf>
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CertificateValidityModel {
    /// Every certificate, the configured anchor included, is valid at the
    /// validation time (RFC 5280 6.1.3(a)(2)).
    #[default]
    Shell,
    /// Each issuer, the configured anchor included, was valid when it issued
    /// its subordinate: at the subordinate's `DateOfCertGen` or, without it,
    /// its `notBefore` (Common PKI v2.0 Part 9 section 6).
    Chain,
}

/// The trust anchor in which the path of a CRL's issuer ends, when another
/// certificate than the one in the validated path signed the CRL, as after a
/// CA key rollover.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CrlIssuerAnchor {
    /// The trust anchor of the validated path, by name and key (RFC 5280
    /// 6.3.3(f)). A CRL signed under another anchor is no evidence.
    #[default]
    SameAsTarget,
    /// Any trust anchor of the caller, as libxmlsec1 accepts it.
    AnyTrusted,
}

/// Whether an OCSP response may name its responder by the hash of its key
/// (`byKey`), which is always SHA-1 (RFC 6960 §4.2.1). Unlike the hash of a
/// `CertID`, no response can choose another, and a responder of the
/// lightweight profile has to use it (RFC 9919 §3.2.2).
/// <https://www.rfc-editor.org/rfc/rfc9919#section-3.2.2>
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OcspResponderByKey {
    /// The hash selects the certificate of the responder, whose signature and
    /// authority are checked as for one given by name.
    #[default]
    Accepted,
    /// A response that names its responder by key gives no status.
    Refused,
}

/// X.509 and key-resolution decisions for verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTrustPolicy {
    /// Whether mathematical validity alone is sufficient for the operation.
    pub mode: VerificationTrustMode,
    /// Require embedded or selected certificates to chain to a configured anchor.
    pub verify_x509_chains: bool,
    /// Maximum validated path depth.
    pub max_x509_chain_depth: usize,
    /// Maximum complete or partial signature-valid path states generated.
    pub max_x509_candidate_paths: usize,
    /// Legacy signature algorithms explicitly permitted for verification.
    pub allowed_legacy_signature_algorithms: BTreeSet<SignatureAlgorithm>,
    /// Independent legacy-hash permission for parameterized RSA-PSS verification.
    pub parameterized_rsa_pss: RsaPssPermission,
    /// Certificate and CRL signature permissions, independent of XML signatures.
    /// `None` permits supported classical algorithms but rejects PQ algorithms;
    /// Explicit permissions select either an exact allowlist (including PSS
    /// parameters) or all provider-supported algorithms for compatibility.
    pub certificate_signature_algorithms: Option<CertificateSignatureAlgorithms>,
    /// Hashes by which the `CertID` of an OCSP response may name the issuer of
    /// a certificate (RFC 6960 §4.1.1), independent of
    /// [`VerificationPolicy::digest_algorithms`]. They select a certificate;
    /// what the response states is authenticated by its signature. `None`
    /// permits every digest without the explicit-permission mark; an empty
    /// set refuses every response.
    pub ocsp_cert_id_digests: Option<BTreeSet<DigestAlgorithm>>,
    /// Whether an OCSP response may name its responder by key.
    pub ocsp_responder_by_key: OcspResponderByKey,
    /// RSA requirements enforced for resolved verification keys and issuer keys.
    pub rsa_keys: RsaKeyPolicy,
    /// DSA requirements enforced for resolved verification keys.
    pub dsa_keys: DsaKeyPolicy,
    /// Purposes accepted when any certificate in a path carries `ExtendedKeyUsage`.
    ///
    /// An empty set accepts only paths whose certificates omit `ExtendedKeyUsage`
    /// or use `anyExtendedKeyUsage`; it does not treat TLS/code-signing purposes
    /// as a generic authorization for XML signatures.
    pub allowed_extended_key_usages: BTreeSet<ExtendedKeyPurpose>,
    /// Authenticate and enforce embedded CRLs during path validation.
    /// Requires [`Self::verify_x509_chains`].
    pub check_crls: bool,
    /// Verification time override; `None` selects the host clock. Builds
    /// without `std` have no clock and require this time.
    pub verification_time: Option<Instant>,
    /// Which `X509Data` children a lookup stopping on an unknown certificate
    /// refuses.
    pub unknown_x509_certificate: UnknownX509CertificateSemantics,
    /// How a signing certificate that is itself a trust anchor validates.
    pub trust_anchor_signer: TrustAnchorSigner,
    /// When the issuing certificates of a path must be valid.
    pub validity_model: CertificateValidityModel,
    /// Which trust anchor the issuer of a CRL must chain to.
    pub crl_issuer_anchor: CrlIssuerAnchor,
}

#[cfg(feature = "xmldsig")]
impl Default for KeyTrustPolicy {
    fn default() -> Self {
        Self {
            mode: VerificationTrustMode::RequireTrustedKey,
            verify_x509_chains: false,
            max_x509_chain_depth: crate::hard_limits::X509_CHAIN_DEPTH_CEILING,
            max_x509_candidate_paths: crate::hard_limits::X509_CANDIDATE_PATH_CEILING,
            allowed_legacy_signature_algorithms: BTreeSet::new(),
            parameterized_rsa_pss: RsaPssPermission::ExactOnly,
            certificate_signature_algorithms: None,
            ocsp_cert_id_digests: None,
            ocsp_responder_by_key: OcspResponderByKey::Accepted,
            rsa_keys: RsaKeyPolicy::default(),
            dsa_keys: DsaKeyPolicy::default(),
            allowed_extended_key_usages: BTreeSet::new(),
            check_crls: false,
            verification_time: None,
            unknown_x509_certificate: UnknownX509CertificateSemantics::References,
            trust_anchor_signer: TrustAnchorSigner::Validated,
            validity_model: CertificateValidityModel::Shell,
            crl_issuer_anchor: CrlIssuerAnchor::SameAsTarget,
        }
    }
}

#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, PartialEq, Eq)]
/// Explicit certificate/CRL permissions, independent of XML signature methods.
pub enum CertificateSignatureAlgorithms {
    /// Permit any algorithm the selected provider implements, including PQ.
    /// This is an explicit compatibility opt-in, not a provider fallback.
    AllSupported,
    /// Permit only exact algorithms, including every RSA-PSS parameter.
    Allowlist(BTreeSet<crate::provider::X509SignatureAlgorithm>),
}

#[cfg(feature = "xmldsig")]
impl KeyTrustPolicy {
    /// Whether the key that names an OCSP responder may be hashed with
    /// `algorithm`. RFC 6960 §4.2.1 has SHA-1 alone for it, so accepting such
    /// names permits no other digest.
    #[cfg(feature = "cms")]
    pub(crate) fn check_ocsp_responder_key_digest(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), PolicyViolation> {
        match (self.ocsp_responder_by_key, algorithm) {
            (OcspResponderByKey::Accepted, DigestAlgorithm::Sha1) => Ok(()),
            _ => Err(PolicyViolation::Algorithm {
                operation: "OCSP responder key hash",
                algorithm: algorithm.uri().to_owned(),
            }),
        }
    }

    /// Whether a `CertID` of an OCSP response may use `algorithm`.
    pub(crate) fn check_ocsp_cert_id_digest(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), PolicyViolation> {
        let permitted = self
            .ocsp_cert_id_digests
            .as_ref()
            .map_or(!algorithm.requires_explicit_permission(), |allowed| {
                allowed.contains(&algorithm)
            });
        if permitted {
            Ok(())
        } else {
            Err(PolicyViolation::Algorithm {
                operation: "OCSP CertID",
                algorithm: algorithm.uri().to_owned(),
            })
        }
    }

    pub(crate) fn check_certificate_signature_algorithm(
        algorithm: crate::provider::X509SignatureAlgorithm,
        allowed: Option<&CertificateSignatureAlgorithms>,
    ) -> Result<(), PolicyViolation> {
        // This is deployment permission, not a PKIX syntax requirement.
        // Algorithm parameters are validated before this gate; compiled
        // provider capability is checked only after permission is established.
        let permitted = match allowed {
            Some(CertificateSignatureAlgorithms::AllSupported) => true,
            Some(CertificateSignatureAlgorithms::Allowlist(allowed)) => {
                allowed.contains(&algorithm)
            }
            None => match algorithm {
                crate::provider::X509SignatureAlgorithm::PostQuantum(_) => false,
                #[cfg(feature = "dstu4145")]
                crate::provider::X509SignatureAlgorithm::Dstu4145 { .. } => false,
                _ => true,
            },
        };
        if !permitted {
            return Err(PolicyViolation::Algorithm {
                operation: "certificate/CRL verification",
                algorithm: algorithm
                    .oid()
                    .map_or_else(|| format!("{algorithm:?}"), str::to_owned),
            });
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), PolicyViolation> {
        if self.check_crls && !self.verify_x509_chains {
            return Err(PolicyViolation::KeyTrust {
                reason: "CRL checking requires X.509 chain validation",
            });
        }
        if self
            .allowed_extended_key_usages
            .iter()
            .any(|purpose| match purpose {
                ExtendedKeyPurpose::Other(arcs) => {
                    arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39)
                }
                _ => false,
            })
        {
            return Err(PolicyViolation::KeyTrust {
                reason: "custom extended key purposes must contain valid OID arcs",
            });
        }
        self.rsa_keys.validate()?;
        self.dsa_keys.validate()?;
        ResourcePolicy::nonzero_within(
            "X.509 chain depth",
            self.max_x509_chain_depth,
            crate::hard_limits::X509_CHAIN_DEPTH_CEILING,
        )?;
        ResourcePolicy::nonzero_within(
            "X.509 candidate paths",
            self.max_x509_candidate_paths,
            crate::hard_limits::X509_CANDIDATE_PATH_CEILING,
        )
    }
}

/// Whether an `XMLDSig` operation evaluates Manifest references. Verification
/// requires original authenticated coverage; signing populates direct Object/Manifest digests.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum ManifestProcessing {
    /// Leave Manifest reference values untouched and perform no Manifest work.
    #[default]
    Ignore,
    /// Evaluate Manifest references under the operation's shared resource policy.
    Process,
}

/// Whether a detached Reference may be completed with a digest the caller
/// computed over the payload it paired, instead of bytes streamed through the
/// selected provider. The result records which happened.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DetachedDigestAttestation {
    /// Only bytes digested by this operation complete a detached Reference.
    #[default]
    Forbidden,
    /// A caller-attested digest completes a Reference with no transforms.
    Accepted,
}

/// How the RFC 3161 tokens of a signature are read.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TimestampTokenEncoding {
    /// Each token holds to its declared encoding, DER when it declares none
    /// (EN 319 132-1 §5.1.3).
    #[default]
    Declared,
    /// RFC 5652 BER. A level then asserts nothing about EN 319 132-1 §5.1.3.
    Ber,
}

/// The `XAdES` syntaxes a signature's qualifying properties may use, each
/// variant admitting everything the one before it does; the order is that
/// widening, so the narrower of two policies is the lesser.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum XadesSyntax {
    /// ETSI EN 319 132-1 only: the `http://uri.etsi.org/01903/v1.3.2#`
    /// properties with their `v1.4.1` additions.
    #[default]
    En319132,
    /// Also ETSI TS 101 903 V1.2.2: its namespace and `SignedProperties`
    /// reference type (TS 101 903 V1.2.2 §5, §6.3.1), as signatures made
    /// before EN 319 132-1 carry them.
    /// <https://www.etsi.org/deliver/etsi_ts/101900_101999/101903/01.02.02_60/ts_101903v010202p.pdf>
    WithTs101903V122,
    /// Also the historical vocabularies, whether an operation names one or
    /// reads whichever the properties use: ETSI TS 101 903 V1.1.1 and the
    /// TS 103 171 profile of V1.3.2, whose `SigningCertificate` EN 319 132-1
    /// replaced (§5.2.2).
    WithHistoricalVocabularies,
}

/// Values a request may select for its own operation in place of the
/// policy's: a caller's compatibility option (a libxmlsec1 context flag)
/// takes effect only when the policy lists the value here, so a request
/// never reaches a mode the deployment did not admit.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestSelections {
    /// Same-document ID semantics a request may select.
    pub same_document_id_semantics: BTreeSet<SameDocumentIdSemantics>,
    /// ECDSA `SignatureValue` encodings a request may select.
    pub ecdsa_signature_value_encodings: BTreeSet<EcdsaSignatureValueEncoding>,
    /// RSASSA-PKCS1-v1_5 `DigestInfo` encodings a verification request may
    /// select.
    pub rsa_pkcs1_digest_infos: BTreeSet<RsaPkcs1DigestInfo>,
    /// Manifest processing a request may select.
    pub manifest_processing: BTreeSet<ManifestProcessing>,
    /// OPC relationship editions a request may select.
    pub opc_relationship_editions: BTreeSet<OpcRelationshipEdition>,
}

#[cfg(feature = "xmldsig")]
impl RequestSelections {
    /// Every value libxmlsec1's context flags select.
    #[must_use]
    pub fn libxmlsec1() -> Self {
        Self {
            same_document_id_semantics: BTreeSet::from([SameDocumentIdSemantics::XmlSecVisa3d]),
            ecdsa_signature_value_encodings: BTreeSet::from([
                EcdsaSignatureValueEncoding::XmlSecAsn1Der,
            ]),
            rsa_pkcs1_digest_infos: BTreeSet::from([RsaPkcs1DigestInfo::AbsentParametersAccepted]),
            manifest_processing: BTreeSet::from([
                ManifestProcessing::Ignore,
                ManifestProcessing::Process,
            ]),
            opc_relationship_editions: BTreeSet::from([OpcRelationshipEdition::XmlSecHistorical]),
        }
    }

    /// The selections both `self` and `other` admit.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            same_document_id_semantics: self
                .same_document_id_semantics
                .intersection(&other.same_document_id_semantics)
                .copied()
                .collect(),
            ecdsa_signature_value_encodings: self
                .ecdsa_signature_value_encodings
                .intersection(&other.ecdsa_signature_value_encodings)
                .copied()
                .collect(),
            rsa_pkcs1_digest_infos: self
                .rsa_pkcs1_digest_infos
                .intersection(&other.rsa_pkcs1_digest_infos)
                .copied()
                .collect(),
            manifest_processing: self
                .manifest_processing
                .intersection(&other.manifest_processing)
                .copied()
                .collect(),
            opc_relationship_editions: self
                .opc_relationship_editions
                .intersection(&other.opc_relationship_editions)
                .copied()
                .collect(),
        }
    }

    /// `selected` when it is `current` or the policy lists it.
    fn admit<T: Ord + Copy>(
        listed: &BTreeSet<T>,
        current: T,
        selected: T,
        setting: &'static str,
    ) -> Result<T, PolicyViolation> {
        if selected == current || listed.contains(&selected) {
            Ok(selected)
        } else {
            Err(PolicyViolation::RequestSelection { setting })
        }
    }
}

/// Applies a request's selections to an `XMLDSig` operation policy.
#[cfg(feature = "xmldsig")]
macro_rules! select_methods {
    ($policy:ty) => {
        impl $policy {
            /// Selects `semantics` for this request's same-document IDs.
            ///
            /// # Errors
            /// [`PolicyViolation::RequestSelection`] when the policy does not
            /// list it.
            pub fn select_same_document_id_semantics(
                &mut self,
                semantics: SameDocumentIdSemantics,
            ) -> Result<(), PolicyViolation> {
                self.transforms.same_document_id_semantics = RequestSelections::admit(
                    &self.request_selections.same_document_id_semantics,
                    self.transforms.same_document_id_semantics,
                    semantics,
                    "same_document_id_semantics",
                )?;
                Ok(())
            }

            /// Selects `encoding` for this request's ECDSA signature values.
            ///
            /// # Errors
            /// [`PolicyViolation::RequestSelection`] when the policy does not
            /// list it.
            pub fn select_ecdsa_signature_value_encoding(
                &mut self,
                encoding: EcdsaSignatureValueEncoding,
            ) -> Result<(), PolicyViolation> {
                self.ecdsa_signature_value_encoding = RequestSelections::admit(
                    &self.request_selections.ecdsa_signature_value_encodings,
                    self.ecdsa_signature_value_encoding,
                    encoding,
                    "ecdsa_signature_value_encoding",
                )?;
                Ok(())
            }

            /// Selects `processing` for this request's Manifests.
            ///
            /// # Errors
            /// [`PolicyViolation::RequestSelection`] when the policy does not
            /// list it.
            pub fn select_manifest_processing(
                &mut self,
                processing: ManifestProcessing,
            ) -> Result<(), PolicyViolation> {
                self.manifest_processing = RequestSelections::admit(
                    &self.request_selections.manifest_processing,
                    self.manifest_processing,
                    processing,
                    "manifest_processing",
                )?;
                Ok(())
            }

            /// Selects `edition` for this request's OPC relationship transforms.
            ///
            /// # Errors
            /// [`PolicyViolation::RequestSelection`] when the policy does not
            /// list it.
            pub fn select_opc_relationship_edition(
                &mut self,
                edition: OpcRelationshipEdition,
            ) -> Result<(), PolicyViolation> {
                self.transforms.opc_relationship_edition = RequestSelections::admit(
                    &self.request_selections.opc_relationship_editions,
                    self.transforms.opc_relationship_edition,
                    edition,
                    "opc_relationship_edition",
                )?;
                Ok(())
            }
        }
    };
}

#[cfg(feature = "xmldsig")]
select_methods!(VerificationPolicy);

#[cfg(feature = "xmldsig")]
impl VerificationPolicy {
    /// Selects `digest_info` for this request's RSASSA-PKCS1-v1_5 signature
    /// values.
    ///
    /// # Errors
    /// [`PolicyViolation::RequestSelection`] when the policy does not list it.
    pub fn select_rsa_pkcs1_digest_info(
        &mut self,
        digest_info: RsaPkcs1DigestInfo,
    ) -> Result<(), PolicyViolation> {
        self.rsa_pkcs1_digest_info = RequestSelections::admit(
            &self.request_selections.rsa_pkcs1_digest_infos,
            self.rsa_pkcs1_digest_info,
            digest_info,
            "rsa_pkcs1_digest_info",
        )?;
        Ok(())
    }
}
#[cfg(feature = "xmldsig")]
select_methods!(SigningPolicy);

/// Immutable policy snapshot for `XMLDSig` verification.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Default)]
pub struct VerificationPolicy {
    /// Explicitly authorized lifetime; checked again at operation entry.
    pub validity: Option<PolicyValidity>,
    /// XML Security requirements, not application protocol validation.
    pub signature_constraints: SignatureConstraints,
    /// Shared key-establishment permissions and cumulative operation limits.
    pub key_establishment: KeyEstablishmentPolicy,
    /// Family permission selected by the caller, never derived from document input.
    /// Legacy hashes additionally require the independent key-trust permission.
    pub parameterized_rsa_pss: RsaPssPermission,
    /// Exact signature methods, supplemented by `parameterized_rsa_pss`.
    /// `None` accepts every implemented method subject to
    /// independent gates such as [`KeyTrustPolicy::allowed_legacy_signature_algorithms`].
    pub signature_algorithms: Option<BTreeSet<SignatureAlgorithm>>,
    /// Signature methods withdrawn by a [`Denials`] layer. Each withdraws every
    /// method of its URI, whatever its parameters, before any grant applies.
    pub denied_signature_algorithms: BTreeSet<SignatureAlgorithm>,
    /// Allowed reference digest methods; `None` accepts every implemented method.
    pub digest_algorithms: Option<BTreeSet<DigestAlgorithm>>,
    /// HMAC secret and output-length requirements.
    pub hmac: HmacPolicy,
    /// Required ECDSA `SignatureValue` wire representation.
    pub ecdsa_signature_value_encoding: EcdsaSignatureValueEncoding,
    /// `DigestInfo` encodings an RSASSA-PKCS1-v1_5 signature value may carry.
    pub rsa_pkcs1_digest_info: RsaPkcs1DigestInfo,
    /// Key and certificate trust rules.
    pub key_trust: KeyTrustPolicy,
    /// `KeyInfo` source permissions.
    pub key_sources: KeySourcePolicy,
    /// Reference and key-retrieval URI permissions.
    pub uris: UriPolicy,
    /// Transform and canonicalization permissions.
    pub transforms: TransformPolicy,
    /// Whether authenticated Manifest references are processed.
    pub manifest_processing: ManifestProcessing,
    /// Values a request may select in place of the policy's.
    pub request_selections: RequestSelections,
    /// Whether a caller-attested digest may complete a detached Reference.
    pub detached_digest_attestation: DetachedDigestAttestation,
    /// How the signature's timestamp tokens are read.
    pub timestamp_token_encoding: TimestampTokenEncoding,
    /// The `XAdES` syntaxes the signature's qualifying properties may use.
    pub xades_syntax: XadesSyntax,
    /// XML parser rules.
    pub xml: XmlInputPolicy,
    /// Resource ceilings.
    pub resources: ResourcePolicy,
}

#[cfg(feature = "xmldsig")]
impl VerificationPolicy {
    /// Whether verification admits the digest method `algorithm`.
    ///
    /// # Errors
    /// [`PolicyViolation::Algorithm`] for a method the policy excludes.
    pub fn check_digest_algorithm(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), PolicyViolation> {
        if self
            .digest_algorithms
            .as_ref()
            .map_or(!algorithm.requires_explicit_permission(), |allowed| {
                allowed.contains(&algorithm)
            })
        {
            Ok(())
        } else {
            Err(PolicyViolation::Algorithm {
                operation: "verification",
                algorithm: algorithm.uri().to_owned(),
            })
        }
    }
    /// Validate the complete snapshot against implementation hard ceilings.
    ///
    /// # Errors
    /// Returns expired/invalid authorization, contradictory target trust, or
    /// invalid resource, key-establishment, trust and HMAC configuration.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        if let Some(validity) = &self.validity {
            validity.validate_at(clock::authorization_time(self.key_trust.verification_time)?)?;
        }
        if self.signature_constraints != SignatureConstraints::General
            && self.key_trust.mode == VerificationTrustMode::CryptographicOnly
        {
            return Err(PolicyViolation::Configuration {
                reason: "target coverage requires trusted-key verification",
            });
        }
        self.resources.validate()?;
        self.key_establishment.validate()?;
        self.key_trust.validate()?;
        self.hmac.validate()
    }

    /// Admit an operation that verifies a signature value with a key the
    /// caller resolved, without expected targets: the snapshot itself, a
    /// signature profile (which needs targets the operation cannot check),
    /// the method, and the pre-resolved key source. Every such operation
    /// applies this one admission, so none of them bypasses a part of it.
    ///
    /// # Errors
    /// The snapshot's own violation, a profile that requires expected
    /// targets, a method the policy excludes, or
    /// [`PolicyViolation::KeyTrust`] when pre-resolved keys are disabled.
    pub fn check_supplied_key_verification(
        &self,
        algorithm: SignatureAlgorithm,
    ) -> Result<(), PolicyViolation> {
        self.validate()?;
        self.signature_constraints.require_targets(false)?;
        self.check_signature_algorithm(algorithm)?;
        if !self.key_sources.contains(KeySourceKind::PresetKey) {
            return Err(PolicyViolation::KeyTrust {
                reason: "pre-resolved verification keys are disabled",
            });
        }
        Ok(())
    }

    /// Enforce the signature algorithm after key resolution.
    ///
    /// # Errors
    /// Returns an `Algorithm` violation when exact, legacy or parameterized
    /// method permissions do not admit the requested signature method.
    pub fn check_signature_algorithm(
        &self,
        algorithm: SignatureAlgorithm,
    ) -> Result<(), PolicyViolation> {
        if denies(&self.denied_signature_algorithms, algorithm) {
            return Err(PolicyViolation::Algorithm {
                operation: "verification",
                algorithm: algorithm.uri().to_owned(),
            });
        }
        if (matches!(algorithm, SignatureAlgorithm::PostQuantum(_))
            || algorithm.requires_explicit_permission())
            && !self
                .signature_algorithms
                .as_ref()
                .is_some_and(|allowed| allowed.contains(&algorithm))
        {
            return Err(PolicyViolation::Algorithm {
                operation: "verification",
                algorithm: algorithm.uri().to_owned(),
            });
        }
        if (algorithm.uses_legacy_pss_hash()
            || matches!(
                algorithm,
                SignatureAlgorithm::RsaSha1
                    | SignatureAlgorithm::DsaSha1
                    | SignatureAlgorithm::HmacSha1
                    | SignatureAlgorithm::EcdsaSha1
            ))
            && !self
                .key_trust
                .allowed_legacy_signature_algorithms
                .contains(&algorithm)
            && !self.key_trust.parameterized_rsa_pss.permits(algorithm)
        {
            return Err(PolicyViolation::Algorithm {
                operation: "verification",
                algorithm: algorithm.uri().to_string(),
            });
        }
        if self
            .signature_algorithms
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&algorithm))
            && !self.parameterized_rsa_pss.permits(algorithm)
        {
            return Err(PolicyViolation::Algorithm {
                operation: "verification",
                algorithm: algorithm.uri().to_string(),
            });
        }
        Ok(())
    }
}

/// Immutable policy snapshot for `XMLDSig` signing.
#[cfg(feature = "xmldsig")]
#[derive(Debug, Clone, Default)]
pub struct SigningPolicy {
    /// Explicitly authorized lifetime; checked again at operation entry.
    pub validity: Option<PolicyValidity>,
    /// XML Security requirements, not application protocol validation.
    pub signature_constraints: SignatureConstraints,
    /// Shared key-establishment permissions and cumulative operation limits.
    pub key_establishment: KeyEstablishmentPolicy,
    /// Explicit parameterized RSA-PSS family permission, including legacy hashes.
    pub parameterized_rsa_pss: RsaPssPermission,
    /// Exact signing methods, supplemented by `parameterized_rsa_pss`.
    /// `None` uses the implemented secure defaults.
    pub signature_algorithms: Option<BTreeSet<SignatureAlgorithm>>,
    /// Signature methods withdrawn by a [`Denials`] layer. Each withdraws every
    /// method of its URI, whatever its parameters, before any grant applies.
    pub denied_signature_algorithms: BTreeSet<SignatureAlgorithm>,
    /// Verify-only methods (SHA-1 and weaker families) that policy
    /// compilation accepts in `signature_algorithms`: a compiled policy lists
    /// one for signing only when it is named here too. Empty by default; a
    /// compatibility boundary that signs as libxmlsec1 does names them here.
    pub verify_only_signature_algorithms: BTreeSet<SignatureAlgorithm>,
    /// Allowed reference digest methods; `None` uses the implemented secure defaults.
    pub digest_algorithms: Option<BTreeSet<DigestAlgorithm>>,
    /// HMAC secret and output-length requirements.
    pub hmac: HmacPolicy,
    /// ECDSA `SignatureValue` wire representation emitted by signing.
    pub ecdsa_signature_value_encoding: EcdsaSignatureValueEncoding,
    /// RSA requirements enforced before producing a signature.
    pub rsa_keys: RsaKeyPolicy,
    /// DSA requirements enforced before producing a signature.
    pub dsa_keys: DsaKeyPolicy,
    /// Reference URI permissions. External URIs resolve only from caller-supplied
    /// request bytes and never enable filesystem or network access.
    pub uris: UriPolicy,
    /// Transform and canonicalization permissions.
    pub transforms: TransformPolicy,
    /// Whether direct `<Object>/<Manifest>` reference digests are populated.
    pub manifest_processing: ManifestProcessing,
    /// Values a request may select in place of the policy's.
    pub request_selections: RequestSelections,
    /// XML parser rules.
    pub xml: XmlInputPolicy,
    /// Resource ceilings.
    pub resources: ResourcePolicy,
}

#[cfg(feature = "xmldsig")]
impl SigningPolicy {
    /// Validate the complete snapshot before signing work begins.
    ///
    /// # Errors
    /// Returns expired/invalid authorization or invalid resource,
    /// key-establishment, RSA, DSA and HMAC configuration.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        if let Some(validity) = &self.validity {
            validity.validate_at(clock::authorization_time(None)?)?;
        }
        self.resources.validate()?;
        self.key_establishment.validate()?;
        self.rsa_keys.validate()?;
        self.dsa_keys.validate()?;
        self.hmac.validate()
    }

    /// Whether this policy admits signing with `algorithm`: the explicit
    /// method list or the parameterized RSA-PSS permission, and the
    /// method's own signing permission.
    ///
    /// # Errors
    /// [`PolicyViolation::Algorithm`] for a method the policy does not
    /// admit for signing.
    pub fn check_signature_algorithm(
        &self,
        algorithm: SignatureAlgorithm,
    ) -> Result<(), PolicyViolation> {
        if denies(&self.denied_signature_algorithms, algorithm) {
            return Err(PolicyViolation::Algorithm {
                operation: "signing",
                algorithm: algorithm.uri().to_owned(),
            });
        }
        if self.parameterized_rsa_pss.permits(algorithm) {
            return Ok(());
        }
        check_signing_algorithm(
            self.signature_algorithms.as_ref(),
            algorithm,
            algorithm.signing_allowed(),
            algorithm.uri(),
        )
    }

    /// Whether signing admits the digest method `algorithm`.
    ///
    /// # Errors
    /// [`PolicyViolation::Algorithm`] for a method the policy excludes.
    pub fn check_digest_algorithm(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_signing_algorithm(
            self.digest_algorithms.as_ref(),
            algorithm,
            algorithm.signing_allowed(),
            algorithm.uri(),
        )
    }
}

/// Whether `denied` withdraws `algorithm`: a denial names a method by its URI,
/// and the RSA-PSS URI carries every parameterization (RFC 9231 2.3.10).
/// <https://www.rfc-editor.org/rfc/rfc9231#section-2.3.10>
#[cfg(feature = "xmldsig")]
fn denies(denied: &BTreeSet<SignatureAlgorithm>, algorithm: SignatureAlgorithm) -> bool {
    let uri = algorithm.uri();
    denied.iter().any(|method| method.uri() == uri)
}

#[cfg(feature = "xmldsig")]
fn check_signing_algorithm<T: Copy + Ord>(
    allowlist: Option<&BTreeSet<T>>,
    algorithm: T,
    default_allowed: bool,
    uri: &str,
) -> Result<(), PolicyViolation> {
    if allowlist.map_or(default_allowed, |allowed| allowed.contains(&algorithm)) {
        Ok(())
    } else {
        Err(PolicyViolation::Algorithm {
            operation: "signing",
            algorithm: uri.to_owned(),
        })
    }
}

/// Enforce the shared content-cipher permission contract before dispatch.
#[cfg(feature = "xmlenc")]
pub(crate) fn check_content_algorithm(
    allowlist: Option<&BTreeSet<DataEncryptionAlgorithm>>,
    algorithm: DataEncryptionAlgorithm,
    operation: &'static str,
) -> Result<(), PolicyViolation> {
    if allowlist.map_or(!algorithm.requires_explicit_permission(), |allowed| {
        allowed.contains(&algorithm)
    }) {
        Ok(())
    } else {
        Err(PolicyViolation::Algorithm {
            operation,
            algorithm: algorithm.uri().to_owned(),
        })
    }
}

/// Immutable policy snapshot for `XMLEnc` encryption.
#[cfg(feature = "xmlenc")]
#[derive(Debug, Clone, Default)]
pub struct EncryptionPolicy {
    /// Explicitly authorized lifetime; checked again at operation entry.
    pub validity: Option<PolicyValidity>,
    /// Allowed content-encryption algorithms.
    pub data_algorithms: Option<BTreeSet<DataEncryptionAlgorithm>>,
    /// Allowed RSA key-transport algorithms.
    pub key_transport_algorithms: Option<BTreeSet<KeyTransportAlgorithm>>,
    /// Allowed symmetric key-wrap algorithms.
    pub key_wrap_algorithms: Option<BTreeSet<KeyWrapAlgorithm>>,
    /// Allowed OAEP digest algorithms.
    pub oaep_digests: Option<BTreeSet<OaepDigestAlgorithm>>,
    /// RSA requirements enforced when producing OAEP key transport.
    pub rsa_keys: RsaKeyPolicy,
    /// URI-class permissions for a resource an encryption reads by URI and
    /// for the indirect key references of the key it encrypts with.
    pub uris: UriPolicy,
    /// Shared agreement/KDF permission and cumulative work requirements.
    pub key_establishment: KeyEstablishmentPolicy,
    /// XML parser rules.
    pub xml: XmlInputPolicy,
    /// Resource ceilings.
    pub resources: ResourcePolicy,
}

#[cfg(feature = "xmlenc")]
impl EncryptionPolicy {
    /// Validate the complete snapshot before outbound encryption work begins.
    ///
    /// # Errors
    /// Returns expired/invalid authorization or invalid resource,
    /// key-establishment and RSA configuration.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        if let Some(validity) = &self.validity {
            validity.validate_at(clock::authorization_time(None)?)?;
        }
        self.resources.validate()?;
        self.key_establishment.validate()?;
        self.rsa_keys.validate()
    }

    /// Check whether content may be encrypted with `algorithm`.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for an algorithm the snapshot
    /// does not admit.
    pub fn check_data_algorithm(
        &self,
        algorithm: DataEncryptionAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_content_algorithm(self.data_algorithms.as_ref(), algorithm, "encryption")
    }

    /// Check whether keys may be wrapped with `algorithm`.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for a wrap the snapshot does not
    /// admit.
    pub fn check_key_wrap_algorithm(
        &self,
        algorithm: KeyWrapAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_key_wrap(self.key_wrap_algorithms.as_ref(), algorithm, "encryption")
    }

    /// Check whether keys may be transported with `algorithm`.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for a transport the snapshot
    /// does not admit.
    pub fn check_key_transport_algorithm(
        &self,
        algorithm: KeyTransportAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_key_transport(
            self.key_transport_algorithms.as_ref(),
            algorithm,
            "encryption",
        )
    }
}

/// The shared key-transport permission contract: without an allowlist, only
/// transports that need no explicit permission are admitted. Composition and
/// enforcement both decide by it.
#[cfg(feature = "xmlenc")]
pub(crate) fn key_transport_allowed(
    allowlist: Option<&BTreeSet<KeyTransportAlgorithm>>,
    algorithm: KeyTransportAlgorithm,
) -> bool {
    allowlist.map_or(!algorithm.requires_explicit_permission(), |allowed| {
        allowed.contains(&algorithm)
    })
}

/// The shared key-wrap permission contract, as [`key_transport_allowed`].
#[cfg(feature = "xmlenc")]
pub(crate) fn key_wrap_allowed(
    allowlist: Option<&BTreeSet<KeyWrapAlgorithm>>,
    algorithm: KeyWrapAlgorithm,
) -> bool {
    allowlist.map_or(!algorithm.requires_explicit_permission(), |allowed| {
        allowed.contains(&algorithm)
    })
}

/// Enforce [`key_transport_allowed`].
#[cfg(feature = "xmlenc")]
fn check_key_transport(
    allowlist: Option<&BTreeSet<KeyTransportAlgorithm>>,
    algorithm: KeyTransportAlgorithm,
    operation: &'static str,
) -> Result<(), PolicyViolation> {
    if !key_transport_allowed(allowlist, algorithm) {
        return Err(PolicyViolation::Algorithm {
            operation,
            algorithm: algorithm.uri().to_owned(),
        });
    }
    Ok(())
}

/// Enforce [`key_wrap_allowed`].
#[cfg(feature = "xmlenc")]
fn check_key_wrap(
    allowlist: Option<&BTreeSet<KeyWrapAlgorithm>>,
    algorithm: KeyWrapAlgorithm,
    operation: &'static str,
) -> Result<(), PolicyViolation> {
    if !key_wrap_allowed(allowlist, algorithm) {
        return Err(PolicyViolation::Algorithm {
            operation,
            algorithm: algorithm.uri().to_owned(),
        });
    }
    Ok(())
}

/// Immutable policy snapshot for `XMLEnc` decryption.
#[cfg(feature = "xmlenc")]
#[derive(Debug, Clone, Default)]
pub struct DecryptionPolicy {
    /// Explicitly authorized lifetime; checked again at operation entry.
    pub validity: Option<PolicyValidity>,
    /// URI-class permissions for ciphertext and indirect key references.
    pub uris: UriPolicy,
    /// Shared transform permissions and same-document reference semantics.
    pub transforms: TransformPolicy,
    /// Allowed content-decryption algorithms.
    pub data_algorithms: Option<BTreeSet<DataEncryptionAlgorithm>>,
    /// Allowed RSA key-transport algorithms accepted on input.
    pub key_transport_algorithms: Option<BTreeSet<KeyTransportAlgorithm>>,
    /// Allowed symmetric key-wrap algorithms accepted on input.
    pub key_wrap_algorithms: Option<BTreeSet<KeyWrapAlgorithm>>,
    /// Allowed OAEP digest algorithms accepted on input.
    pub oaep_digests: Option<BTreeSet<OaepDigestAlgorithm>>,
    /// RSA requirements enforced before OAEP recovery; defaults to 2048 bits.
    /// Legacy input requires an explicit caller-selected lower minimum.
    pub rsa_keys: RsaKeyPolicy,
    /// Shared agreement/KDF permission and cumulative work requirements.
    pub key_establishment: KeyEstablishmentPolicy,
    /// XML parser rules.
    pub xml: XmlInputPolicy,
    /// Whether the `ReferenceList` of a key keeps it from what it does not name.
    pub reference_list_association: ReferenceListAssociation,
    /// Resource ceilings.
    pub resources: ResourcePolicy,
    /// Values a decryption request may select in place of the policy's.
    pub request_selections: DecryptionRequestSelections,
}

/// What the `ReferenceList` of an `EncryptedKey` or `DerivedKey` decides for
/// an `EncryptedData` or wrapped key it does not name, while it names others.
#[cfg(feature = "xmlenc")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReferenceListAssociation {
    /// The key is not used: XML Encryption 1.1 sections 3.5.1, 3.5.2 and 3.6
    /// define the list as the objects encrypted under the key. A caller that
    /// recovers keys itself, as the C library does, asks
    /// [`crate::xmlenc::ReferenceList::admits`].
    #[default]
    Required,
    /// The key is used when no key source the lists allow yields a key, or
    /// when none of the keys they yield decrypts authenticated content,
    /// whether it fails to authenticate it or its provider cannot run it.
    /// libxmlsec1 skips the list, so it decrypts with such a key.
    ///
    /// The order covers the sources offered to the operation. The C library
    /// offers one key, from the first `KeyInfo` child that yields one, as
    /// libxmlsec1 does; a later child is not read, whatever its list names.
    Preferred,
}

/// The [`RequestSelections`] that apply to decryption: a caller's
/// compatibility option takes effect only when the policy lists its value.
#[cfg(feature = "xmlenc")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecryptionRequestSelections {
    /// OPC relationship editions a `CipherReference` request may select.
    pub opc_relationship_editions: BTreeSet<OpcRelationshipEdition>,
}

#[cfg(feature = "xmlenc")]
impl DecryptionRequestSelections {
    /// Every value libxmlsec1's context flags select.
    #[must_use]
    pub fn libxmlsec1() -> Self {
        Self {
            opc_relationship_editions: BTreeSet::from([OpcRelationshipEdition::XmlSecHistorical]),
        }
    }

    /// The selections both `self` and `other` admit.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            opc_relationship_editions: self
                .opc_relationship_editions
                .intersection(&other.opc_relationship_editions)
                .copied()
                .collect(),
        }
    }
}

#[cfg(feature = "xmlenc")]
impl DecryptionPolicy {
    /// Selects `edition` for this request's OPC relationship transforms.
    ///
    /// # Errors
    /// [`PolicyViolation::RequestSelection`] when the policy does not list it.
    pub fn select_opc_relationship_edition(
        &mut self,
        edition: OpcRelationshipEdition,
    ) -> Result<(), PolicyViolation> {
        self.transforms.opc_relationship_edition = RequestSelections::admit(
            &self.request_selections.opc_relationship_editions,
            self.transforms.opc_relationship_edition,
            edition,
            "opc_relationship_edition",
        )?;
        Ok(())
    }

    /// Validate the complete snapshot before inbound decryption work begins.
    ///
    /// # Errors
    /// Returns expired/invalid authorization or invalid resource,
    /// key-establishment and RSA configuration.
    pub fn validate(&self) -> Result<(), PolicyViolation> {
        if let Some(validity) = &self.validity {
            validity.validate_at(clock::authorization_time(None)?)?;
        }
        self.resources.validate()?;
        self.key_establishment.validate()?;
        self.rsa_keys.validate()
    }

    /// Check whether content may be decrypted with `algorithm`.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for an algorithm the snapshot
    /// does not admit.
    pub fn check_data_algorithm(
        &self,
        algorithm: DataEncryptionAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_content_algorithm(self.data_algorithms.as_ref(), algorithm, "decryption")
    }

    /// Check whether keys wrapped with `algorithm` may be unwrapped.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for a wrap the snapshot does not
    /// admit.
    pub fn check_key_wrap_algorithm(
        &self,
        algorithm: KeyWrapAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_key_wrap(self.key_wrap_algorithms.as_ref(), algorithm, "decryption")
    }

    /// Check whether keys transported with `algorithm` may be recovered.
    ///
    /// # Errors
    /// Returns [`PolicyViolation::Algorithm`] for a transport the snapshot
    /// does not admit.
    pub fn check_key_transport_algorithm(
        &self,
        algorithm: KeyTransportAlgorithm,
    ) -> Result<(), PolicyViolation> {
        check_key_transport(
            self.key_transport_algorithms.as_ref(),
            algorithm,
            "decryption",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "xmlenc")]
    #[test]
    fn key_name_semantics_keep_or_trim_the_padding() {
        // The specification keeps every character of a key name; libxmlsec1
        // removes C white space at both ends, whatever text node it is in,
        // and keeps white space inside the name.
        let spec = KeyNameSemantics::Specification;
        let trim = KeyNameSemantics::Libxmlsec1;
        assert_eq!(spec.name(" \tkey name\r\n"), " \tkey name\r\n");
        assert_eq!(trim.name(" \tkey name\x0b\x0c\r\n"), "key name");
        assert_eq!(trim.owned_name("\u{a0}key\u{a0}".into()), "\u{a0}key\u{a0}");
        assert!(spec.carries(["key ", "name"].into_iter(), "key name"));
        assert!(!spec.carries([" key name"].into_iter(), "key name"));
        assert!(!spec.carries(["key name "].into_iter(), "key name"));
        assert!(trim.carries([" \n", " key ", "name", "\t "].into_iter(), "key name"));
        assert!(!trim.carries([" key namex "].into_iter(), "key name"));
        assert!(!trim.carries([" key "].into_iter(), "key name"));
    }

    #[cfg(all(feature = "legacy-algorithms", feature = "xmldsig"))]
    #[test]
    fn legacy_digest_permission_is_explicit_and_operation_local() {
        // Capability does not imply acceptance, and permission for one digest
        // or operation must never enable another digest or operation.
        for algorithm in [DigestAlgorithm::Md5, DigestAlgorithm::Ripemd160] {
            assert!(
                VerificationPolicy::default()
                    .check_digest_algorithm(algorithm)
                    .is_err()
            );
            assert!(
                SigningPolicy::default()
                    .check_digest_algorithm(algorithm)
                    .is_err()
            );
            let verification = VerificationPolicy {
                digest_algorithms: Some(BTreeSet::from([algorithm])),
                ..VerificationPolicy::default()
            };
            let signing = SigningPolicy {
                digest_algorithms: Some(BTreeSet::from([algorithm])),
                ..SigningPolicy::default()
            };
            assert!(verification.check_digest_algorithm(algorithm).is_ok());
            assert!(signing.check_digest_algorithm(algorithm).is_ok());
            assert!(
                verification
                    .check_digest_algorithm(DigestAlgorithm::Sha256)
                    .is_err()
            );
            assert!(
                signing
                    .check_digest_algorithm(DigestAlgorithm::Sha256)
                    .is_err()
            );
        }
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn certificate_permissions_keep_exact_pss_and_compatibility_distinct() {
        use crate::provider::X509SignatureAlgorithm;
        use crate::xmldsig::{DigestAlgorithm, PqAlgorithm};
        // Compatibility permission cannot impose an arbitrary PSS salt list;
        // exact allowlists must still distinguish every parameter tuple.
        let exact = X509SignatureAlgorithm::RsaPss {
            digest: DigestAlgorithm::Sha256,
            mgf_digest: DigestAlgorithm::Sha256,
            salt_len: 32,
        };
        let allowed = CertificateSignatureAlgorithms::Allowlist(BTreeSet::from([exact]));
        assert!(
            KeyTrustPolicy::check_certificate_signature_algorithm(exact, Some(&allowed)).is_ok()
        );
        for salt_len in [0, 17, 64, 255] {
            let method = X509SignatureAlgorithm::RsaPss {
                digest: DigestAlgorithm::Sha256,
                mgf_digest: DigestAlgorithm::Sha256,
                salt_len,
            };
            assert!(
                KeyTrustPolicy::check_certificate_signature_algorithm(method, Some(&allowed))
                    .is_err()
            );
            assert!(
                KeyTrustPolicy::check_certificate_signature_algorithm(
                    method,
                    Some(&CertificateSignatureAlgorithms::AllSupported)
                )
                .is_ok()
            );
        }
        let pq = X509SignatureAlgorithm::PostQuantum(PqAlgorithm::MlDsa44);
        assert!(KeyTrustPolicy::check_certificate_signature_algorithm(pq, None).is_err());
        assert!(
            KeyTrustPolicy::check_certificate_signature_algorithm(
                pq,
                Some(&CertificateSignatureAlgorithms::AllSupported)
            )
            .is_ok()
        );
    }

    #[test]
    fn resource_policy_cannot_exceed_implementation_ceiling() {
        let policy = ResourcePolicy {
            max_xml_nodes: 1_000_001,
            ..ResourcePolicy::default()
        };
        assert!(matches!(
            policy.validate(),
            Err(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_NODES,
                maximum: 1_000_000,
                actual: 1_000_001,
            })
        ));
    }

    #[test]
    fn xml_parse_work_policy_cannot_exceed_implementation_ceiling() {
        let policy = ResourcePolicy {
            max_xml_parse_work_bytes: crate::hard_limits::XML_PARSE_WORK_BYTE_CEILING
                .saturating_add(1),
            ..ResourcePolicy::default()
        };

        assert_eq!(
            policy.validate(),
            Err(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_PARSE_WORK_BYTES,
                maximum: crate::hard_limits::XML_PARSE_WORK_BYTE_CEILING,
                actual: crate::hard_limits::XML_PARSE_WORK_BYTE_CEILING.saturating_add(1),
            })
        );
    }

    /// One policy field: its resource name, hard ceiling and accessor.
    type ResourceCase = (&'static str, usize, fn(&mut ResourcePolicy) -> &mut usize);

    macro_rules! resource_cases {
        ($($resource:ident: $ceiling:expr => $field:ident;)*) => {
            &[$((resource_name::$resource, $ceiling, |p| &mut p.$field)),*]
        };
    }

    /// Each case accepts its ceiling and refuses one above it by name.
    fn assert_hard_ceilings(cases: &[ResourceCase]) {
        for &(resource, ceiling, field) in cases {
            let mut policy = ResourcePolicy::default();
            *field(&mut policy) = ceiling;
            assert_eq!(policy.validate(), Ok(()), "{resource} at its ceiling");
            let actual = ceiling + 1;
            *field(&mut policy) = actual;
            assert_eq!(
                policy.validate(),
                Err(PolicyViolation::ResourceLimit {
                    resource,
                    maximum: ceiling,
                    actual,
                }),
                "wrong hard-ceiling validation for {resource}",
            );
        }
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "the key import work ceiling fits usize on every supported target"
    )]
    fn every_resource_policy_field_obeys_its_hard_ceiling() {
        // Each public tuning knob is only a stricter operational limit; none
        // may raise the implementation's allocation ceiling. Exact diagnostics
        // also catch a field accidentally paired with another field's ceiling.
        use crate::hard_limits as limit;
        let key_import_work = usize::try_from(limit::KEY_IMPORT_KDF_WORK_CEILING)
            .expect("key import work ceiling fits supported 32-bit and 64-bit targets");
        assert_hard_ceilings(resource_cases! {
            X509_WORK: limit::X509_WORK_CEILING => max_x509_work;
            X509_WORKSPACE_BYTES: limit::X509_WORKSPACE_BYTE_CEILING => max_x509_workspace_bytes;
            XML_NODES: limit::XML_DOCUMENT_NODE_CEILING as usize => max_xml_nodes;
            XML_DEPTH: limit::XML_DOCUMENT_DEPTH_CEILING => max_xml_depth;
            XML_NAMESPACE_BINDINGS: limit::XML_NAMESPACE_BINDING_CEILING
                => max_xml_namespace_bindings;
            SIGNATURE_REFERENCES: limit::SIGNATURE_REFERENCE_CEILING => max_references;
            VERIFICATION_SIGNATURES: limit::VERIFICATION_SIGNATURE_CEILING => max_signatures;
            REFERENCE_TRANSFORMS: limit::REFERENCE_TRANSFORM_CEILING => max_transforms_per_reference;
            XML_BASE_COMPONENTS: limit::XML_BASE_COMPONENT_CEILING => max_xml_base_components;
            XML_BASE_RESOLUTION_BYTES: limit::XML_BASE_RESOLUTION_BYTE_CEILING
                => max_xml_base_resolution_bytes;
            CANONICALIZED_BYTES: limit::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING
                => max_canonicalized_bytes;
            EXTERNAL_RESOURCE_BYTES: limit::EXTERNAL_RESOURCE_BYTE_CEILING
                => max_external_resource_bytes;
            AGGREGATE_EXTERNAL_RESOURCE_BYTES: limit::EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING
                => max_external_resource_total_bytes;
            DETACHED_PAYLOAD_BYTES: limit::DETACHED_PAYLOAD_BYTE_CEILING
                => max_detached_payload_bytes;
            AGGREGATE_DETACHED_PAYLOAD_BYTES: limit::DETACHED_PAYLOAD_TOTAL_BYTE_CEILING
                => max_detached_payload_total_bytes;
            ENCRYPTION_PLAINTEXT_BYTES: limit::STREAMED_DOCUMENT_BYTE_CEILING
                => max_encryption_plaintext_bytes;
            XML_DOCUMENT: limit::XML_DOCUMENT_BYTE_CEILING => max_xml_document_bytes;
            XML_PARSE_WORK_BYTES: limit::XML_PARSE_WORK_BYTE_CEILING => max_xml_parse_work_bytes;
            ENCRYPTION_RECIPIENTS: limit::ENCRYPTION_RECIPIENT_CEILING => max_encryption_recipients;
            ENCRYPTION_REFERENCES: limit::ENCRYPTION_REFERENCE_CEILING => max_encryption_references;
            ENCRYPTION_METADATA_BYTES: limit::ENCRYPTION_METADATA_BYTE_CEILING
                => max_encryption_metadata_bytes;
            KEY_CANDIDATES: limit::KEY_CANDIDATE_CEILING => max_key_candidates;
            KEY_IMPORT_KDF_WORK: key_import_work => max_key_import_kdf_work;
            KEY_IMPORT_KDF_MEMORY: limit::KEY_IMPORT_KDF_MEMORY_CEILING
                => max_key_import_kdf_memory_bytes;
            KEY_INFO_REFERENCE_DEPTH: limit::KEY_INFO_REFERENCE_DEPTH_CEILING
                => max_key_info_reference_depth;
            KEY_INFO_CHILDREN: limit::KEY_INFO_CHILD_CEILING => max_key_info_children;
            X509_DATA_CHILDREN: limit::X509_DATA_CHILD_CEILING => max_x509_data_children;
            BASE64_TRANSFORM_INPUT_BYTES: limit::BASE64_TRANSFORM_INPUT_BYTE_CEILING
                => max_base64_transform_input_bytes;
            BASE64_TRANSFORM_OUTPUT_BYTES: limit::BASE64_TRANSFORM_OUTPUT_BYTE_CEILING
                => max_base64_transform_output_bytes;
            BIG_INTEGER_BYTES: limit::BIG_INTEGER_BYTE_CEILING => max_big_integer_bytes;
            BIG_INTEGER_TEXT_BYTES: limit::BIG_INTEGER_TEXT_BYTE_CEILING => max_big_integer_text_bytes;
            XPATH_EXPRESSIONS: limit::XPATH_EXPRESSION_COUNT_CEILING => max_xpath_expressions;
            XPATH_EXPRESSION_BYTES: limit::XPATH_EXPRESSION_BYTE_CEILING => max_xpath_expression_bytes;
            XPATH_EXPRESSION_COMPLEXITY: limit::XPATH_EXPRESSION_COMPLEXITY_CEILING
                => max_xpath_expression_complexity;
            XPATH_CONTEXT_EVALUATIONS: limit::XPATH_CONTEXT_EVALUATION_CEILING
                => max_xpath_context_evaluations;
            XPATH_EVALUATION_WORK: limit::XPATH_EVALUATION_WORK_CEILING
                => max_xpath_evaluation_work;
            XPATH_MIRROR_STRING_BYTES: limit::XPATH_MIRROR_STRING_BYTE_CEILING
                => max_xpath_mirror_string_bytes;
            XPATH_STRING_WORK_BYTES: limit::XPATH_STRING_WORK_BYTE_CEILING
                => max_xpath_string_work_bytes;
            XPATH_NAMESPACE_BINDINGS: limit::XPATH_NAMESPACE_BINDING_CEILING
                => max_xpath_namespace_bindings;
            XPATH_NAMESPACE_BYTES: limit::XPATH_NAMESPACE_BYTE_CEILING => max_xpath_namespace_bytes;
            XPATH_FILTERS: limit::XPATH_FILTER_COUNT_CEILING => max_xpath_filters;
            NODE_SET_FILTER_WORK: limit::NODE_SET_FILTER_WORK_CEILING => max_node_set_filter_work;
            OPC_PARAMETER_BYTES: limit::OPC_PARAMETER_BYTE_CEILING => max_opc_parameter_bytes;
            OPC_WORKSPACE_BYTES: limit::OPC_WORKSPACE_BYTE_CEILING => max_opc_workspace_bytes;
            RELATIONSHIP_SOURCE_IDS: limit::RELATIONSHIP_SOURCE_ID_CEILING
                => max_relationship_source_ids;
            RELATIONSHIP_DEPTH: limit::XML_DOCUMENT_DEPTH_CEILING => max_relationship_depth;
            NODE_SET_ENTRIES: limit::NODE_SET_ENTRY_CEILING => max_node_set_entries;
            NODE_SET_OWNED_STRING_BYTES: limit::NODE_SET_OWNED_STRING_BYTE_CEILING
                => max_node_set_owned_string_bytes;
            NODE_SET_CUMULATIVE_OWNED_STRING_BYTES:
                limit::NODE_SET_CUMULATIVE_OWNED_STRING_BYTE_CEILING
                => max_node_set_cumulative_owned_string_bytes;
            XSLT_WORK: limit::XSLT_WORK_CEILING => max_xslt_work;
            XSLT_WORKSPACE_BYTES: limit::XSLT_WORKSPACE_BYTE_CEILING => max_xslt_workspace_bytes;
            XSLT_OUTPUT_BYTES: limit::XSLT_OUTPUT_BYTE_CEILING => max_xslt_output_bytes;
            XSLT_RECURSION_DEPTH: limit::XSLT_RECURSION_DEPTH_CEILING => max_xslt_recursion_depth;
        });
    }

    #[test]
    fn every_streaming_limit_obeys_its_hard_ceiling() {
        // The limits of one-pass processing have ceilings of their own, apart
        // from those of a document held whole.
        use crate::hard_limits as limit;
        assert_hard_ceilings(resource_cases! {
            STREAMED_DOCUMENT_BYTES: limit::STREAMED_DOCUMENT_BYTE_CEILING
                => max_streamed_document_bytes;
            STREAMING_WORK_BYTES: limit::STREAMING_WORK_BYTE_CEILING => max_streaming_work_bytes;
            STREAMED_MARKUP_BYTES: limit::STREAMED_MARKUP_BYTE_CEILING => max_streamed_markup_bytes;
            STREAMED_PREFIX_BYTES: limit::STREAMED_PREFIX_BYTE_CEILING => max_streamed_prefix_bytes;
            STREAMED_ELEMENT_BYTES: limit::STREAMED_ELEMENT_BYTE_CEILING
                => max_streamed_element_bytes;
            DECRYPTION_STORAGE_BYTES: limit::DECRYPTION_STORAGE_BYTE_CEILING
                => max_decryption_storage_bytes;
        });
    }

    #[test]
    fn resource_policy_accepts_zero_as_a_deny_all_ceiling() {
        // Zero is a valid policy decision for resources that an operation can
        // avoid consuming; runtime checks must reject only actual non-zero use.
        let policy = ResourcePolicy {
            max_xml_nodes: 0,
            max_xml_depth: 0,
            max_xml_namespace_bindings: 0,
            max_references: 0,
            max_signatures: 0,
            max_transforms_per_reference: 0,
            max_xml_base_components: 0,
            max_xml_base_resolution_bytes: 0,
            max_canonicalized_bytes: 0,
            max_external_resource_bytes: 0,
            max_external_resource_total_bytes: 0,
            max_detached_payload_bytes: 0,
            max_detached_payload_total_bytes: 0,
            max_encryption_plaintext_bytes: 0,
            max_xml_document_bytes: 0,
            max_xml_parse_work_bytes: 0,
            max_streamed_document_bytes: 0,
            max_streaming_work_bytes: 0,
            max_streamed_markup_bytes: 0,
            max_streamed_prefix_bytes: 0,
            max_streamed_element_bytes: 0,
            max_decryption_storage_bytes: 0,
            max_encryption_recipients: 0,
            max_encryption_references: 0,
            max_encryption_metadata_bytes: 0,
            max_key_candidates: 0,
            max_x509_work: 0,
            max_x509_workspace_bytes: 0,
            max_key_import_kdf_work: 0,
            max_key_import_kdf_memory_bytes: 0,
            max_key_info_reference_depth: 0,
            max_key_info_children: 0,
            max_x509_data_children: 0,
            max_base64_transform_input_bytes: 0,
            max_base64_transform_output_bytes: 0,
            max_big_integer_bytes: 0,
            max_big_integer_text_bytes: 0,
            max_xpath_expressions: 0,
            max_xpath_expression_bytes: 0,
            max_xpath_expression_complexity: 0,
            max_xpath_context_evaluations: 0,
            max_xpath_evaluation_work: 0,
            max_xpath_mirror_string_bytes: 0,
            max_xpath_string_work_bytes: 0,
            max_xpath_namespace_bindings: 0,
            max_xpath_namespace_bytes: 0,
            max_xpath_filters: 0,
            max_node_set_filter_work: 0,
            max_node_set_entries: 0,
            max_node_set_owned_string_bytes: 0,
            max_node_set_cumulative_owned_string_bytes: 0,
            max_opc_workspace_bytes: 0,
            max_opc_parameter_bytes: 0,
            max_relationship_source_ids: 0,
            max_relationship_depth: 0,
            max_xslt_work: 0,
            max_xslt_workspace_bytes: 0,
            max_xslt_output_bytes: 0,
            max_xslt_recursion_depth: 0,
        };

        assert_eq!(policy.validate(), Ok(()));
    }

    #[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
    #[test]
    fn rsa_key_policy_enforces_structure_range_and_explicit_relaxation() {
        let secure = RsaKeyPolicy::default();
        assert!(matches!(
            secure.validate_components("test", &[0x80; 128], &[1, 0, 1]),
            Err(PolicyViolation::KeySize {
                minimum_bits: 2048,
                maximum_bits: 8192,
                actual_bits: 1024,
                ..
            })
        ));
        let mut short_2048_width = [0_u8; 256];
        short_2048_width[0] = 1;
        assert!(matches!(
            secure.validate_components("test", &short_2048_width, &[1, 0, 1]),
            Err(PolicyViolation::KeySize {
                minimum_bits: 2048,
                actual_bits: 2041,
                ..
            })
        ));
        assert!(matches!(
            secure.validate_components("test", &[1; 1025], &[1, 0, 1]),
            Err(PolicyViolation::KeySize {
                actual_bits: 8193,
                ..
            })
        ));
        assert!(matches!(
            secure.validate_components("test", &[0x80; 256], &[2]),
            Err(PolicyViolation::InvalidKeyMaterial { .. })
        ));
        assert_eq!(
            secure.validate_components("test", &[0x80; 256], &[0x80, 0, 0, 1]),
            Ok(256),
            "normalized RSA components encode the exponent as unsigned bytes"
        );

        let compatibility = RsaKeyPolicy {
            minimum_modulus_bits: 1024,
        };
        assert_eq!(
            compatibility.validate_components("test", &[0x80; 128], &[1, 0, 1]),
            Ok(128)
        );
        assert!(
            RsaKeyPolicy {
                minimum_modulus_bits: 2047,
            }
            .validate()
            .is_err()
        );
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    #[expect(
        clippy::expect_used,
        reason = "a zero chain depth is refused; acceptance is the test's failure"
    )]
    fn mandatory_x509_limits_report_the_nonzero_requirement() {
        // A lower-bound violation must not be reported as exceeding the upper
        // ceiling: that diagnostic points callers toward the wrong correction.
        let policy = KeyTrustPolicy {
            max_x509_chain_depth: 0,
            ..KeyTrustPolicy::default()
        };

        let error = policy.validate().expect_err("zero depth must be rejected");
        assert!(
            error.to_string().contains("must be nonzero"),
            "unexpected lower-bound diagnostic: {error}"
        );
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn custom_extended_key_purposes_require_valid_oid_arcs() {
        // The typed policy rejects impossible OIDs when the immutable snapshot
        // is validated instead of silently making the purpose unmatchable.
        let mut policy = KeyTrustPolicy::default();
        policy
            .allowed_extended_key_usages
            .insert(ExtendedKeyPurpose::Other(vec![1, 40, 7]));

        assert!(matches!(
            policy.validate(),
            Err(PolicyViolation::KeyTrust {
                reason: "custom extended key purposes must contain valid OID arcs",
            })
        ));
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn crl_checking_requires_x509_chain_validation() {
        // CRLs authenticate through the validated issuer path. Accepting this
        // combination would advertise a security control the resolver skips.
        let policy = KeyTrustPolicy {
            check_crls: true,
            ..KeyTrustPolicy::default()
        };

        assert!(matches!(
            policy.validate(),
            Err(PolicyViolation::KeyTrust {
                reason: "CRL checking requires X.509 chain validation"
            })
        ));
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn legacy_signature_algorithms_require_independent_policy_opt_ins() {
        let legacy = [
            SignatureAlgorithm::RsaSha1,
            SignatureAlgorithm::DsaSha1,
            SignatureAlgorithm::HmacSha1,
            SignatureAlgorithm::EcdsaSha1,
        ];
        let mut policy = VerificationPolicy::default();

        for algorithm in legacy {
            assert!(matches!(
                policy.check_signature_algorithm(algorithm),
                Err(PolicyViolation::Algorithm { .. })
            ));
            policy
                .key_trust
                .allowed_legacy_signature_algorithms
                .insert(algorithm);
            assert_eq!(policy.check_signature_algorithm(algorithm), Ok(()));
            policy
                .key_trust
                .allowed_legacy_signature_algorithms
                .remove(&algorithm);
        }
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn dsa_key_policy_enforces_configured_minimum_and_hard_ceiling() {
        let policy = DsaKeyPolicy::default();

        assert!(matches!(
            policy.validate_modulus_bits(1024),
            Err(PolicyViolation::KeySize {
                key_type: "DSA",
                minimum_bits: 2048,
                maximum_bits: 3072,
                actual_bits: 1024,
                ..
            })
        ));
        assert_eq!(policy.validate_modulus_bits(2048), Ok(()));
        assert!(matches!(
            policy.validate_modulus_bits(4096),
            Err(PolicyViolation::KeySize {
                key_type: "DSA",
                minimum_bits: 2048,
                maximum_bits: 3072,
                actual_bits: 4096,
                ..
            })
        ));
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn hmac_output_policy_cannot_weaken_the_xmldsig_floor() {
        // Caller policy may tighten but cannot weaken XMLDSig section 4.4.2:
        // truncation is at least 80 bits and at least half the digest width.
        let compatibility = HmacPolicy {
            minimum_key_bits: 40,
            minimum_output_bits: 40,
        };

        assert_eq!(
            compatibility.validate_output(SignatureAlgorithm::HmacSha1, 80),
            Ok(())
        );
        assert!(matches!(
            compatibility.validate_output(SignatureAlgorithm::HmacSha1, 72),
            Err(PolicyViolation::HmacOutputLength { minimum: 80, .. })
        ));
        assert!(matches!(
            compatibility.validate_output(SignatureAlgorithm::HmacSha256, 120),
            Err(PolicyViolation::HmacOutputLength { minimum: 128, .. })
        ));
    }

    #[cfg(feature = "xmldsig")]
    #[test]
    fn documented_xmldsig_limits_match_hard_limits() {
        // Public deployment guidance must change in the same commit as the
        // implementation ceilings from which these values are derived.
        let docs = include_str!("../docs/xmldsig.md");
        let mib = 1024 * 1024;
        assert!(docs.contains(&format!(
            "Individual resources are limited to {} MiB",
            crate::hard_limits::EXTERNAL_RESOURCE_BYTE_CEILING / mib
        )));
        assert!(docs.contains(&format!(
            "complete map to {} MiB",
            crate::hard_limits::EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING / mib
        )));
        assert!(docs.contains(&format!(
            "ceilings are {} components and {} MiB per operation",
            crate::hard_limits::XML_BASE_COMPONENT_CEILING,
            crate::hard_limits::XML_BASE_RESOLUTION_BYTE_CEILING / mib
        )));
    }
}
