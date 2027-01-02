//! Trusted profile selection and compilation; no configuration discovery or I/O.

use super::PolicyIdentity;
use super::clock::Instant;
use super::{
    AbsentPrefixList, CrlIssuerAnchor, DhKeyValueGroup, DigestAlgorithm, EmptyX509Values,
    ExternalResourceFragments, KemContentAuthentication, KemSignatureTrust, KeyAgreementAlgorithm,
    KeyDerivationAlgorithm, KeyEstablishmentPolicy, KeySourceKind, KeySourcePolicy, KeyTrustPolicy,
    OcspResponderByKey, PolicyViolation, RelationshipTargetModeSemantics, RequestSelections,
    RsaPssPermission, SameDocumentIdSemantics, SignatureAlgorithm, SigningPolicy, TransformPolicy,
    TrustAnchorSigner, UnknownX509CertificateSemantics, UriPolicy, UriTypeSet, VerificationPolicy,
    X509NameSyntax, XadesSyntax, XsltStylesheetSemantics,
};
#[cfg(feature = "xmlenc")]
use super::{
    DataEncryptionAlgorithm, DecryptionPolicy, EncryptionPolicy, KeyTransportAlgorithm,
    KeyWrapAlgorithm, OaepDigestAlgorithm, ReferenceListAssociation,
};
use crate::provider::{CryptoProvider, KeyEncapsulationAlgorithm, ProviderCapability};
use alloc::{borrow::ToOwned, collections::BTreeSet, string::String, sync::Arc};

mod composition;
mod constraints;
mod denials;

pub use denials::Denials;

/// XML Security presets, selected only by trusted application code.
/// These names do not certify full SAML, SOAP or `XAdES` conformance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyProfile {
    /// Implemented libxmlsec1 mechanisms, with explicit compatibility permission.
    XmlSecCompatible,
    /// Modern signatures, SHA-2/SHA-3 digests and authenticated encryption.
    Modern,
    /// Restricted SAML signatures and explicit authenticated target coverage.
    SecureSaml,
    /// SOAP Security-header signatures and explicit authenticated target coverage.
    WsSecurity,
    /// XML signatures with authenticated, typed `SignedProperties` references.
    Xades,
    /// [`Self::Xades`] that also verifies and signs references selected by the
    /// `XPath` and `XPath` Filter 2.0 transforms, whose coverage stays
    /// transformed data rather than a proven element.
    XadesExtended,
    /// [`Self::XadesExtended`] that verifies every signature ETSI EN 319 132-1
    /// and `XMLDSig` 1.1 define: SHA-1 based signatures and digests, RSA and
    /// DSA keys from 1024 bits and `KeyValue` keys. A weak algorithm is a fact
    /// for the caller's acceptability assessment, not a refusal; signing stays
    /// modern. No libxmlsec1 interpretation and no XSLT.
    XadesConformant,
    /// Compatibility verification only, requiring expiring authorization.
    LegacyVerify,
}

/// The limits libxmlsec1 starts its operation contexts with, for a binding
/// that gives its callers contexts of the same shape.
///
/// An application changes these per context, and a context's limit only
/// narrows the compiled policy it runs under. They are therefore not limits
/// of [`PolicyProfile::XmlSecCompatible`], which bounds the counts at its own
/// larger ceilings; the profile takes only `transform_depth`, which its
/// relationship transform walks to.
///
/// # Examples
///
/// ```
/// use xml_sec::policy::{LibxmlsecContextLimits, ResourcePolicy};
///
/// // A context left at its initial limit narrows the policy.
/// let policy = ResourcePolicy::default().max_references;
/// let references = policy.min(LibxmlsecContextLimits::INITIAL.references);
/// assert_eq!(references, 10);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LibxmlsecContextLimits {
    /// `Reference` elements of a signature or a manifest (`maxReferences`).
    pub references: usize,
    /// `Transform` elements of one list (`maxTransforms`).
    pub transforms: usize,
    /// Child elements of a `KeyInfo` (`maxKeyInfoChildren`).
    pub key_info_children: usize,
    /// Child elements of an `X509Data` (`maxX509DataChildren`).
    pub x509_data_children: usize,
    /// Nesting of each of `RetrievalMethod`, `KeyInfoReference` and
    /// `EncryptedKey` (`maxRetrievalMethodLevel` and its siblings).
    pub key_reference_levels: u8,
    /// Certificates in a verified chain (`certsVerificationDepth`).
    pub certificate_chain_depth: u8,
    /// Document depth a transform walks (`maxDepth`).
    pub transform_depth: u32,
    /// `XPath` operations of one expression (`xpathOpsLimit`).
    pub xpath_operations: usize,
    /// Bytes read from a URI (`uriReadBytesLimit`); 0 sets no limit.
    pub uri_read_bytes: usize,
    /// URI classes dereferenced until the application enables more
    /// (`enabledUris`, `enabledReferenceUris`).
    pub uris: UriTypeSet,
}

impl LibxmlsecContextLimits {
    /// The initial values its contexts document.
    pub const INITIAL: Self = Self {
        references: 10,
        transforms: 10,
        key_info_children: 10,
        x509_data_children: 10,
        key_reference_levels: 1,
        certificate_chain_depth: 9,
        transform_depth: 16,
        xpath_operations: 1_000_000,
        uri_read_bytes: 0,
        uris: UriTypeSet::SAME_DOCUMENT,
    };
}

/// Auditable, caller-authorized exception with an exclusive expiration boundary.
/// The core does not decide who is entitled to grant exceptions; the trusted
/// application authenticates that authority before constructing this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyValidity {
    /// Application's audit record identifier, unrelated to document content.
    pub authorization_id: String,
    /// Authenticated principal granting the exception.
    pub authority: String,
    /// Non-secret justification retained for audit.
    pub reason: String,
    /// Inclusive beginning of validity.
    pub not_before: Instant,
    /// Exclusive expiration; cached policies cannot outlive this boundary.
    pub expires_at: Instant,
}

impl PolicyValidity {
    /// Check metadata and the half-open interval against an explicit time.
    ///
    /// # Errors
    /// Returns a configuration violation for incomplete audit metadata or an
    /// empty interval, and authorization expiry outside the half-open interval.
    pub fn validate_at(&self, now: Instant) -> Result<(), PolicyViolation> {
        self.validate_metadata()?;
        if now < self.not_before || now >= self.expires_at {
            return Err(PolicyViolation::AuthorizationExpired);
        }
        Ok(())
    }

    /// Compile-time check: the interval at the host clock with `std`. Without
    /// a clock only the metadata is checked here; operations check the
    /// interval at the caller's verification time.
    pub(crate) fn validate_now(&self) -> Result<(), PolicyViolation> {
        #[cfg(feature = "std")]
        return self.validate_at(super::clock::authorization_time(None)?);
        #[cfg(not(feature = "std"))]
        return self.validate_metadata();
    }

    fn validate_metadata(&self) -> Result<(), PolicyViolation> {
        if self.authorization_id.trim().is_empty()
            || self.authority.trim().is_empty()
            || self.reason.trim().is_empty()
            || self.not_before >= self.expires_at
        {
            return Err(configuration(
                "authorization needs identity, authority, reason and a nonempty validity interval",
            ));
        }
        Ok(())
    }
}

/// Signature-level XML Security constraints, not application protocol semantics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignatureConstraints {
    /// Generic `XMLDSig` processing with caller-selected request requirements.
    #[default]
    General,
    /// SAML Core §5.4 signature format and coverage requirements.
    Saml,
    /// WS-Security §8.2 Security-header signature placement and target coverage.
    WsSecurity,
    /// ETSI EN 319 132-1 §4.4.2 `SignedProperties` protection.
    Xades,
}

/// Editable compilation input. `None` disables an operation; a restrictive
/// layer can disable but never re-enable an operation inherited as disabled.
#[derive(Debug, Clone, Default)]
pub struct PolicySet {
    /// `XMLDSig` verification policy.
    pub verification: Option<VerificationPolicy>,
    /// `XMLDSig` signing policy.
    pub signing: Option<SigningPolicy>,
    /// `XMLEnc` encryption policy.
    #[cfg(feature = "xmlenc")]
    pub encryption: Option<EncryptionPolicy>,
    /// `XMLEnc` decryption policy.
    #[cfg(feature = "xmlenc")]
    pub decryption: Option<DecryptionPolicy>,
}

/// Caller-owned capabilities promised to operations using the compiled policy.
/// This is a contract, not permission to discover resources. Actual resource
/// maps and target identities must still be supplied to each operation.
#[derive(Debug, Clone, Copy)]
pub struct PolicyCompileContext {
    /// Caller guarantees an explicit external-resource map on applicable calls.
    pub external_resources: bool,
    /// Caller uses `verify_request` with nonempty expected target identities.
    pub target_evidence: bool,
}

/// One borrowed reading of every operation policy, editable or compiled, so
/// both are validated by the same checks.
pub(super) struct PolicyView<'a> {
    pub(super) verification: Option<&'a VerificationPolicy>,
    pub(super) signing: Option<&'a SigningPolicy>,
    #[cfg(feature = "xmlenc")]
    pub(super) encryption: Option<&'a EncryptionPolicy>,
    #[cfg(feature = "xmlenc")]
    pub(super) decryption: Option<&'a DecryptionPolicy>,
}

impl PolicySet {
    pub(super) fn view(&self) -> PolicyView<'_> {
        PolicyView {
            verification: self.verification.as_ref(),
            signing: self.signing.as_ref(),
            #[cfg(feature = "xmlenc")]
            encryption: self.encryption.as_ref(),
            #[cfg(feature = "xmlenc")]
            decryption: self.decryption.as_ref(),
        }
    }
}

/// Immutable compiled output: one shared snapshot per enabled operation.
///
/// Cloning shares the snapshots instead of copying them, so every operation
/// built from one `CompiledPolicies` enforces exactly the same policy and
/// reports the same [`PolicyIdentity`], whichever replacement is published
/// later.
#[derive(Debug, Clone)]
pub struct CompiledPolicies {
    profile: PolicyProfile,
    verification: Option<Arc<VerificationPolicy>>,
    signing: Option<Arc<SigningPolicy>>,
    #[cfg(feature = "xmlenc")]
    encryption: Option<Arc<EncryptionPolicy>>,
    #[cfg(feature = "xmlenc")]
    decryption: Option<Arc<DecryptionPolicy>>,
    context: PolicyCompileContext,
    identity: Option<Arc<PolicyIdentity>>,
}

impl CompiledPolicies {
    pub(crate) fn validate_provider(
        &self,
        provider: &dyn CryptoProvider,
    ) -> Result<(), PolicyViolation> {
        PolicyView {
            verification: self.verification.as_deref(),
            signing: self.signing.as_deref(),
            #[cfg(feature = "xmlenc")]
            encryption: self.encryption.as_deref(),
            #[cfg(feature = "xmlenc")]
            decryption: self.decryption.as_deref(),
        }
        .validate(self.context, provider)
    }

    /// Name this snapshot for audit; operations built from it report `identity`.
    /// The publisher is trusted to describe exactly these policies.
    #[must_use]
    pub fn with_identity(mut self, identity: PolicyIdentity) -> Self {
        self.identity = Some(Arc::new(identity));
        self
    }

    /// The audit identity the publisher assigned, if any.
    #[must_use]
    pub fn identity(&self) -> Option<&PolicyIdentity> {
        self.identity.as_deref()
    }

    pub(crate) fn shared_identity(&self) -> Option<&Arc<PolicyIdentity>> {
        self.identity.as_ref()
    }

    /// Explicit trusted profile identity, not inferred from XML.
    #[must_use]
    pub const fn profile(&self) -> PolicyProfile {
        self.profile
    }
    /// Borrow the compiled verification snapshot, if enabled.
    #[must_use]
    pub fn verification(&self) -> Option<&VerificationPolicy> {
        self.verification.as_deref()
    }
    pub(crate) fn shared_verification(&self) -> Option<&Arc<VerificationPolicy>> {
        self.verification.as_ref()
    }
    /// Borrow the compiled signing snapshot, if enabled.
    #[must_use]
    pub fn signing(&self) -> Option<&SigningPolicy> {
        self.signing.as_deref()
    }
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn shared_signing(&self) -> Option<&Arc<SigningPolicy>> {
        self.signing.as_ref()
    }
    /// Borrow the compiled encryption snapshot, if enabled.
    #[cfg(feature = "xmlenc")]
    #[must_use]
    pub fn encryption(&self) -> Option<&EncryptionPolicy> {
        self.encryption.as_deref()
    }
    #[cfg(feature = "xmlenc")]
    pub(crate) fn shared_encryption(&self) -> Option<&Arc<EncryptionPolicy>> {
        self.encryption.as_ref()
    }
    /// Borrow the compiled decryption snapshot, if enabled.
    #[cfg(feature = "xmlenc")]
    #[must_use]
    pub fn decryption(&self) -> Option<&DecryptionPolicy> {
        self.decryption.as_deref()
    }
    #[cfg(feature = "xmlenc")]
    pub(crate) fn shared_decryption(&self) -> Option<&Arc<DecryptionPolicy>> {
        self.decryption.as_ref()
    }
}

/// Compose layers in system → application → tenant order. Every ordinary layer
/// intersects the previous snapshot; only `authorize_replacement` can relax it.
pub struct PolicyCompiler<'a> {
    provider: &'a dyn CryptoProvider,
    profile: PolicyProfile,
    policies: PolicySet,
}

impl<'a> PolicyCompiler<'a> {
    /// Construct a named profile using this engine's advertised capabilities.
    /// `LegacyVerify` requires a valid authorization even before compilation.
    ///
    /// # Errors
    /// Returns a configuration violation for an absent required authorization,
    /// or the authorization's metadata/validity refusal.
    pub fn new(
        profile: PolicyProfile,
        provider: &'a dyn CryptoProvider,
        authorization: Option<PolicyValidity>,
    ) -> Result<Self, PolicyViolation> {
        if profile == PolicyProfile::LegacyVerify && authorization.is_none() {
            return Err(configuration(
                "LegacyVerify requires expiring authorization",
            ));
        }
        if let Some(validity) = &authorization {
            validity.validate_now()?;
        }
        let policies = profile_policies(profile, provider, authorization);
        Ok(Self {
            provider,
            profile,
            policies,
        })
    }

    /// Start from a ceiling the caller already holds for `profile`, such as a
    /// compatibility boundary's published snapshots of it; later layers only
    /// narrow it, as they narrow a named profile.
    #[must_use]
    pub fn from_policies(
        profile: PolicyProfile,
        provider: &'a dyn CryptoProvider,
        policies: PolicySet,
    ) -> Self {
        Self {
            provider,
            profile,
            policies,
        }
    }

    /// The profile this compiler started from.
    #[must_use]
    pub const fn profile(&self) -> PolicyProfile {
        self.profile
    }

    /// The engine whose capabilities the policies are compiled against.
    #[must_use]
    pub fn provider(&self) -> &'a dyn CryptoProvider {
        self.provider
    }

    /// Intersect another complete layer without granting any new permission.
    /// `None` operation fields mean disabled, not unspecified inheritance.
    ///
    /// # Errors
    /// Returns a configuration violation for incompatible interpretation or
    /// authorization metadata, or expiry of the composed authorization interval.
    pub fn restrict(mut self, layer: &PolicySet) -> Result<Self, PolicyViolation> {
        self.policies = self.policies.intersect(layer)?;
        Ok(self)
    }

    /// Explicit relaxation path: replace the effective policy and retain the
    /// authenticated grant on every enabled operation. Earlier authorization
    /// lifetimes are intersected, so replacement cannot extend an existing grant.
    ///
    /// # Errors
    /// Returns the supplied or intersected authorization's metadata/validity refusal.
    pub fn authorize_replacement(
        mut self,
        mut replacement: PolicySet,
        authorization: &PolicyValidity,
    ) -> Result<Self, PolicyViolation> {
        authorization.validate_now()?;
        replacement.bind_authorization(authorization, &self.policies)?;
        self.policies = replacement;
        Ok(self)
    }

    /// Compile contradictions before parsing, resolver calls or cryptography.
    ///
    /// # Errors
    /// Returns policy/configuration violations for invalid limits or authorization,
    /// unavailable permitted mechanisms, contradictory profiles or missing caller contracts.
    pub fn compile(
        self,
        context: &PolicyCompileContext,
    ) -> Result<CompiledPolicies, PolicyViolation> {
        self.policies.view().validate(*context, self.provider)?;
        let PolicySet {
            verification,
            signing,
            #[cfg(feature = "xmlenc")]
            encryption,
            #[cfg(feature = "xmlenc")]
            decryption,
        } = self.policies;
        Ok(CompiledPolicies {
            profile: self.profile,
            verification: verification.map(Arc::new),
            signing: signing.map(Arc::new),
            #[cfg(feature = "xmlenc")]
            encryption: encryption.map(Arc::new),
            #[cfg(feature = "xmlenc")]
            decryption: decryption.map(Arc::new),
            context: *context,
            identity: None,
        })
    }

    /// Inspect a layer input for customization before restrictive composition.
    #[must_use]
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }
}

fn configuration(reason: &'static str) -> PolicyViolation {
    PolicyViolation::Configuration { reason }
}

fn profile_policies(
    profile: PolicyProfile,
    provider: &dyn CryptoProvider,
    validity: Option<PolicyValidity>,
) -> PolicySet {
    let compatibility = matches!(
        profile,
        PolicyProfile::XmlSecCompatible | PolicyProfile::LegacyVerify
    );
    // Only the profile that equals libxmlsec1 verifies the post-quantum
    // methods it builds on request; every other takes them by allowlist.
    let post_quantum = profile == PolicyProfile::XmlSecCompatible;
    let constraints = match profile {
        PolicyProfile::SecureSaml => SignatureConstraints::Saml,
        PolicyProfile::WsSecurity => SignatureConstraints::WsSecurity,
        PolicyProfile::Xades | PolicyProfile::XadesExtended | PolicyProfile::XadesConformant => {
            SignatureConstraints::Xades
        }
        _ => SignatureConstraints::General,
    };
    let breadth = match profile {
        PolicyProfile::XadesExtended => Breadth::Extended,
        PolicyProfile::XadesConformant => Breadth::Conformant,
        _ => Breadth::Strict,
    };
    let (verification, transforms) = verification_profile(
        provider,
        (compatibility, post_quantum),
        constraints,
        breadth,
        validity.as_ref(),
    );
    let legacy = profile == PolicyProfile::LegacyVerify;
    #[cfg(feature = "xmlenc")]
    let encryption = (!legacy).then(|| encryption_profile(provider, validity.clone()));
    #[cfg(feature = "xmlenc")]
    let decryption =
        (!legacy).then(|| decryption_profile(provider, compatibility, validity.clone()));
    let mut signing = signing_profile(provider, constraints, validity, &verification, transforms);
    // Inbound operations admit the profile's key establishment ceiling;
    // outbound ones produce only the modern set, as their other algorithm
    // sets do.
    let mut verification = verification;
    verification.key_establishment = key_establishment_profile(provider, compatibility);
    signing.key_establishment = key_establishment_profile(provider, false);
    #[cfg(feature = "xmlenc")]
    let (mut encryption, mut decryption) = (encryption, decryption);
    #[cfg(feature = "xmlenc")]
    if let Some(policy) = encryption.as_mut() {
        policy.key_establishment = key_establishment_profile(provider, false);
    }
    #[cfg(feature = "xmlenc")]
    if let Some(policy) = decryption.as_mut() {
        policy.key_establishment = key_establishment_profile(provider, compatibility);
    }
    // Keys libxmlsec1 signs, verifies and transports with stay usable in
    // both directions; a restricting layer raises the floor again.
    if compatibility {
        signing.rsa_keys.minimum_modulus_bits = LIBXMLSEC1_MODULUS_FLOOR_BITS;
        signing.dsa_keys.minimum_modulus_bits = LIBXMLSEC1_DSA_MODULUS_FLOOR_BITS;
        #[cfg(feature = "xmlenc")]
        for rsa_keys in [
            encryption.as_mut().map(|policy| &mut policy.rsa_keys),
            decryption.as_mut().map(|policy| &mut policy.rsa_keys),
        ]
        .into_iter()
        .flatten()
        {
            rsa_keys.minimum_modulus_bits = LIBXMLSEC1_MODULUS_FLOOR_BITS;
        }
    }
    if compatibility {
        libxmlsec1_resource_limits(&mut verification.resources);
        libxmlsec1_resource_limits(&mut signing.resources);
        #[cfg(feature = "xmlenc")]
        for resources in [
            encryption.as_mut().map(|policy| &mut policy.resources),
            decryption.as_mut().map(|policy| &mut policy.resources),
        ]
        .into_iter()
        .flatten()
        {
            libxmlsec1_resource_limits(resources);
        }
    }
    // libxmlsec1 reads an `InclusiveNamespaces` without `PrefixList` as
    // naming no prefix and skips an empty X509Data value, in templates and in
    // documents alike, whichever operation reads them.
    if compatibility {
        let libxmlsec1_reading = |xml: &mut crate::policy::XmlInputPolicy| {
            xml.absent_prefix_list = AbsentPrefixList::NoPrefix;
            xml.empty_x509_values = EmptyX509Values::Ignore;
        };
        libxmlsec1_reading(&mut verification.xml);
        libxmlsec1_reading(&mut signing.xml);
        #[cfg(feature = "xmlenc")]
        for policy in encryption
            .as_mut()
            .map(|policy| &mut policy.xml)
            .into_iter()
            .chain(decryption.as_mut().map(|policy| &mut policy.xml))
        {
            libxmlsec1_reading(policy);
        }
    }
    // The compatibility profiles keep the canonical `max_key_info_children`
    // rather than libxmlsec1's ten: libxmlsec1 stops counting at the child
    // that yields the key, while the core reads every child before selecting
    // one, so ten would refuse a document with many recipients that
    // libxmlsec1 decrypts with the first. `max_references`,
    // `max_transforms_per_reference` and `max_x509_data_children` stay
    // canonical too: libxmlsec1 bounds them at ten only from 1.3.14 on, where
    // its applications raise the limit per call, and its earlier releases
    // verify the longer signatures of its own test suite.
    PolicySet {
        verification: Some(verification),
        signing: (!legacy).then_some(signing),
        #[cfg(feature = "xmlenc")]
        encryption,
        #[cfg(feature = "xmlenc")]
        decryption,
    }
}

/// The counts libxmlsec1 bounds that the canonical profiles bound by work
/// budgets or hard ceilings instead. libxmlsec1 refuses a relationship
/// transform with more than `XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS` `SourceId`
/// selectors, which bounds its linear selector lookups, and writes and reads
/// integers as digits only up to `XMLSEC_BN_TO_STRING_MAX_SIZE` octets and
/// `XMLSEC_BN_FROM_STRING_MAX_LEN` bytes, which bound its quadratic
/// conversions. Its relationship transform walks a part no deeper than the
/// transform context's default `maxDepth`.
fn libxmlsec1_resource_limits(resources: &mut super::ResourcePolicy) {
    resources.max_relationship_source_ids = LIBXMLSEC1_RELATIONSHIP_SOURCE_IDS;
    resources.max_relationship_depth = LibxmlsecContextLimits::INITIAL.transform_depth as usize;
    resources.max_big_integer_bytes = LIBXMLSEC1_BIG_INTEGER_BYTES;
    resources.max_big_integer_text_bytes = LIBXMLSEC1_BIG_INTEGER_TEXT_BYTES;
}

/// The `SourceId` selectors libxmlsec1 accepts in one relationship transform
/// (`XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS`, `include/xmlsec/private.h`).
const LIBXMLSEC1_RELATIONSHIP_SOURCE_IDS: usize = 100;

/// The largest integer libxmlsec1 writes as digits, in octets
/// (`XMLSEC_BN_TO_STRING_MAX_SIZE`, `include/xmlsec/private.h`).
const LIBXMLSEC1_BIG_INTEGER_BYTES: usize = 256;

/// The longest digit string libxmlsec1 reads as an integer
/// (`XMLSEC_BN_FROM_STRING_MAX_LEN`, `include/xmlsec/private.h`): the radix 2
/// writing of its largest written integer.
const LIBXMLSEC1_BIG_INTEGER_TEXT_BYTES: usize = LIBXMLSEC1_BIG_INTEGER_BYTES * 8;

/// The smallest RSA modulus the compatibility profiles take: what libxmlsec1
/// accepts through OpenSSL, which refuses RSA keys below
/// `RSA_MIN_MODULUS_BITS` (512, `include/openssl/rsa.h`) and has no larger
/// floor for XML signatures, so libxmlsec1's own examples sign with a
/// 512-bit key (owner decision 2026-11-29).
const LIBXMLSEC1_MODULUS_FLOOR_BITS: usize = 512;

/// The smallest DSA modulus the compatibility profiles take: the smallest
/// the provider handles, as the same decision sets it. The DSA provider
/// takes the FIPS 186-4 section 4.2 sizes only (1024/160, 2048/224,
/// 2048/256, 3072/256), which are also every DSA key libxmlsec1's own test
/// suite holds; a smaller floor would admit keys no operation can use.
const LIBXMLSEC1_DSA_MODULUS_FLOOR_BITS: usize = 1024;

/// How far a modern profile reaches beyond its strict permissions. Each step
/// only adds values of existing policy fields, so the narrower profile is the
/// wider one restricted by the narrower one's policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breadth {
    /// Enveloped-signature, Base64 and canonicalization transforms; modern
    /// algorithms and key sizes.
    Strict,
    /// Strict plus the `XPath` and `XPath` Filter 2.0 transforms.
    Extended,
    /// Extended plus verification of SHA-1 based signatures and digests,
    /// 1024-bit RSA and DSA keys and `KeyValue` keys.
    Conformant,
}

/// The asymmetric SHA-1 signature methods `XMLDSig` 1.1 (§6.4) and RFC 9231
/// define, which [`Breadth::Conformant`] verifies; HMAC-SHA1 stays below the
/// profile's HMAC minimum.
/// <https://www.w3.org/TR/xmldsig-core1/#sec-SignatureAlg>
const SHA1_SIGNATURES: [SignatureAlgorithm; 4] = [
    SignatureAlgorithm::RsaSha1,
    SignatureAlgorithm::DsaSha1,
    SignatureAlgorithm::EcdsaSha1,
    SignatureAlgorithm::RsaPssSha1,
];

/// A profile admits the `digests` it verifies for a `CertID` too, whose hash
/// the responder chooses. Every profile accepts a responder named by its key:
/// RFC 9919 §3.2.2 requires newer responders to use that name, and its hash,
/// always SHA-1 (RFC 6960 §4.2.1), protects nothing.
fn admit_ocsp_identification(
    trust: &mut KeyTrustPolicy,
    digests: BTreeSet<DigestAlgorithm>,
    provider: &dyn CryptoProvider,
) {
    let sha1 = ProviderCapability::Digest(DigestAlgorithm::Sha1);
    trust.ocsp_responder_by_key = if provider.supports(sha1) {
        OcspResponderByKey::Accepted
    } else {
        OcspResponderByKey::Refused
    };
    trust.ocsp_cert_id_digests = Some(digests);
}

/// `compatibility` selects libxmlsec1's verification rules, `post_quantum`
/// whether its post-quantum methods come with them.
fn verification_profile(
    provider: &dyn CryptoProvider,
    (compatibility, post_quantum): (bool, bool),
    constraints: SignatureConstraints,
    breadth: Breadth,
    validity: Option<&PolicyValidity>,
) -> (VerificationPolicy, TransformPolicy) {
    let conformant = breadth == Breadth::Conformant;
    let signatures: BTreeSet<_> = SignatureAlgorithm::ALL
        .into_iter()
        .filter(|a| provider.supports(ProviderCapability::Verify(*a)))
        .filter(|a| {
            compatibility
                || (conformant && SHA1_SIGNATURES.contains(a))
                || (a.signing_allowed() && a.hmac_output_bits().is_none_or(|bits| bits >= 256))
        })
        // Compiling the post-quantum methods in grants nothing: only the
        // profile that equals libxmlsec1 verifies them, as libxmlsec1 does
        // when built with them.
        .filter(|a| post_quantum || !matches!(a, SignatureAlgorithm::PostQuantum(_)))
        .collect();
    let digests: BTreeSet<_> = DigestAlgorithm::ALL
        .into_iter()
        .filter(|a| provider.supports(ProviderCapability::Digest(*a)))
        .filter(|a| {
            compatibility
                || (conformant && !a.requires_explicit_permission())
                || (a.signing_allowed() && a.output_len() >= 32)
        })
        .collect();
    let transforms = profile_transforms(compatibility, breadth);
    let mut verification = VerificationPolicy {
        validity: validity.cloned(),
        signature_constraints: constraints,
        signature_algorithms: Some(signatures),
        // The conformant additions are SHA-1 signatures, so its family grant
        // stops at SHA-1; MD5 and RIPEMD-160 keep their own permission.
        parameterized_rsa_pss: if compatibility {
            RsaPssPermission::AllSupported
        } else if conformant {
            RsaPssPermission::Sha1Supported
        } else {
            RsaPssPermission::SecureSupported
        },
        digest_algorithms: Some(digests.clone()),
        transforms: transforms.clone(),
        ..VerificationPolicy::default()
    };
    admit_ocsp_identification(&mut verification.key_trust, digests, provider);
    verification.key_trust.parameterized_rsa_pss = verification.parameterized_rsa_pss;
    if conformant {
        verification.key_trust.allowed_legacy_signature_algorithms = verification
            .signature_algorithms
            .iter()
            .flatten()
            .copied()
            .filter(|a| SHA1_SIGNATURES.contains(a))
            .collect();
        verification.key_trust.rsa_keys.minimum_modulus_bits = 1024;
        verification.key_trust.dsa_keys.minimum_modulus_bits = 1024;
        // ETSI EN 319 102-1 V1.4.1 5.2.6.4 step 1(b), as EU DSS applies it.
        verification.key_trust.trust_anchor_signer = TrustAnchorSigner::Accepted;
        // Signatures made before EN 319 132-1 under ETSI TS 101 903 V1.2.2.
        verification.xades_syntax = XadesSyntax::WithTs101903V122;
    }
    if compatibility {
        verification.key_trust.allowed_legacy_signature_algorithms = verification
            .signature_algorithms
            .clone()
            .unwrap_or_default();
        verification.key_trust.rsa_keys.minimum_modulus_bits = LIBXMLSEC1_MODULUS_FLOOR_BITS;
        verification.key_trust.dsa_keys.minimum_modulus_bits = LIBXMLSEC1_DSA_MODULUS_FLOOR_BITS;
        verification.hmac.minimum_output_bits = 80;
        // Verification resolves a bare-name fragment as libxmlsec1 does, so it
        // accepts the documents libxmlsec1 signs; signing keeps to the
        // specification's ID form, which libxmlsec1 verifies as well.
        verification.transforms.same_document_id_semantics =
            SameDocumentIdSemantics::XmlSecBarename;
        verification.key_trust.unknown_x509_certificate =
            UnknownX509CertificateSemantics::Libxmlsec1;
        verification.key_trust.crl_issuer_anchor = CrlIssuerAnchor::AnyTrusted;
        verification.xml.x509_name_syntax = X509NameSyntax::XmlSec;
        verification.xml.dh_key_value_group = DhKeyValueGroup::Libxmlsec1;
        // libxmlsec1's context flags select these for one operation.
        verification.request_selections = RequestSelections::libxmlsec1();
    }
    if constraints != SignatureConstraints::General {
        verification.key_sources = KeySourcePolicy::from([
            KeySourceKind::PresetKey,
            KeySourceKind::KeyName,
            KeySourceKind::X509Data,
        ]);
        // XMLDSig 1.1 §4.5.2 lets KeyValue carry the verification key; a key
        // read there is trusted only as the key resolver decides.
        if conformant {
            for kind in [
                KeySourceKind::KeyValue,
                KeySourceKind::RsaKeyValue,
                KeySourceKind::DsaKeyValue,
                KeySourceKind::EcKeyValue,
                KeySourceKind::DhKeyValue,
            ] {
                verification.key_sources.insert(kind);
            }
        }
    }
    if constraints == SignatureConstraints::Saml {
        verification.uris.references = UriTypeSet::new(false, true, false);
        verification.transforms.allowed_algorithms = Some(
            [
                "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                "http://www.w3.org/2001/10/xml-exc-c14n#",
                "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
    }
    (verification, transforms)
}

fn profile_transforms(compatibility: bool, breadth: Breadth) -> TransformPolicy {
    if compatibility {
        // Signers, verifiers and decryptors in this profile must agree with
        // libxmlsec1 on the output of XSLT and Relationship transforms. Signing
        // otherwise writes what
        // the specification recommends; byte-for-byte libxmlsec1 templates
        // are the business of the C library and the xmlsec1 command.
        // libxmlsec1 parses an external resource a fragment selects in and
        // applies the fragment, where the other profiles refuse it.
        TransformPolicy {
            xslt_stylesheet_semantics: XsltStylesheetSemantics::Libxmlsec1,
            relationship_target_mode_semantics: RelationshipTargetModeSemantics::Libxmlsec1,
            external_resource_fragments: ExternalResourceFragments::Dereference,
            ..TransformPolicy::default()
        }
    } else {
        // Base64 is a required transform (XMLDSig 1.1 §6.6.2) that decodes
        // octets and selects no nodes, so it widens no coverage question.
        // XPath and XPath Filter 2.0 select node sets, so only the extended
        // profiles admit them, and their references keep transformed-data
        // coverage; XSLT, which rewrites the data, stays outside them all.
        // https://www.w3.org/TR/xmldsig-core1/#sec-Base-64
        let strict = [
            "http://www.w3.org/2000/09/xmldsig#base64",
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            "http://www.w3.org/2001/10/xml-exc-c14n#",
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
            "http://www.w3.org/2006/12/xml-c14n11",
            "http://www.w3.org/2006/12/xml-c14n11#WithComments",
        ];
        let selecting = [
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "http://www.w3.org/2002/06/xmldsig-filter2",
        ];
        let extended = breadth != Breadth::Strict;
        TransformPolicy {
            allowed_algorithms: Some(
                strict
                    .into_iter()
                    .chain(selecting.into_iter().filter(|_| extended))
                    .map(str::to_owned)
                    .collect(),
            ),
            ..TransformPolicy::default()
        }
    }
}

fn signing_profile(
    provider: &dyn CryptoProvider,
    constraints: SignatureConstraints,
    validity: Option<PolicyValidity>,
    verification: &VerificationPolicy,
    transforms: TransformPolicy,
) -> SigningPolicy {
    SigningPolicy {
        validity,
        signature_constraints: constraints,
        parameterized_rsa_pss: RsaPssPermission::SecureSupported,
        signature_algorithms: Some(
            SignatureAlgorithm::ALL
                .into_iter()
                .filter(|a| a.signing_allowed() && !matches!(a, SignatureAlgorithm::PostQuantum(_)))
                .filter(|a| a.hmac_output_bits().is_none_or(|bits| bits >= 256))
                .filter(|a| provider.supports(ProviderCapability::Sign(*a)))
                .collect(),
        ),
        digest_algorithms: Some(
            DigestAlgorithm::ALL
                .into_iter()
                .filter(|a| a.signing_allowed() && a.output_len() >= 32)
                .filter(|a| provider.supports(ProviderCapability::Digest(*a)))
                .collect(),
        ),
        transforms: if constraints == SignatureConstraints::Saml {
            verification.transforms.clone()
        } else {
            transforms
        },
        uris: if constraints == SignatureConstraints::Saml {
            verification.uris
        } else {
            UriPolicy::default()
        },
        // A request selects for signing what it may select for verification.
        request_selections: verification.request_selections.clone(),
        ..SigningPolicy::default()
    }
}

#[cfg(feature = "xmlenc")]
const MODERN_CONTENT_METHODS: [DataEncryptionAlgorithm; 3] = [
    DataEncryptionAlgorithm::Aes128Gcm,
    DataEncryptionAlgorithm::Aes256Gcm,
    DataEncryptionAlgorithm::ChaCha20Poly1305,
];
#[cfg(feature = "xmlenc")]
const MODERN_WRAP_METHODS: [KeyWrapAlgorithm; 2] =
    [KeyWrapAlgorithm::AesKw128, KeyWrapAlgorithm::AesKw256];
#[cfg(feature = "xmlenc")]
const MODERN_OAEP_DIGESTS: [OaepDigestAlgorithm; 3] = [
    OaepDigestAlgorithm::Sha256,
    OaepDigestAlgorithm::Sha384,
    OaepDigestAlgorithm::Sha512,
];

#[cfg(feature = "xmlenc")]
const COMPATIBLE_CONTENT_METHODS: &[DataEncryptionAlgorithm] = &[
    DataEncryptionAlgorithm::Aes128Cbc,
    DataEncryptionAlgorithm::Aes256Cbc,
    DataEncryptionAlgorithm::Aes128Gcm,
    DataEncryptionAlgorithm::Aes256Gcm,
    DataEncryptionAlgorithm::Camellia128Cbc,
    DataEncryptionAlgorithm::Camellia192Cbc,
    DataEncryptionAlgorithm::Camellia256Cbc,
    DataEncryptionAlgorithm::ChaCha20,
    DataEncryptionAlgorithm::ChaCha20Poly1305,
    #[cfg(feature = "legacy-algorithms")]
    DataEncryptionAlgorithm::TripleDesCbc,
    #[cfg(feature = "legacy-algorithms")]
    DataEncryptionAlgorithm::Aes192Cbc,
    #[cfg(feature = "legacy-algorithms")]
    DataEncryptionAlgorithm::Aes192Gcm,
];
#[cfg(feature = "xmlenc")]
const COMPATIBLE_WRAP_METHODS: &[KeyWrapAlgorithm] = &[
    KeyWrapAlgorithm::AesKw128,
    KeyWrapAlgorithm::AesKw256,
    KeyWrapAlgorithm::CamelliaKw128,
    KeyWrapAlgorithm::CamelliaKw192,
    KeyWrapAlgorithm::CamelliaKw256,
    #[cfg(feature = "legacy-algorithms")]
    KeyWrapAlgorithm::TripleDes,
    #[cfg(feature = "legacy-algorithms")]
    KeyWrapAlgorithm::AesKw192,
];
#[cfg(feature = "xmlenc")]
const COMPATIBLE_TRANSPORT_METHODS: &[KeyTransportAlgorithm] = &[
    KeyTransportAlgorithm::RsaOaepMgf1p,
    KeyTransportAlgorithm::RsaOaep11,
    #[cfg(feature = "legacy-algorithms")]
    KeyTransportAlgorithm::RsaPkcs1v15,
];
#[cfg(feature = "xmlenc")]
const OAEP_MGF_DIGESTS: [OaepDigestAlgorithm; 5] = [
    OaepDigestAlgorithm::Sha1,
    OaepDigestAlgorithm::Sha224,
    OaepDigestAlgorithm::Sha256,
    OaepDigestAlgorithm::Sha384,
    OaepDigestAlgorithm::Sha512,
];

/// The key establishment a profile admits, as explicit sets of what the
/// provider can do: ECDH-ES, X25519 and X448 (RFC 7748) with `ConcatKDF`,
/// HKDF or PBKDF2 over SHA-2 for every profile, and with `compatibility` also
/// what libxmlsec1 agrees, derives and transports keys with: DH-ES, SHA-1 and
/// SHA-3 digests, and ML-KEM key transport whose secret may key CBC content
/// or an HMAC signature a trusted-key verification takes, as libxmlsec1 uses
/// it. A restricting layer narrows any of the sets and can require an
/// authenticated content cipher, or a cryptographic-only verification for
/// KEM/HMAC, again.
fn key_establishment_profile(
    provider: &dyn CryptoProvider,
    compatibility: bool,
) -> KeyEstablishmentPolicy {
    use KeyAgreementAlgorithm as A;
    let agreements: &[A] = if compatibility {
        &[A::EcdhEs, A::X25519, A::X448, A::DhEs]
    } else {
        &[A::EcdhEs, A::X25519, A::X448]
    };
    let digests: &[DigestAlgorithm] = if compatibility {
        &[
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Sha224,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha3_224,
            DigestAlgorithm::Sha3_256,
            DigestAlgorithm::Sha3_384,
            DigestAlgorithm::Sha3_512,
        ]
    } else {
        &[
            DigestAlgorithm::Sha224,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ]
    };
    KeyEstablishmentPolicy {
        agreement_algorithms: Some(
            agreements
                .iter()
                .copied()
                .filter(|algorithm| {
                    provider.supports(ProviderCapability::KeyAgreement(
                        &crate::provider::KeyAgreementParameters {
                            algorithm: algorithm.uri(),
                            peer_public_key: &[],
                        },
                    ))
                })
                .collect(),
        ),
        derivation_algorithms: Some(BTreeSet::from([
            KeyDerivationAlgorithm::ConcatKdf,
            KeyDerivationAlgorithm::Hkdf,
            KeyDerivationAlgorithm::Pbkdf2,
        ])),
        digest_algorithms: Some(
            digests
                .iter()
                .copied()
                .filter(|digest| provider.supports(ProviderCapability::Digest(*digest)))
                .collect(),
        ),
        encapsulation_algorithms: if compatibility {
            KeyEncapsulationAlgorithm::all()
                .into_iter()
                .filter(|algorithm| provider.supports(ProviderCapability::Decapsulate(*algorithm)))
                .collect()
        } else {
            BTreeSet::new()
        },
        kem_content_authentication: if compatibility {
            KemContentAuthentication::ExternalAuthenticated
        } else {
            KemContentAuthentication::RequireAuthenticatedCipher
        },
        kem_signature_trust: if compatibility {
            KemSignatureTrust::AcceptRecipientKey
        } else {
            KemSignatureTrust::RequireCryptographicOnly
        },
        ..KeyEstablishmentPolicy::default()
    }
}

#[cfg(feature = "xmlenc")]
fn encryption_profile(
    provider: &dyn CryptoProvider,
    validity: Option<PolicyValidity>,
) -> EncryptionPolicy {
    EncryptionPolicy {
        validity,
        data_algorithms: Some(
            MODERN_CONTENT_METHODS
                .into_iter()
                .filter(|a| provider.supports(ProviderCapability::Encrypt(*a)))
                .collect(),
        ),
        key_transport_algorithms: Some(BTreeSet::from([KeyTransportAlgorithm::RsaOaep11])),
        key_wrap_algorithms: Some(
            MODERN_WRAP_METHODS
                .into_iter()
                .filter(|a| provider.supports(ProviderCapability::KeyWrap(*a)))
                .collect(),
        ),
        oaep_digests: Some(BTreeSet::from(MODERN_OAEP_DIGESTS)),
        ..EncryptionPolicy::default()
    }
}

#[cfg(feature = "xmlenc")]
fn decryption_profile(
    provider: &dyn CryptoProvider,
    compatibility: bool,
    validity: Option<PolicyValidity>,
) -> DecryptionPolicy {
    let content = if compatibility {
        COMPATIBLE_CONTENT_METHODS
    } else {
        &MODERN_CONTENT_METHODS
    };
    let wraps = if compatibility {
        COMPATIBLE_WRAP_METHODS
    } else {
        &MODERN_WRAP_METHODS
    };
    let cbc_methods = if compatibility {
        COMPATIBLE_CONTENT_METHODS
    } else {
        &[]
    };
    let oaep_digests = if compatibility {
        DigestAlgorithm::ALL
            .into_iter()
            .filter(|digest| provider.supports(ProviderCapability::Digest(*digest)))
            .filter_map(|digest| OaepDigestAlgorithm::from_uri(digest.uri()))
            .collect()
    } else {
        BTreeSet::from(MODERN_OAEP_DIGESTS)
    };
    let transports = if compatibility {
        COMPATIBLE_TRANSPORT_METHODS
            .iter()
            .copied()
            .filter(|method| recovery_method_available(provider, *method, &oaep_digests))
            .collect()
    } else {
        BTreeSet::from([KeyTransportAlgorithm::RsaOaep11])
    };
    DecryptionPolicy {
        validity,
        data_algorithms: Some(
            content
                .iter()
                .copied()
                .filter(|algorithm| provider.supports(ProviderCapability::Decrypt(*algorithm)))
                .collect(),
        ),
        key_transport_algorithms: Some(transports),
        key_wrap_algorithms: Some(
            wraps
                .iter()
                .copied()
                .chain(
                    cbc_methods
                        .iter()
                        .copied()
                        .filter(|algorithm| algorithm.cbc_block_len().is_some())
                        .map(KeyWrapAlgorithm::Cbc),
                )
                .filter(|algorithm| provider.supports(ProviderCapability::KeyUnwrap(*algorithm)))
                .collect(),
        ),
        oaep_digests: Some(oaep_digests),
        // A recipient's X509Data names read as the profile's signatures do,
        // and an agreement party's DHKeyValue as libxmlsec1 reads it.
        xml: crate::policy::XmlInputPolicy {
            x509_name_syntax: if compatibility {
                X509NameSyntax::XmlSec
            } else {
                X509NameSyntax::Rfc4514
            },
            dh_key_value_group: if compatibility {
                DhKeyValueGroup::Libxmlsec1
            } else {
                DhKeyValueGroup::Specification
            },
            ..crate::policy::XmlInputPolicy::default()
        },
        // A CipherReference's transforms read as the profile's signatures do.
        transforms: if compatibility {
            profile_transforms(true, Breadth::Strict)
        } else {
            DecryptionPolicy::default().transforms
        },
        reference_list_association: if compatibility {
            ReferenceListAssociation::Preferred
        } else {
            ReferenceListAssociation::Required
        },
        // libxmlsec1's transform context flags select these for one operation.
        request_selections: if compatibility {
            crate::policy::DecryptionRequestSelections::libxmlsec1()
        } else {
            crate::policy::DecryptionRequestSelections::default()
        },
        ..DecryptionPolicy::default()
    }
}

#[cfg(feature = "xmlenc")]
fn recovery_method_available(
    provider: &dyn CryptoProvider,
    method: KeyTransportAlgorithm,
    digests: &BTreeSet<OaepDigestAlgorithm>,
) -> bool {
    #[cfg(feature = "legacy-algorithms")]
    if method == KeyTransportAlgorithm::RsaPkcs1v15 {
        return provider.supports(ProviderCapability::Pkcs1v15Recovery);
    }
    // Admission here identifies an available mechanism; compilation still
    // checks every permitted digest/MGF tuple, never silently dropping a tuple.
    digests.iter().any(|&digest| {
        OAEP_MGF_DIGESTS.into_iter().any(|mgf| {
            digests.contains(&mgf)
                && provider.supports(ProviderCapability::KeyRecovery(
                    &crate::xmlenc::RsaOaepParameters {
                        algorithm: method,
                        digest,
                        mgf_digest: mgf,
                        label: Vec::new(),
                    },
                ))
        })
    })
}
