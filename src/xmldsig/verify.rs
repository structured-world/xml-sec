//! `XMLDSig` reference processing and end-to-end signature verification pipeline.
//!
//! Implements [XMLDSig §4.3.3](https://www.w3.org/TR/xmldsig-core1/#sec-CoreValidation):
//! for each `<Reference>` in `<SignedInfo>`, dereference the URI, apply transforms,
//! compute the digest, and compare with the stored `<DigestValue>`.
//!
//! This module wires together:
//! - [`UriReferenceResolver`] for URI dereference
//! - [`super::transforms::execute_transforms`] for the transform pipeline
//! - the digests of the provider + [`constant_time_eq`] for digest computation
//!   and comparison
//! - `verify_signature_with_pem_key`, with the built-in provider, for full
//!   pipeline validation (`SignedInfo` + `SignatureValue`)

use crate::collections::{Map, Set};
use crate::xml::dom::{Node, NodeId};
use alloc::{
    borrow::{Cow, ToOwned},
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::cell::{Cell, RefCell};
// The transform allowlists the tests and their helpers build.
#[cfg(test)]
use alloc::collections::BTreeSet;

use crate::document::{
    DocumentParseSettings, DocumentView, NodeIdentity, XmlDocument, XmlDocumentError,
};
use crate::hard_limits::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING;
use crate::operation::{
    OperationDecisionReason, OperationExecutionContext, OperationNodeId, OperationNodeKind,
    OperationPlanError, OperationResourceIdentity, OperationStage,
};

#[cfg(test)]
use super::digest::compute_digest;
use super::digest::{DigestAlgorithm, constant_time_eq};
#[cfg(test)]
use super::parse::MAX_REFERENCES_PER_SIGNATURE;
#[cfg(test)]
use super::parse::parse_key_info;
use super::parse::{
    KeyInfo, MAX_X509_DATA_TOTAL_BINARY_LEN, MAX_X509_DECODED_BINARY_LEN, ParseError, Reference,
    RetrievalMethodTransforms, SignatureAlgorithm, SourceOrigin, XMLDSIG_NS,
};
use super::parse::{
    parse_reference_with_xpath_budget, parse_signed_info_with_xpath_budget,
    parse_x509_data_in_session, reference_digest_method,
};
use super::signature::SignatureVerificationError;
#[cfg(feature = "rustcrypto")]
use super::signature::{
    verify_dsa_signature_spki, verify_ecdsa_signature_pem, verify_rsa_signature_pem,
};
#[cfg(test)]
use super::transforms::BASE64_TRANSFORM_URI;
use super::transforms::{
    DEFAULT_IMPLICIT_C14N_URI, Transform, TransformExecutionBudget, TransformOptions,
    XPATH_TRANSFORM_URI, XPathHereSemantics, XPathSignatureParseBudget,
    map_c14n_resource_policy_violation, transform_chain_uses_implicit_c14n,
};
use super::types::{NodeSet, TransformError, subtree_node_id_range};
use super::uri::{
    ExternalResourceMapError, ExternalResourceSet, LazyExternalResources, UriReferenceResolver,
    validate_external_resource_map,
};
use super::whitespace::{is_xml_whitespace_only, normalize_xml_base64_bytes};

mod session;
pub use session::*;
mod capture;
mod external;
pub use capture::SelectedSignatureMethod;
mod signature_value;
mod streamed;
use capture::{CapturedOperation, ScopedCapture, VerificationCapture};
pub use signature_value::verify_signature_value;

const MAX_SIGNATURE_VALUE_LEN: usize = 8192;
const MAX_RETRIEVAL_METHOD_COUNT: usize = 64;

/// One verification operation's immutable policy and its key-material account.
///
/// Policy-aware [`VerifyingKey`] hooks receive this scope so that reading a
/// key's public material is charged to the operation's X.509 allowance and
/// reported as a typed policy violation, never to a fresh account.
#[derive(Clone, Copy)]
pub struct VerificationScope<'a> {
    policy: &'a crate::policy::VerificationPolicy,
    certificates: &'a super::pkix::CertificateSession,
}

impl<'a> VerificationScope<'a> {
    pub(crate) fn new(
        policy: &'a crate::policy::VerificationPolicy,
        certificates: &'a super::pkix::CertificateSession,
    ) -> Self {
        Self {
            policy,
            certificates,
        }
    }

    /// The operation's immutable verification policy.
    #[must_use]
    pub fn policy(&self) -> &'a crate::policy::VerificationPolicy {
        self.policy
    }

    pub(crate) fn certificates(&self) -> &'a super::pkix::CertificateSession {
        self.certificates
    }
}

/// Cryptographic verifier used by [`VerifyContext`].
///
/// This trait intentionally has no `Send + Sync` supertraits so lightweight
/// single-threaded verifiers can be used without additional bounds.
pub trait VerifyingKey {
    /// Borrow public SPKI describing this exact key after successful verification.
    /// This is evidence only, never authorization for native verification or
    /// private-key export. Composite handles expose their leaves instead. This
    /// hook only borrows cached public metadata; it must not allocate, parse,
    /// perform I/O or manufacture a different key after the decision.
    fn association_spki(&self, _algorithm: SignatureAlgorithm) -> Option<&[u8]> {
        None
    }
    /// Exact external execution domain; a key cannot be moved between token sessions.
    fn provider_binding(&self) -> Option<&crate::provider::ProviderBinding> {
        None
    }
    /// Composite resolvers may try individual keys through the selected engine.
    /// `None` identifies a leaf handle. Wrappers must preserve per-key policy
    /// when forwarding the visitor; no public/private key copy is required.
    ///
    /// # Errors
    /// Propagates visitor, per-candidate policy and composite-resolution failures.
    fn verify_candidate_keys(
        &self,
        _verify: &mut dyn FnMut(&dyn VerifyingKey) -> Result<bool, DsigError>,
    ) -> Result<Option<bool>, DsigError> {
        Ok(None)
    }
    /// Borrow public SPKI for native verification, validating method/key binding.
    /// Opaque external keys may return `None`; native providers then fail closed.
    ///
    /// # Errors
    /// Returns method/key binding, policy or public-metadata processing failures.
    fn verification_spki(
        &self,
        _algorithm: SignatureAlgorithm,
    ) -> Result<Option<&[u8]>, DsigError> {
        Ok(None)
    }

    /// Wire encoding already selected by the immutable verification policy.
    fn ecdsa_encoding(&self) -> crate::policy::EcdsaSignatureValueEncoding {
        crate::policy::EcdsaSignatureValueEncoding::XmlDsig
    }
    /// Verify with validated domain separation, rejecting unsupported contexts.
    ///
    /// # Errors
    /// Returns an unsupported context or the key's verification-processing
    /// failure. A completed cryptographic mismatch remains `Ok(false)`.
    fn verify_with_context(
        &self,
        algorithm: SignatureAlgorithm,
        context: &super::SignatureContext,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, DsigError> {
        if !context.as_bytes().is_empty() {
            return Err(super::SignatureVerificationError::UnsupportedAlgorithm {
                uri: algorithm.uri().to_owned(),
            }
            .into());
        }
        self.verify(algorithm, data, signature)
    }
    /// Validate this key against the operation's immutable trust policy.
    ///
    /// Built-in keys override this hook so pre-resolved and resolver-produced
    /// keys enforce identical strength constraints, reading their public
    /// material under the scope's account. Custom opaque keys may retain their
    /// own policy enforcement by accepting the default no-op.
    ///
    /// # Errors
    /// Implementations return policy refusals for incompatible key strength,
    /// permitted usage, encoding, trust or resource constraints.
    fn validate_policy(&self, _scope: &VerificationScope<'_>) -> Result<(), DsigError> {
        Ok(())
    }

    /// Check that `signature_value` has the wire framing required by the
    /// declared algorithm and this key before provider dispatch.
    ///
    /// Key implementations with key-size-dependent framing should override
    /// this method. The default enforces the algorithm-wide `XMLDSig` envelope.
    ///
    /// # Errors
    /// Implementations propagate key-metadata processing failures. An ordinary
    /// framing mismatch is `Ok(false)`, not a provider execution failure.
    fn validate_signature_value(
        &self,
        algorithm: SignatureAlgorithm,
        signature_value: &[u8],
    ) -> Result<bool, DsigError> {
        Ok(super::signature::signature_value_matches_algorithm(
            algorithm,
            signature_value,
        ))
    }

    /// Validate wire framing under the operation's immutable compatibility policy.
    ///
    /// The default delegates to [`VerifyingKey::validate_signature_value`] and
    /// therefore implements only the standard `XMLDSig` framing contract. Custom
    /// keys that support policy-selected wire formats, such as
    /// [`crate::policy::EcdsaSignatureValueEncoding::XmlSecAsn1Der`], must
    /// override this hook rather than accepting both formats implicitly.
    ///
    /// # Errors
    /// Propagates policy and key-metadata processing failures; completed framing
    /// mismatches are `Ok(false)` under the selected wire contract.
    fn validate_signature_value_with_policy(
        &self,
        _scope: &VerificationScope<'_>,
        algorithm: SignatureAlgorithm,
        signature_value: &[u8],
    ) -> Result<bool, DsigError> {
        self.validate_signature_value(algorithm, signature_value)
    }

    /// Verify `signature_value` over `signed_data` with the declared algorithm.
    ///
    /// # Errors
    /// Returns unsupported key/method combinations or verification-processing
    /// failures. A completed cryptographic mismatch is `Ok(false)`.
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        signed_data: &[u8],
        signature_value: &[u8],
    ) -> Result<bool, DsigError>;

    /// Verify after applying operation-scoped compatibility semantics.
    ///
    /// The default delegates to [`VerifyingKey::verify_with_context`]. Custom
    /// keys whose provider input depends on compatibility policy must override
    /// this hook consistently with
    /// [`VerifyingKey::validate_signature_value_with_policy`].
    ///
    /// # Errors
    /// Propagates policy, unsupported-method and verification-processing failures;
    /// a completed cryptographic mismatch remains `Ok(false)`.
    fn verify_with_policy(
        &self,
        _scope: &VerificationScope<'_>,
        algorithm: SignatureAlgorithm,
        context: &super::SignatureContext,
        signed_data: &[u8],
        signature_value: &[u8],
    ) -> Result<bool, DsigError> {
        self.verify_with_context(algorithm, context, signed_data, signature_value)
    }
}

/// Key resolver hook used by [`VerifyContext`] when no pre-set key is provided.
///
/// This trait intentionally has no `Send + Sync` supertraits; callers that need
/// cross-thread sharing can wrap resolvers/keys in their own thread-safe types.
pub trait KeyResolver {
    /// Resolve using the core operation's cumulative candidate and certificate account.
    /// The default charges one custom-resolver dispatch. Implementations searching
    /// multiple candidates override this method, charging each inspection through
    /// `budget` and using its execution account for certificate mechanism work.
    ///
    /// # Errors
    /// Returns invalid policy, cumulative candidate/resource refusal or the
    /// resolver's key/trust processing failure. A complete search miss is `Ok(None)`.
    fn resolve_for_verification_with_budget<'a>(
        &'a self,
        key_info: Option<&KeyInfo>,
        algorithm: SignatureAlgorithm,
        policy: &crate::policy::VerificationPolicy,
        provider: &dyn crate::provider::CryptoProvider,
        budget: &mut super::InspectedKeyCandidateBudget,
    ) -> Result<Option<super::ResolvedVerificationKey<'a>>, DsigError> {
        budget.bind_policy(policy)?;
        budget.charge()?;
        self.resolve_for_verification(key_info, algorithm, policy, provider)
    }

    /// Discover and explicitly authorize a key for an end-to-end operation.
    /// The default preserves discovery only: applications that authorize keys
    /// themselves return `ResolvedVerificationKey::CallerTrusted` explicitly.
    ///
    /// # Errors
    /// Propagates policy/provider-aware key discovery and trust processing
    /// failures; absence of a usable candidate is `Ok(None)`.
    fn resolve_for_verification<'a>(
        &'a self,
        key_info: Option<&KeyInfo>,
        algorithm: SignatureAlgorithm,
        policy: &crate::policy::VerificationPolicy,
        provider: &dyn crate::provider::CryptoProvider,
    ) -> Result<Option<super::ResolvedVerificationKey<'a>>, DsigError> {
        Ok(self
            .resolve_with_policy_and_provider(key_info, algorithm, policy, provider)?
            .map(super::ResolvedVerificationKey::Candidate))
    }
    /// Resolve a verification key from parsed `<KeyInfo>` sources.
    ///
    /// Return `Ok(None)` when no suitable key could be resolved from available
    /// key material (for example, missing `<KeyInfo>` candidates). `VerifyContext`
    /// maps `Ok(None)` to `DsigStatus::Invalid(FailureReason::KeyNotFound)`;
    /// reserve `Err(...)` for resolver failures.
    ///
    /// # Errors
    /// Returns key decoding, unsupported mechanism, policy/resource or resolver
    /// execution failures, rather than a completed search miss.
    fn resolve<'a>(
        &'a self,
        key_info: Option<&KeyInfo>,
        algorithm: SignatureAlgorithm,
    ) -> Result<Option<Box<dyn VerifyingKey + 'a>>, DsigError>;

    /// Resolve under the operation's immutable policy snapshot.
    ///
    /// Implementations that make trust or key-source decisions must override
    /// this method. Resolver implementations that inspect multiple candidates
    /// must enforce [`crate::policy::ResourcePolicy::max_key_candidates`] across
    /// that internal search. The verification pipeline separately requires
    /// capacity for the single candidate returned by any resolver. The default
    /// preserves source-only custom resolvers whose behavior is independent of
    /// other policy fields.
    ///
    /// # Errors
    /// Propagates resolver failures and any implementation-specific policy or
    /// cumulative candidate-budget refusal; a complete miss remains `Ok(None)`.
    fn resolve_with_policy<'a>(
        &'a self,
        key_info: Option<&KeyInfo>,
        algorithm: SignatureAlgorithm,
        _policy: &crate::policy::VerificationPolicy,
    ) -> Result<Option<Box<dyn VerifyingKey + 'a>>, DsigError> {
        self.resolve(key_info, algorithm)
    }

    /// Resolve under both the operation policy and cryptographic provider.
    ///
    /// Resolvers that evaluate cryptographic key metadata, such as
    /// `X509Digest`, must override this hook. The default keeps existing
    /// policy-aware custom resolvers source-compatible.
    ///
    /// # Errors
    /// Propagates resolver, policy/resource, key/certificate decoding and
    /// selected-provider processing failures; a complete miss is `Ok(None)`.
    fn resolve_with_policy_and_provider<'a>(
        &'a self,
        key_info: Option<&KeyInfo>,
        algorithm: SignatureAlgorithm,
        policy: &crate::policy::VerificationPolicy,
        _provider: &dyn crate::provider::CryptoProvider,
    ) -> Result<Option<Box<dyn VerifyingKey + 'a>>, DsigError> {
        self.resolve_with_policy(key_info, algorithm, policy)
    }

    /// Return `true` when this resolver consumes document `<KeyInfo>` material.
    ///
    /// The verification pipeline uses this to decide whether malformed
    /// `<KeyInfo>` should raise `DsigError::ParseKeyInfo` before resolver
    /// execution. Resolvers that ignore document key material can keep the
    /// default `false` to avoid fail-closed parsing on advisory `<KeyInfo>`.
    fn consumes_document_key_info(&self) -> bool {
        false
    }
}

/// Allowed structural URI classes for `XMLDSig` reference and key-source policy.
///
/// External URIs resolve only from bytes supplied through
/// [`VerifyContext::external_resources`]; allowing them never enables I/O.
#[derive(Clone, Copy, PartialEq, Eq)]
#[must_use = "pass the policy to VerifyContext::allowed_uri_types(), or store it for reuse"]
pub struct UriTypeSet {
    /// The admitted classes, one `URI_*` bit each.
    bits: u8,
}

/// The empty URI.
const URI_EMPTY: u8 = 1;
/// Same-document fragments.
const URI_SAME_DOCUMENT: u8 = 2;
/// External URIs naming a local file ([`ExternalUriLocation::Local`]).
const URI_LOCAL: u8 = 4;
/// External URIs with another scheme ([`ExternalUriLocation::Remote`]).
const URI_REMOTE: u8 = 8;

impl core::fmt::Debug for UriTypeSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UriTypeSet")
            .field("empty", &self.allows_empty())
            .field("same_document", &self.allows_same_document())
            .field("local", &self.allows_location(ExternalUriLocation::Local))
            .field("remote", &self.allows_location(ExternalUriLocation::Remote))
            .finish()
    }
}

/// The structural class of a URI, which [`UriTypeSet`] permits or refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriClass {
    /// The empty URI: the whole document holding the signature.
    Empty,
    /// A fragment of the same document (`#id`, `#xpointer(...)`).
    SameDocument,
    /// Anything else, resolved only from caller-supplied bytes.
    External,
}

impl UriClass {
    /// The class of `uri`.
    #[must_use]
    pub fn of(uri: &str) -> Self {
        classify_uri(uri)
    }
}

/// Where an external URI names its resource: a local file, or elsewhere.
/// The core resolves neither (external bytes come only from the caller);
/// a [`UriTypeSet`] may admit the two apart, as libxmlsec1's `local` and
/// `remote` URI types do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalUriLocation {
    /// A `file:` URI, in any case, with no authority or the `localhost` one,
    /// or a URI without a scheme (a relative reference or a plain path).
    Local,
    /// A URI with any other scheme, a `file:` URI naming another host, or on
    /// Windows a path that a UNC network share would resolve.
    Remote,
}

impl ExternalUriLocation {
    /// Where the external `uri` names its resource.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::ExternalUriLocation;
    ///
    /// assert_eq!(ExternalUriLocation::of("data.xml"), ExternalUriLocation::Local);
    /// assert_eq!(ExternalUriLocation::of("FILE:///d.xml"), ExternalUriLocation::Local);
    /// assert_eq!(ExternalUriLocation::of("file://host/d"), ExternalUriLocation::Remote);
    /// assert_eq!(ExternalUriLocation::of("https://e/d"), ExternalUriLocation::Remote);
    /// ```
    #[must_use]
    pub fn of(uri: &str) -> Self {
        Self::of_read(uri, PlainPathReading::PercentDecoded)
    }

    /// Where `uri` names its resource for a reader that opens a reference
    /// without a scheme by `reading`. Read as written, only literal
    /// separators start a UNC path; a `file:` URI is percent-decoded by every
    /// reader.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::{ExternalUriLocation, PlainPathReading};
    ///
    /// let literal = ExternalUriLocation::of_read("%5C%5Creport.xml", PlainPathReading::AsWritten);
    /// assert_eq!(literal, ExternalUriLocation::Local);
    /// ```
    #[must_use]
    pub fn of_read(uri: &str, reading: PlainPathReading) -> Self {
        locate(uri, reading, cfg!(windows))
    }
}

/// How the caller's reader opens an external reference without a scheme,
/// which decides whether escaped separators in it can reach a network share.
/// It describes the caller's I/O, so it belongs to the request, beside the
/// external resources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PlainPathReading {
    /// Percent-decoded, as a URI reference is (RFC 3986 section 2.1). The
    /// default: a reader the core is not told about is assumed to decode.
    #[default]
    PercentDecoded,
    /// As written, the way a file name is opened, as the `xmlsec1` command
    /// opens a local reference.
    AsWritten,
}

/// The [`ExternalUriLocation`] of `uri` for a reader opening scheme-less
/// references by `plain`; `unc_shares` when the platform resolves a path
/// starting with two separators to a network share, as Windows does.
fn locate(uri: &str, plain: PlainPathReading, unc_shares: bool) -> ExternalUriLocation {
    use ExternalUriLocation::{Local, Remote};
    let bytes = uri.as_bytes();
    let (path, decoded) = if bytes
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"file:"))
    {
        let rest = &bytes[5..];
        let path = match rest.strip_prefix(b"//") {
            // RFC 8089 sections 2 and 3: an empty authority or "localhost"
            // names this host, any other a remote one. The authority ends at
            // the next "/", "?" or "#" (RFC 3986 section 3.2).
            Some(after) => {
                let end = after
                    .iter()
                    .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
                    .unwrap_or(after.len());
                let authority = &after[..end];
                if !authority.is_empty() && !authority.eq_ignore_ascii_case(b"localhost") {
                    return Remote;
                }
                &after[end..]
            }
            // "file:/path", or the rootless "file:path" read as a path.
            None => rest,
        };
        // Every reader percent-decodes a `file:` path (RFC 8089 section 2).
        (path, true)
    } else if has_scheme(bytes) {
        return Remote;
    } else {
        (bytes, plain == PlainPathReading::PercentDecoded)
    };
    let unc = if decoded {
        starts_with_two_separators(path)
    } else {
        matches!(path, [b'/' | b'\\', b'/' | b'\\', ..])
    };
    if unc_shares && unc { Remote } else { Local }
}

/// Whether `path` starts with two separators, in any mix of "/" and "\",
/// once the percent-encoding a file read decodes is decoded (`%2F`, `%5C`):
/// Windows resolves such a path to a UNC network share.
pub(crate) fn starts_with_two_separators(path: &[u8]) -> bool {
    let mut rest = path;
    for _ in 0..2 {
        rest = match rest {
            [b'/' | b'\\', tail @ ..]
            | [b'%', b'2', b'f' | b'F', tail @ ..]
            | [b'%', b'5', b'c' | b'C', tail @ ..] => tail,
            _ => return false,
        };
    }
    true
}

/// Whether `uri` starts with a scheme, `ALPHA *( ALPHA / DIGIT / "+" / "-" /
/// "." ) ":"` (RFC 3986 section 3.1). On Windows a single letter before the
/// colon is a drive letter (`C:/file.xml`), not a scheme.
fn has_scheme(uri: &[u8]) -> bool {
    let Some((&first, rest)) = uri.split_first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for (index, &byte) in rest.iter().enumerate() {
        if byte == b':' {
            return !cfg!(windows) || index > 0;
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

fn classify_uri(uri: &str) -> UriClass {
    if uri.is_empty() {
        UriClass::Empty
    } else if uri.starts_with('#') {
        UriClass::SameDocument
    } else {
        UriClass::External
    }
}

impl UriTypeSet {
    /// Create a custom URI policy; `allow_external` admits external URIs at
    /// every location.
    pub const fn new(allow_empty: bool, allow_same_document: bool, allow_external: bool) -> Self {
        // A bool is 0 or 1 (Rust reference, "Boolean type"), so the product
        // keeps the bit or clears it without a branch.
        Self {
            bits: (allow_empty as u8 * URI_EMPTY)
                | (allow_same_document as u8 * URI_SAME_DOCUMENT)
                | (allow_external as u8 * (URI_LOCAL | URI_REMOTE)),
        }
    }

    /// This set admitting external URIs only at the locations given: a local
    /// file (`local`) and another scheme (`remote`), libxmlsec1's `local` and
    /// `remote` URI types.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::UriTypeSet;
    ///
    /// let local = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
    /// assert!(local.allows("part.xml") && local.allows("file:///part.xml"));
    /// assert!(!local.allows("https://example.org/part.xml"));
    /// ```
    pub const fn with_external_locations(mut self, local: bool, remote: bool) -> Self {
        self.bits &= !(URI_LOCAL | URI_REMOTE);
        if local {
            self.bits |= URI_LOCAL;
        }
        if remote {
            self.bits |= URI_REMOTE;
        }
        self
    }

    /// Allow no URI class.
    pub const NONE: Self = Self::new(false, false, false);

    /// Allow only same-document references (`""`, `#id`, `#xpointer(...)`).
    pub const SAME_DOCUMENT: Self = Self::new(true, true, false);

    /// Allow all URI classes.
    ///
    /// External URIs still require an explicit caller-owned resource map.
    pub const ALL: Self = Self::new(true, true, true);

    /// Return whether this set permits the URI's structural class, and for
    /// an external URI its location.
    #[must_use]
    pub fn allows(self, uri: &str) -> bool {
        self.allows_read(uri, PlainPathReading::PercentDecoded)
    }

    /// [`Self::allows`] for a reader that opens a reference without a scheme
    /// by `reading`, which decides an external URI's location
    /// ([`ExternalUriLocation::of_read`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::{PlainPathReading, UriTypeSet};
    ///
    /// let local = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
    /// assert!(local.allows_read("%5C%5Creport.xml", PlainPathReading::AsWritten));
    /// ```
    #[must_use]
    pub fn allows_read(self, uri: &str, reading: PlainPathReading) -> bool {
        match classify_uri(uri) {
            UriClass::Empty => self.allows_empty(),
            UriClass::SameDocument => self.allows_same_document(),
            UriClass::External => self.allows_location(ExternalUriLocation::of_read(uri, reading)),
        }
    }

    /// Whether this set admits `uri` as written, before XML Base resolves it.
    /// A URI with a scheme names its location itself and is checked as
    /// [`Self::allows`] checks it; a relative one takes its location from
    /// its base (under a remote `xml:base` it is remote), so it passes when
    /// any external location is admitted and its resolved form is checked
    /// when it is read.
    #[must_use]
    pub fn allows_written(self, uri: &str) -> bool {
        match classify_uri(uri) {
            UriClass::External if !has_scheme(uri.as_bytes()) => {
                self.bits & (URI_LOCAL | URI_REMOTE) != 0
            }
            UriClass::External | UriClass::Empty | UriClass::SameDocument => self.allows(uri),
        }
    }

    /// Whether this set admits external URIs at `location`.
    #[must_use]
    pub const fn allows_location(self, location: ExternalUriLocation) -> bool {
        let bit = match location {
            ExternalUriLocation::Local => URI_LOCAL,
            ExternalUriLocation::Remote => URI_REMOTE,
        };
        self.bits & bit != 0
    }

    /// Whether this set admits the empty URI.
    #[must_use]
    pub const fn allows_empty(self) -> bool {
        self.bits & URI_EMPTY != 0
    }

    /// Whether this set admits same-document fragments.
    #[must_use]
    pub const fn allows_same_document(self) -> bool {
        self.bits & URI_SAME_DOCUMENT != 0
    }
}

impl Default for UriTypeSet {
    fn default() -> Self {
        Self::SAME_DOCUMENT
    }
}

/// Request-scoped selection of the `XMLDSig` operation node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignatureSelection<'a> {
    /// Require exactly one `Signature` in the complete document.
    #[default]
    UniqueDocumentSignature,
    /// Select the first descendant `Signature` from the document root.
    FirstDocumentSignature,
    /// Select the first descendant `Signature` below the element with this ID.
    FirstSignatureUnderId(&'a str),
    /// Select exactly this `Signature` element of the verified document.
    Exact(NodeIdentity),
}

/// Verification builder/configuration.
#[must_use = "configure the context and call verify(), or store it for reuse"]
#[derive(Clone)]
pub struct VerifyContext<'a> {
    utc_facts: Option<structured_pkix::temporal::LeapTable<'a>>,
    decapsulation_key: Option<&'a dyn crate::provider::KeyDecapsulationKey>,
    established_encapsulation: Option<crate::key_establishment::EstablishedEncapsulation<'a>>,
    key: Option<&'a dyn VerifyingKey>,
    key_resolver: Option<&'a dyn KeyResolver>,
    // Shared with the compiled snapshot it came from; copied only when a
    // builder method customizes it, which also drops the snapshot's identity.
    policy: Arc<crate::policy::VerificationPolicy>,
    /// What `policy` was before one operation read the host's clock into it.
    /// Only the context of that operation has one.
    policy_without_time: Option<Arc<crate::policy::VerificationPolicy>>,
    identity: Option<Arc<crate::policy::PolicyIdentity>>,
    provider: &'a dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
    store_pre_digest: super::KeptInputs,
    external_resources: Option<ExternalResourceSet<'a>>,
    plain_path_reading: PlainPathReading,
    signature_selection: SignatureSelection<'a>,
    id_attributes: &'a [crate::IdAttributeRegistration],
    caller_transforms: Option<&'a dyn super::caller::CallerTransforms>,
    stylesheet_resources: Option<&'a Arc<dyn super::StylesheetResources>>,
    reads_ended: super::ReadsEnded,
    /// The stylesheets' work an earlier part of the operation spent, which
    /// this verification's stylesheets count on from kind by kind.
    #[cfg(feature = "xslt")]
    xslt_spent: super::XsltUsage,
}

impl<'a> VerifyContext<'a> {
    /// Create a context with conservative defaults.
    ///
    /// Defaults:
    /// - no pre-set key, no key resolver
    /// - manifests disabled
    /// - same-document URIs only
    /// - all transforms allowed
    /// - pre-digest buffers not stored
    pub fn new() -> Self {
        Self {
            utc_facts: None,
            decapsulation_key: None,
            established_encapsulation: None,
            key: None,
            key_resolver: None,
            policy: Arc::new(crate::policy::VerificationPolicy::default()),
            policy_without_time: None,
            identity: None,
            provider: crate::provider::default_provider(),
            xml_backend: crate::XmlBackend::default(),
            store_pre_digest: super::KeptInputs::NONE,
            external_resources: None,
            plain_path_reading: PlainPathReading::PercentDecoded,
            signature_selection: SignatureSelection::UniqueDocumentSignature,
            id_attributes: &[],
            caller_transforms: None,
            stylesheet_resources: None,
            reads_ended: super::ReadsEnded::default(),
            #[cfg(feature = "xslt")]
            xslt_spent: super::XsltUsage::default(),
        }
    }

    /// Continue an operation whose earlier part (a key's `KeyInfo` read run
    /// separately) ended its external reads as `ended`: a refusal there ends
    /// this verification's reads too, as it would in one call.
    pub fn reads_ended(mut self, ended: super::ReadsEnded) -> Self {
        self.reads_ended = ended;
        self
    }

    /// Continue an operation whose earlier part (a key's `KeyInfo` read run
    /// separately) spent `spent` of its stylesheets' work: this
    /// verification's stylesheets count on from it kind by kind, so each
    /// kind keeps one total, as it would in one call. A kind that part used
    /// up leaves this verification none of it; the others stay whole.
    #[cfg(feature = "xslt")]
    pub fn xslt_spent(mut self, spent: super::XsltUsage) -> Self {
        self.xslt_spent = spent;
        self
    }

    /// The operation's transform budget. With stylesheets built in, every
    /// caller resumes it from what an earlier part spent
    /// ([`Self::resume_stylesheets`]) before the operation starts; only that
    /// step can refuse, so the budget itself is infallible in both builds.
    fn transform_budget(&self) -> TransformExecutionBudget {
        TransformExecutionBudget::from_resources(&self.policy.resources)
            .with_xml_backend(self.xml_backend)
    }

    /// Counts `budget`'s stylesheets on from what an earlier part spent
    /// ([`Self::xslt_spent`]); a kind past its limit refuses the operation.
    #[cfg(feature = "xslt")]
    fn resume_stylesheets(
        &self,
        budget: &TransformExecutionBudget,
    ) -> Result<(), crate::policy::PolicyViolation> {
        budget.resume_xslt(&self.xslt_spent)
    }

    /// Run the transforms `callers` implements as steps of the signature's
    /// chains: an algorithm the core does not implement is resolved against
    /// them and admitted by the policy as a built-in algorithm is.
    pub fn caller_transforms(mut self, callers: &'a dyn super::caller::CallerTransforms) -> Self {
        self.caller_transforms = Some(callers);
        self
    }

    /// Let the stylesheets of the references' XSLT transforms read from
    /// `source` (`xsl:import`, `xsl:include`, `document()`), at the external
    /// locations the policy's
    /// [`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)
    /// admits, within the operation's external-resource limits. A reference
    /// is transformed only after the signature value verified, so a forged
    /// signature makes the source read nothing. A key's `RetrievalMethod`
    /// chain reads nothing from it.
    pub fn stylesheet_resources(mut self, source: &'a Arc<dyn super::StylesheetResources>) -> Self {
        self.stylesheet_resources = Some(source);
        self
    }

    /// The budgets of one operation, its chains admitting the caller
    /// transforms' algorithms.
    fn operation_budgets(
        &self,
        transforms: TransformExecutionBudget,
    ) -> VerificationOperationBudgets<'a> {
        let budgets =
            VerificationOperationBudgets::with_transforms(&self.policy, transforms, self.utc_facts);
        if let Some(callers) = self.caller_transforms {
            budgets
                .xpath_parse
                .borrow_mut()
                .admit_callers(super::transforms::AdmittedCallers::read(callers));
        }
        budgets
    }

    /// Supply application-owned UTC history for certificate evidence. The
    /// context borrows the table; it neither copies it nor discovers updates.
    pub fn utc_facts(mut self, facts: structured_pkix::temporal::LeapTable<'a>) -> Self {
        self.utc_facts = Some(facts);
        self
    }

    /// Set a pre-resolved verification key.
    ///
    /// Built-in [`super::VerificationKey`] values are validated against the
    /// same operation key-strength policy as resolver-produced keys. Custom
    /// opaque [`VerifyingKey`] implementations retain responsibility for any
    /// key metadata that the core cannot inspect.
    pub fn key(mut self, key: &'a dyn VerifyingKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Recover the HMAC secret using an explicit recipient private key.
    /// Policy must grant the exact experimental KEM. A valid KEM/HMAC result
    /// is not evidence of sender identity.
    pub fn decapsulation_key(mut self, key: &'a dyn crate::provider::KeyDecapsulationKey) -> Self {
        self.decapsulation_key = Some(key);
        self
    }

    /// Verify with the HMAC key set by [`Self::key`], which the caller already
    /// recovered from the ML-KEM `EncryptedKey` named by `mechanism`. The
    /// signature's `KeyInfo` must carry exactly that mechanism and policy must
    /// grant its parameter set, as for [`Self::decapsulation_key`]; a valid
    /// result is likewise not evidence of sender identity.
    pub fn established_encapsulation(
        mut self,
        mechanism: crate::key_establishment::EstablishedEncapsulation<'a>,
    ) -> Self {
        self.established_encapsulation = Some(mechanism);
        self
    }

    /// Whether the operation's key comes from a KEM rather than a sender key.
    fn encapsulated(&self) -> bool {
        self.decapsulation_key.is_some() || self.established_encapsulation.is_some()
    }

    /// Set a key resolver fallback used when `key()` is not provided.
    pub fn key_resolver(mut self, resolver: &'a dyn KeyResolver) -> Self {
        self.key_resolver = Some(resolver);
        self
    }

    /// Replace the complete immutable verification policy snapshot.
    pub fn policy(mut self, policy: crate::policy::VerificationPolicy) -> Self {
        self.policy = Arc::new(policy);
        self.identity = None;
        self
    }

    /// Enforce a shared immutable policy snapshot without copying it, as an
    /// application that publishes one snapshot to many operations does.
    pub fn shared_policy(mut self, policy: Arc<crate::policy::VerificationPolicy>) -> Self {
        self.policy = policy;
        self.identity = None;
        self
    }

    /// Enforce a published snapshot as is and report its identity.
    pub(crate) fn snapshot(
        mut self,
        policy: &Arc<crate::policy::VerificationPolicy>,
        identity: Option<&Arc<crate::policy::PolicyIdentity>>,
    ) -> Self {
        self.policy = Arc::clone(policy);
        self.identity = identity.cloned();
        self
    }

    /// The policy to change for a builder customization: no longer the
    /// published snapshot, so its identity no longer describes it.
    fn customized_policy(&mut self) -> &mut crate::policy::VerificationPolicy {
        self.identity = None;
        Arc::make_mut(&mut self.policy)
    }

    /// Select the cryptographic provider for this verification operation.
    pub fn provider(mut self, provider: &'a dyn crate::provider::CryptoProvider) -> Self {
        self.provider = provider;
        self
    }

    /// Select the compiled XML parser backend for this verification operation.
    pub fn xml_backend(mut self, backend: crate::XmlBackend) -> Self {
        self.xml_backend = backend;
        self
    }

    /// Enable or disable `<Manifest>` processing.
    ///
    /// Process references only when this Signature authenticated the original
    /// Manifest or an ancestor through an ID-based same-document reference
    /// using only canonicalization transforms (or implicit canonicalization).
    /// Such Manifests may be nested or outside Signature; physical ancestry
    /// alone never authenticates them. Authenticated Manifest references can
    /// establish the next discovery frontier through the same operation state.
    /// Filtering or binary transforms do not prove complete original structure.
    /// Unsigned/unreferenced Manifests are skipped.
    /// Whole-document same-document references such as `URI=""` or
    /// `URI="#xpointer(/)"` do not establish an element-specific Manifest
    /// authentication proof for this option.
    ///
    /// Manifests are parsed and processed only after the `SignedInfo` references
    /// and `SignatureValue` both validate. Their digest mismatches, policy
    /// violations, and processing failures are then reported independently in
    /// `VerifyResult::manifest_references` and do not alter `VerifyResult::status`.
    /// Callers that enable `process_manifests(true)` must inspect
    /// `VerifyResult::manifest_references` in addition to `VerifyResult::status`
    /// when interpreting `verify()` results.
    /// Structural/parse errors in Manifest content abort `verify()` and are
    /// returned as `Err(...)`, as does a spent operation resource limit, which
    /// says nothing about the Reference that reached it.
    pub fn process_manifests(mut self, enabled: bool) -> Self {
        self.customized_policy().manifest_processing = if enabled {
            crate::policy::ManifestProcessing::Process
        } else {
            crate::policy::ManifestProcessing::Ignore
        };
        self
    }

    /// Restrict allowed reference URI classes.
    pub fn allowed_uri_types(mut self, types: UriTypeSet) -> Self {
        self.customized_policy().uris.references = types;
        self
    }

    /// Restrict URI classes used to retrieve key material from `<KeyInfo>`.
    ///
    /// This policy is independent from [`Self::allowed_uri_types`]: allowing an
    /// external signed payload does not implicitly allow external key retrieval.
    /// Same-document retrieval is enabled by default; external retrieval requires
    /// an explicit opt-in and still uses only caller-supplied resources.
    pub fn allowed_retrieval_method_uri_types(mut self, types: UriTypeSet) -> Self {
        self.customized_policy().uris.retrieval_methods = types;
        self
    }

    /// Provide external URI payloads explicitly.
    ///
    /// The map is the I/O boundary of the References and the key material
    /// they and `KeyInfo` read: the core itself never performs network or
    /// filesystem access. A stylesheet's reads come from the separate source
    /// of [`Self::stylesheet_resources`]. External URIs must also be
    /// enabled through [`UriTypeSet`]. Map keys are RFC 3986 resolved URI
    /// identities: use normalized paths with dot segments removed, retain
    /// query suffixes and remove fragment suffixes, which select inside a
    /// resource (section 3.5): bytes for `doc.xml#a` and `doc.xml#` are
    /// supplied as `doc.xml`.
    pub fn external_resources(mut self, resources: &'a BTreeMap<String, Vec<u8>>) -> Self {
        self.external_resources = Some(ExternalResourceSet::Map(resources));
        self
    }

    /// Provide external URI payloads on demand, in place of
    /// [`Self::external_resources`]: a resource is fetched only when a
    /// reference dereferences it, and every signature's `SignatureValue` is
    /// checked before its references are, so a forged signature fetches none
    /// of the resources it names. The same URI and policy rules apply. The
    /// two sources are alternatives: the one set last is used. External key
    /// material is never read from this source, so a verifier that needs it
    /// supplies every resource through [`Self::external_resources`].
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::VerifyContext;
    /// use xml_sec::xmldsig::uri::LazyExternalResources;
    ///
    /// let fetch = |_: &str, _: usize| Err(0);
    /// let resources = LazyExternalResources::new(["urn:payload".to_owned()], &fetch);
    /// let _context = VerifyContext::new().lazy_external_resources(&resources);
    /// ```
    pub fn lazy_external_resources(mut self, resources: &'a LazyExternalResources<'a>) -> Self {
        self.external_resources = Some(ExternalResourceSet::Lazy(resources));
        self
    }

    /// How the reader behind the external resources opens a reference
    /// without a scheme, which decides whether the policy's location check
    /// sees escaped separators in it as a UNC path. The default assumes it
    /// percent-decodes them; a reader that opens the name as written, as
    /// the `xmlsec1` command does, sets [`PlainPathReading::AsWritten`].
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::{PlainPathReading, VerifyContext};
    ///
    /// let _context = VerifyContext::new().plain_path_reading(PlainPathReading::AsWritten);
    /// ```
    pub fn plain_path_reading(mut self, reading: PlainPathReading) -> Self {
        self.plain_path_reading = reading;
        self
    }

    /// Select the operation start node by its XML ID value.
    ///
    /// Verification selects the first descendant `<Signature>` in document
    /// order. This is request context, not a policy decision, and mirrors
    /// libxmlsec1's depth-first `xmlSecFindNode` start-node contract.
    pub fn start_node_id(mut self, id: &'a str) -> Self {
        self.signature_selection = SignatureSelection::FirstSignatureUnderId(id);
        self
    }

    /// Select the first descendant `<Signature>` from the document root.
    ///
    /// This is the libxmlsec1 command-line operation-root contract. The library
    /// default remains fail-closed and requires a unique document signature.
    pub fn first_document_signature(mut self) -> Self {
        self.signature_selection = SignatureSelection::FirstDocumentSignature;
        self
    }

    /// Verify exactly the `Signature` element `signature`, an identity of the
    /// document passed to [`Self::verify_document`] or [`Self::verify_parsed`].
    ///
    /// This is the caller-selected operation node of libxmlsec1's
    /// `xmlSecDSigCtxVerify`; other signatures of the document are ignored.
    pub fn signature(mut self, signature: NodeIdentity) -> Self {
        self.signature_selection = SignatureSelection::Exact(signature);
        self
    }

    /// Add caller-declared ID attributes for start-node and Reference lookup.
    pub fn id_attributes(mut self, registrations: &'a [crate::IdAttributeRegistration]) -> Self {
        self.id_attributes = registrations;
        self
    }

    /// Allow bounded internal DTD declarations while keeping external entity
    /// resolution disabled. This is off by default.
    pub fn allow_internal_dtd(mut self, enabled: bool) -> Self {
        self.customized_policy().xml.allow_internal_dtd = enabled;
        self
    }

    /// Restrict allowed transform and canonicalization algorithms by URI.
    ///
    /// Example values:
    /// - `http://www.w3.org/2000/09/xmldsig#enveloped-signature`
    /// - `http://www.w3.org/2001/10/xml-exc-c14n#`
    ///
    /// The allowlist covers explicit Reference and `RetrievalMethod` transforms,
    /// the declared `SignedInfo` canonicalization method, and implicit default
    /// C14N (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`) when a Reference
    /// transform chain ends as a node set.
    pub fn allowed_transforms<I, S>(mut self, transforms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.customized_policy().transforms.allowed_algorithms =
            Some(transforms.into_iter().map(Into::into).collect());
        self
    }

    /// Store pre-digest buffers for diagnostics.
    ///
    /// Retained reference buffers and canonicalized `<SignedInfo>` share a
    /// non-configurable 32 MiB safety ceiling. Canonicalized `<SignedInfo>` is
    /// charged even when diagnostic retention is disabled because signature
    /// verification always materializes it. Overflow remains a typed policy
    /// violation at both low-level and end-to-end entry points.
    pub fn store_pre_digest(mut self, enabled: bool) -> Self {
        self.store_pre_digest = if enabled {
            super::KeptInputs::ALL
        } else {
            super::KeptInputs::NONE
        };
        self
    }

    /// [`Self::store_pre_digest`] for the inputs `kept` names alone: the
    /// others are neither retained nor charged.
    pub fn keep_inputs(mut self, kept: super::KeptInputs) -> Self {
        self.store_pre_digest = kept;
        self
    }

    /// Select the node returned by `XPath`'s `here()` extension function.
    ///
    /// The default follows `XMLDSig` and returns the `<XPath>` parameter.
    /// Use [`XPathHereSemantics::XmlSecLegacy`] only for documents known to
    /// have been generated with libxmlsec1's `<Transform>` interpretation.
    pub fn xpath_here_semantics(mut self, semantics: XPathHereSemantics) -> Self {
        self.customized_policy().transforms.xpath_here_semantics = semantics;
        self
    }

    /// CMS processing under this context's provider and verification policy,
    /// as a session it verifies uses: a token checked before any signature
    /// is verified obeys the same digest, signature and key policy.
    #[cfg(feature = "cms")]
    #[must_use]
    pub fn cms_provider(&self) -> crate::xmldsig::cms::CmsProvider<'_> {
        crate::xmldsig::cms::CmsProvider::new(self.provider, &self.policy)
    }

    fn allowed_transform_uris(&self) -> crate::policy::TransformAdmission<'_> {
        self.policy.transforms.admission()
    }

    fn transform_options(&self) -> TransformOptions<'_> {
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
            // Resident References apply this where their output is digested;
            // a detached payload's completion applies the same decision to
            // the bytes the caller streams.
            .empty_digest_input(self.policy.transforms.empty_digest_input)
            .callers(self.caller_transforms)
            .admission(self.policy.transforms.admission())
    }

    /// Verify one `XMLDSig` signature using this context.
    ///
    /// Returns `Ok(VerifyResult)` for both valid and invalid signatures; inspect
    /// `VerifyResult::status` for the core `<SignedInfo>` and signature-value
    /// outcome. When Manifest processing is enabled, inspect every
    /// `VerifyResult::manifest_references` entry separately. `Err(...)` is
    /// reserved for pipeline failures.
    ///
    /// # Errors
    /// Returns XML/structure, policy/resource, resolution or selected-provider
    /// processing failures; completed invalid signatures remain result statuses.
    pub fn verify(&self, xml: &str) -> Result<VerifyResult, DsigError> {
        verify_signature_with_context(xml, self)
    }

    /// Verify one signature while its document is read, without its tree.
    ///
    /// The result is the one [`Self::verify`] gives. What stays in memory is
    /// bounded by the policy whatever the length of the document: the
    /// signature element, and the document up to the end of the signature
    /// when that is needed again; see [`StreamedInput`](super::StreamedInput).
    /// `max_xml_document_bytes`, `max_xml_nodes` and `max_xml_parse_work_bytes`
    /// bound the parts that become trees, not the document as a whole;
    /// `max_streamed_document_bytes` and `max_streaming_work_bytes` do.
    ///
    /// The signature value is verified before any content is digested. A
    /// `Reference` may select the document, an element by ID, or an external
    /// resource. Its transforms may remove the enveloped signature, then
    /// canonicalize or decode Base64, then decode Base64 again. Everything
    /// that needs the tree is refused with [`DsigError::NotStreamable`] and is
    /// never processed another way.
    ///
    /// # Errors
    /// Returns what [`Self::verify`] returns, the failures of the source, and
    /// what cannot be processed in one pass.
    pub fn verify_streamed(
        &self,
        input: super::StreamedInput<'_>,
    ) -> Result<super::StreamedVerification, DsigError> {
        streamed::verify(self, input)
    }

    /// Verify a signature against a retained owned document generation.
    ///
    /// The active XML input policy is revalidated against the document's parse
    /// provenance as well as its current byte and node counts. In particular, a
    /// strict context rejects a document that required internal DTD support.
    ///
    /// # Errors
    /// Returns document provenance/policy mismatch or XML, resource, resolution
    /// and selected-provider processing failures.
    pub fn verify_document(&self, document: &XmlDocument) -> Result<VerifyResult, DsigError> {
        verify_signature_document_with_context(document, self)
    }

    /// Verify an input the caller parsed for this operation, for example to
    /// read its key hints, instead of parsing the text again.
    ///
    /// The same pipeline as [`Self::verify`] on a document parsed under this
    /// context's policy, for example with
    /// [`XmlDocument::parse_with_policy_and_backend`]. The parser work spent on
    /// the document is charged to this operation, exactly as `verify` charges
    /// its own parse; [`Self::verify_document`] instead treats a retained
    /// document's parse as a separate, earlier operation.
    ///
    /// # Errors
    /// Returns document provenance/policy mismatch or XML, resource, resolution
    /// and selected-provider processing failures.
    pub fn verify_parsed(&self, document: &XmlDocument) -> Result<VerifyResult, DsigError> {
        verify_signature_parsed_with_context(document, self)
    }

    /// Verify every Signature in one retained document generation.
    ///
    /// All signatures share the operation's work and retention budgets. A
    /// malformed or invalid signature is retained as an individual outcome,
    /// never silently skipped. Call [`VerifyEvidence::accepted`] with the
    /// current document before accepting the request; a successful return
    /// alone is not validation. [`VerifyEvidence::all_valid`] is historical
    /// mathematical diagnostics only and does not revalidate document generation.
    ///
    /// # Errors
    /// Returns request/document preparation, provenance, policy or aggregate
    /// resource failures. Individual signature failures remain in the evidence.
    pub fn verify_all(&self, document: &XmlDocument) -> Result<VerifyEvidence, DsigError> {
        verify_all_document(document, self, &VerificationRequest::default())
    }

    /// Discover bounded Signature identities without key or digest work.
    ///
    /// These are untrusted selection handles, not verification evidence. Use
    /// them to authorize request keys even when Signatures have no XML ID.
    ///
    /// # Errors
    /// Returns invalid policy, incompatible document provenance or exhaustion
    /// of the snapshot's signature discovery allowance.
    pub fn signature_identities(
        &self,
        document: &XmlDocument,
    ) -> Result<Vec<NodeIdentity>, DsigError> {
        self.policy.validate()?;
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        document.with_view(|view| {
            let count = count_signature_nodes(view, self.policy.resources.max_signatures)?;
            let mut identities = Vec::with_capacity(count);
            for node in view.document().descendants() {
                if node.has_tag_name((XMLDSIG_NS, "Signature")) {
                    identities.push(view.node_identity(node));
                }
            }
            Ok(identities)
        })
    }

    /// Verify all signatures against explicit caller-selected targets and keys.
    ///
    /// Requests are not policy: they cannot permit algorithms, URI classes or
    /// XML features forbidden by the immutable policy snapshot.
    ///
    /// # Errors
    /// Returns invalid request identities/requirements, document provenance,
    /// policy or aggregate resource failures. Individual failures remain evidence.
    pub fn verify_request(
        &self,
        document: &XmlDocument,
        request: &VerificationRequest<'_>,
    ) -> Result<VerifyEvidence, DsigError> {
        verify_all_document(document, self, request)
    }
}

/// Application requirement for the independently verified signatures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignatureRequirement {
    /// Every discovered signature must pass, and at least one must exist.
    #[default]
    All,
    /// Explicitly tolerate other invalid signatures if this many pass.
    AtLeast(usize),
    /// Require exactly this many discovered signatures, all passing.
    Exactly(usize),
}

/// Explicit key authorization for one stable, caller-selected Signature.
pub struct CallerTrustedSignatureKey<'a> {
    /// Signature that this key is authorized to verify.
    pub signature: NodeIdentity,
    /// Application-owned key; embedded `KeyInfo` cannot override it.
    pub key: &'a dyn VerifyingKey,
}

/// Request data, immutably borrowed for one verification operation.
#[derive(Default)]
pub struct VerificationRequest<'a> {
    /// Elements whose complete expanded content must be authenticated.
    /// Comments and an enveloped Signature are not part of this assertion.
    pub expected_targets: &'a [NodeIdentity],
    /// Per-signature trusted keys. Duplicate/foreign/stale mappings fail closed.
    pub trusted_keys: &'a [CallerTrustedSignatureKey<'a>],
    /// Explicit external bytes; no implicit I/O or configuration discovery.
    pub external_resources: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// Required multi-signature outcome; zero counts are invalid requests.
    pub signatures: SignatureRequirement,
    /// Opaque caller correlation value, never read from XML or used as trust.
    pub correlation: Option<[u8; 16]>,
}

impl VerificationRequest<'_> {
    /// Refuse `count` expected targets beyond what `policy` admits, so a
    /// caller resolving targets from IDs can refuse before resolving any.
    ///
    /// # Errors
    /// Returns [`DsigError::InvalidRequest`] when `count` exceeds the policy's
    /// `max_references`.
    pub const fn check_target_count(
        policy: &crate::policy::VerificationPolicy,
        count: usize,
    ) -> Result<(), DsigError> {
        if count > policy.resources.max_references {
            return Err(DsigError::InvalidRequest {
                reason: "too many expected coverage targets",
            });
        }
        Ok(())
    }
}

/// Outcome for one exact Signature, including pipeline failures.
#[derive(Debug)]
pub struct SignatureEvidence {
    identity: NodeIdentity,
    result: Result<VerifyResult, DsigError>,
    /// The audit of a failed verification; a completed one keeps its audit in
    /// [`VerifyResult::policy`].
    failure_policy: crate::policy::PolicyAudit,
}

impl SignatureEvidence {
    /// Stable identity of the Signature actually processed.
    #[must_use]
    pub const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// Individual outcome. Digest matches do not imply signature validity.
    pub const fn result(&self) -> &Result<VerifyResult, DsigError> {
        &self.result
    }

    /// The individual outcome itself, for a caller that returns its error as
    /// the cause of its own.
    ///
    /// # Errors
    /// The failure that [`Self::result`] shows.
    pub fn into_result(self) -> Result<VerifyResult, DsigError> {
        self.result
    }

    /// What the policy decided while verifying this Signature, whatever the
    /// outcome. A failure the policy caused is its last decision, recorded as
    /// [`crate::policy::PolicyDecision::Rejected`]: the operation went on to
    /// the document's other Signatures.
    #[must_use]
    pub const fn policy(&self) -> &crate::policy::PolicyAudit {
        match &self.result {
            Ok(result) => &result.policy,
            Err(_) => &self.failure_policy,
        }
    }

    /// Turn a completed verification into `error`, keeping the decisions it
    /// made and appending those `operation` made since.
    fn fail(
        &mut self,
        error: DsigError,
        operation: &OperationExecutionContext<
            &crate::policy::VerificationPolicy,
            &VerificationOperationBudgets,
        >,
    ) {
        let mut audit = match &mut self.result {
            Ok(result) => core::mem::take(&mut result.policy),
            Err(_) => core::mem::take(&mut self.failure_policy),
        };
        let failure = failed_signature_audit(operation, &error, audit.identity.as_ref());
        audit.decisions.extend(failure.decisions);
        self.failure_policy = audit;
        self.result = Err(error);
    }

    fn new(
        identity: NodeIdentity,
        result: Result<VerifyResult, DsigError>,
        operation: &OperationExecutionContext<
            &crate::policy::VerificationPolicy,
            &VerificationOperationBudgets,
        >,
        policy_identity: Option<&Arc<crate::policy::PolicyIdentity>>,
    ) -> Self {
        let failure_policy = match &result {
            Ok(_) => crate::policy::PolicyAudit::default(),
            Err(error) => failed_signature_audit(operation, error, policy_identity),
        };
        Self {
            identity,
            result,
            failure_policy,
        }
    }
}

/// The audit of a Signature whose verification failed: the decisions made
/// before the failure, then the refusal when the policy caused it.
fn failed_signature_audit(
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    error: &DsigError,
    identity: Option<&Arc<crate::policy::PolicyIdentity>>,
) -> crate::policy::PolicyAudit {
    if let DsigError::Policy(violation) = error {
        // Verification names refused algorithms by their typed URI; an
        // unrecognized one fails parsing before any allowlist check.
        operation.record_policy(crate::policy::PolicyDecision::Rejected(violation.clone()));
    }
    operation.audit(identity)
}

/// Bounded outcomes for all signatures in one document generation.
#[derive(Debug)]
#[must_use = "inspect the individual outcomes before accepting the document"]
pub struct VerifyEvidence<V = Vec<SignatureEvidence>> {
    document: NodeIdentity,
    signatures: V,
    accepted: bool,
    correlation: Option<[u8; 16]>,
    policy_identity: Option<Arc<crate::policy::PolicyIdentity>>,
}

impl<V: core::ops::Deref<Target = [SignatureEvidence]>> VerifyEvidence<V> {
    /// Whether the explicit request requirements hold for this document.
    /// Foreign documents or any mutation after verification invalidate acceptance.
    ///
    /// # Errors
    /// Returns the document identity/generation refusal for stale or foreign evidence.
    pub fn accepted(&self, document: &XmlDocument) -> Result<bool, DsigError> {
        document.with_view(|view| {
            view.resolve_node(self.document)?;
            Ok(self.accepted)
        })
    }

    /// Uninterpreted correlation value supplied by the caller.
    #[must_use]
    pub const fn correlation(&self) -> Option<[u8; 16]> {
        self.correlation
    }

    /// The published snapshot this operation enforced, also when the document
    /// held no Signature; `None` when the caller built or customized the
    /// policy. Each Signature's decisions are in [`SignatureEvidence::policy`].
    #[must_use]
    pub fn policy_identity(&self) -> Option<&crate::policy::PolicyIdentity> {
        self.policy_identity.as_deref()
    }

    /// Prove complete expanded element content under an authorized signature.
    ///
    /// This does not claim source-byte equality, comment coverage or protection
    /// of the owning enveloped Signature. Arbitrary XPath/binary transforms
    /// remain indeterminate rather than falsely covering their original input.
    /// The exact document generation must still exist; wrapping an unsigned
    /// sibling with a matching name cannot satisfy an identity-based assertion.
    ///
    /// # Errors
    /// Returns stale/foreign evidence or target identities, or an invalid
    /// request when the target is not an element.
    pub fn covers_element(
        &self,
        document: &XmlDocument,
        target: NodeIdentity,
    ) -> Result<bool, DsigError> {
        document.with_view(|view| self.covers_element_in(view, target))
    }

    fn covers_element_in(
        &self,
        view: DocumentView<'_>,
        target: NodeIdentity,
    ) -> Result<bool, DsigError> {
        view.resolve_node(self.document)?;
        let target_node = view.resolve_node(target)?;
        if !target_node.is_element() {
            return Err(DsigError::InvalidRequest {
                reason: "coverage target must be an element",
            });
        }
        let target_id = target_node.id().get();
        for signature in self.signatures() {
            let Ok(result) = &signature.result else {
                continue;
            };
            if result.status != DsigStatus::Valid
                || !matches!(
                    result.key_trust,
                    super::KeyTrustEvidence::CallerTrusted
                        | super::KeyTrustEvidence::ValidatedX509(_)
                )
            {
                continue;
            }
            let signature_node = view.resolve_node(signature.identity)?;
            for reference in result
                .signed_info_references
                .iter()
                .chain(&result.manifest_references)
            {
                if reference.status != DsigStatus::Valid {
                    continue;
                }
                let Some(root) = reference.target_identity else {
                    continue;
                };
                if reference.coverage == ReferenceCoverage::TransformedData {
                    continue;
                }
                let root = view.resolve_node(root)?;
                // The normalized arena assigns contiguous preorder IDs;
                // reuse the same subtree contract as node-set subtraction,
                // rather than walking depth for every report/target pair.
                if !subtree_node_id_range(root).contains(&target_id) {
                    continue;
                }
                if reference.coverage == ReferenceCoverage::EnvelopedElementContent
                    && subtree_node_id_range(signature_node).contains(&target_id)
                {
                    continue;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Outcomes in document order, including malformed signatures.
    #[must_use]
    pub fn signatures(&self) -> &[SignatureEvidence] {
        &self.signatures
    }

    /// The outcomes themselves, in the order of [`Self::signatures`].
    #[must_use]
    pub fn into_signatures(self) -> V {
        self.signatures
    }

    /// Whether a nonempty set of signatures and their processed Manifests passed.
    ///
    /// This is a historical mathematical outcome, not current-document
    /// authorization. Use `accepted(document)` for generation-bound acceptance.
    #[must_use]
    pub fn all_valid(&self) -> bool {
        !self.signatures.is_empty()
            && self.signatures.iter().all(|entry| {
                entry.result.as_ref().is_ok_and(|result| {
                    result.status == DsigStatus::Valid
                        && result
                            .manifest_references
                            .iter()
                            .all(|reference| reference.status == DsigStatus::Valid)
                })
            })
    }
}

impl Default for VerifyContext<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-reference verification result.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[must_use = "inspect status before accepting the reference result"]
pub struct ReferenceResult {
    /// Exact Reference node when processing a retained document.
    pub reference_identity: Option<NodeIdentity>,
    /// Resolved same-document target, not an untrusted URI claim.
    pub target_identity: Option<NodeIdentity>,
    /// SHA-256 identity of resolved external bytes before transforms. This is
    /// provenance, not signer authorization or an original-element proof.
    pub external_resource_fingerprint: Option<[u8; 32]>,
    /// How the bytes of an external Reference reached this result; `None` for
    /// a same-document Reference or one without completed external bytes.
    pub external_payload: Option<ExternalPayload>,
    /// What can be proven about original element-content coverage.
    pub coverage: ReferenceCoverage,
    /// Whether this reference came from `<SignedInfo>` or `<Manifest>`.
    pub reference_set: ReferenceSet,
    /// Zero-based index within `reference_set`.
    pub reference_index: usize,
    /// URI from the `<Reference>` element (for diagnostics).
    pub uri: String,
    /// Digest algorithm used.
    pub digest_algorithm: DigestAlgorithm,
    /// Reference verification status.
    pub status: DsigStatus,
    /// Pre-digest bytes (populated when `store_pre_digest` is enabled).
    pub pre_digest_data: Option<Vec<u8>>,
}

/// Provenance of an external Reference's bytes. A report must not present an
/// attested digest as bytes this library hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExternalPayload {
    /// Resident bytes from the caller's external resource map.
    Resident,
    /// Bytes the caller streamed through a verified session and the selected
    /// provider digested; `external_resource_fingerprint` covers them.
    Streamed,
    /// A digest the caller computed over the payload it paired with this
    /// Reference. No byte passed through this library.
    Attested,
}

/// Conservative coverage classification for the original semantic document.
///
/// `XMLDSig` 1.1 §8.1.1 protects only transformed data. Unknown projection is
/// deliberately not promoted to complete original-element coverage.
/// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Signed>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReferenceCoverage {
    /// No complete original-element coverage proof (binary or arbitrary filter).
    TransformedData,
    /// Expanded element names, attributes and content, excluding comments.
    ElementContent,
    /// Element content except the owning Signature subtree and comments.
    EnvelopedElementContent,
}

/// Origin of a processed `<Reference>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReferenceSet {
    /// `<Reference>` under `<SignedInfo>`.
    SignedInfo,
    /// `<Reference>` under `<Object>/<Manifest>`.
    Manifest,
}

/// Verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DsigStatus {
    /// Signature/reference is cryptographically valid.
    Valid,
    /// Signature/reference is invalid with a concrete reason.
    Invalid(FailureReason),
    /// A `<Reference>` was not dereferenced or transformed because the
    /// signature over `<SignedInfo>` did not verify. Never an overall status.
    NotProcessed,
}

/// Why `XMLDSig` verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureReason {
    /// `<DigestValue>` mismatch for a `<Reference>` at `ref_index`.
    ReferenceDigestMismatch {
        /// Zero-based index of the failing `<Reference>` in its processed set.
        ///
        /// On per-reference verification entries, use
        /// `ReferenceResult::reference_set` to distinguish the `<SignedInfo>`
        /// and `<Manifest>` reference sets.
        ///
        /// When this reason appears in `VerifyResult::status` without an
        /// accompanying `ReferenceResult`, `ref_index` always refers to the
        /// `<SignedInfo>` reference set.
        ref_index: usize,
    },
    /// `<Reference>` rejected by URI/transform allowlist policy.
    ReferencePolicyViolation {
        /// Zero-based index of the failing `<Reference>` in its processed set.
        ref_index: usize,
    },
    /// `<Reference>` processing failed (dereference, transform, missing URI).
    ReferenceProcessingFailure {
        /// Zero-based index of the failing `<Reference>` in its processed set.
        ref_index: usize,
    },
    /// External `<Reference>` whose bytes the caller has not supplied.
    ReferenceUnavailable {
        /// Zero-based index of the unavailable `<Reference>` in its processed set.
        ref_index: usize,
    },
    /// `<SignatureValue>` does not match canonicalized `<SignedInfo>`.
    SignatureMismatch,
    /// No verification key was configured or could be resolved.
    KeyNotFound,
}

/// Result of processing all `<Reference>` elements in `<SignedInfo>`.
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "check first_failure/results before accepting the reference set"]
pub struct ReferencesResult {
    /// Per-reference results, one per `<Reference>` in order.
    pub results: Vec<ReferenceResult>,
    /// Index of the first reference that did not pass, if any.
    pub first_failure: Option<usize>,
}

impl ReferencesResult {
    /// Whether all references passed digest verification.
    #[must_use]
    pub fn all_valid(&self) -> bool {
        self.results
            .iter()
            .all(|result| matches!(result.status, DsigStatus::Valid))
    }
}

/// Process a single `<Reference>`: dereference URI → apply transforms → compute
/// digest → compare with stored `<DigestValue>`.
///
/// # Arguments
///
/// - `reference`: The parsed `<Reference>` element.
/// - `resolver`: URI resolver for the document.
/// - `signature_node`: The `<Signature>` element (for enveloped-signature transform).
/// - `reference_set`: Whether this reference belongs to `<SignedInfo>` or `<Manifest>`.
/// - `reference_index`: Zero-based index of this reference inside `reference_set`.
/// - `store_pre_digest`: If true, store the pre-digest bytes in the result,
///   subject to the signature-wide diagnostic retention ceiling.
///
/// # Errors
///
/// Returns `Err` for processing failures (URI dereference, transform errors).
/// Digest mismatch is NOT an error; it produces
/// `Ok(ReferenceResult { status: Invalid(ReferenceDigestMismatch { .. }) })`.
pub fn process_reference(
    reference: &Reference,
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    reference_set: ReferenceSet,
    reference_index: usize,
    store_pre_digest: bool,
) -> Result<ReferenceResult, ReferenceProcessingError> {
    let execution_budget = TransformExecutionBudget::default();
    let canonicalized_data_budget = CanonicalizedDataBudget::default();
    let execution = ReferenceExecutionContext {
        store_pre_digest,
        transform_options: TransformOptions::default().id_attributes(resolver.id_registrations()),
        transform_budget: &execution_budget,
        canonicalized_data_budget: &canonicalized_data_budget,
        provider: crate::provider::default_provider(),
        capture: &(),
    };
    process_reference_with_options(
        reference,
        resolver,
        signature_node,
        reference_set,
        reference_index,
        reference_origin_node(signature_node, reference_set, reference_index),
        &execution,
    )
}

fn reference_origin_node<'a, 'input>(
    signature_node: Node<'a, 'input>,
    reference_set: ReferenceSet,
    reference_index: usize,
) -> Option<Node<'a, 'input>> {
    let is_reference = |node: &Node<'_, '_>| {
        node.is_element()
            && node.tag_name().namespace() == Some(XMLDSIG_NS)
            && node.tag_name().name() == "Reference"
    };
    match reference_set {
        ReferenceSet::SignedInfo => signature_node
            .children()
            .find(|node| {
                node.is_element()
                    && node.tag_name().namespace() == Some(XMLDSIG_NS)
                    && node.tag_name().name() == "SignedInfo"
            })?
            .children()
            .filter(is_reference)
            .nth(reference_index),
        ReferenceSet::Manifest => signature_node
            .children()
            .filter(|node| {
                node.is_element()
                    && node.tag_name().namespace() == Some(XMLDSIG_NS)
                    && node.tag_name().name() == "Object"
            })
            .flat_map(|object| {
                object.children().filter(|node| {
                    node.is_element()
                        && node.tag_name().namespace() == Some(XMLDSIG_NS)
                        && node.tag_name().name() == "Manifest"
                })
            })
            .flat_map(|manifest| manifest.children().filter(is_reference))
            .nth(reference_index),
    }
}

fn bind_external_evidence(
    result: &mut ReferenceResult,
    reference: &Reference,
    observed: &OperationResourceIdentity,
    budgets: &VerificationOperationBudgets<'_>,
    resolver: &UriReferenceResolver<'_>,
) {
    let OperationResourceIdentity::BorrowedExternal { uri, .. } = observed else {
        return;
    };
    // Only a Reference that obtained the bytes itself describes them, whether
    // its digest matched or not: one refused or left without bytes does not
    // borrow the evidence of another Reference that fetched the same URI.
    if result.external_payload != Some(ExternalPayload::Resident) {
        return;
    }
    // Without transforms a valid SHA-256 DigestValue was just compared against
    // the digest of exactly these bytes, so it is their fingerprint; not when
    // a fragment selected part of them, whose canonical form it digests.
    let selects_fragment = reference
        .uri
        .as_deref()
        .and_then(|uri| uri.split_once('#'))
        .is_some_and(|(_, fragment)| !fragment.is_empty());
    let digested = (result.status == DsigStatus::Valid
        && reference.transforms.is_empty()
        && !selects_fragment
        && reference.digest_method == DigestAlgorithm::Sha256)
        .then(|| <[u8; 32]>::try_from(reference.digest_value.as_slice()).ok())
        .flatten();
    result.external_resource_fingerprint =
        budgets.external_resource_fingerprint(uri, resolver, digested);
}

fn bind_reference_evidence(
    result: &mut ReferenceResult,
    reference: &Reference,
    view: DocumentView<'_>,
    origin: Option<Node<'_, '_>>,
    observed: &OperationResourceIdentity,
) {
    result.reference_identity = origin.map(|node| view.node_identity(node));
    if let OperationResourceIdentity::DocumentNode(target) = observed {
        result.target_identity = Some(*target);
        // A later node-set transform can reparse C14N output, so arbitrary
        // chains cannot retain an original subtree claim. This classification
        // describes proven element content, never discarded comments or the
        // namespace-declaration spelling normalized by canonicalization.
        result.coverage = element_coverage(&reference.transforms);
    }
}

/// What the digest over `transforms` of an element says about its content.
fn element_coverage(transforms: &[Transform]) -> ReferenceCoverage {
    let mut enveloped = false;
    let mut canonicalized = false;
    for transform in transforms {
        match transform {
            Transform::C14n(_) if !canonicalized => canonicalized = true,
            Transform::Enveloped if !canonicalized => enveloped = true,
            _ => return ReferenceCoverage::TransformedData,
        }
    }
    if enveloped {
        ReferenceCoverage::EnvelopedElementContent
    } else {
        ReferenceCoverage::ElementContent
    }
}

struct ReferenceExecutionContext<'a, C = ()> {
    store_pre_digest: bool,
    transform_options: TransformOptions<'a>,
    transform_budget: &'a TransformExecutionBudget,
    canonicalized_data_budget: &'a CanonicalizedDataBudget,
    provider: &'a dyn crate::provider::CryptoProvider,
    capture: &'a C,
}

struct CanonicalizedDataBudget {
    remaining: Cell<usize>,
    max_bytes: usize,
}

struct VerificationOperationBudgets<'a> {
    key_info_parse: RefCell<super::parse::KeyInfoParseUsage>,
    key_candidates: RefCell<super::InspectedKeyCandidateBudget<'a>>,
    key_establishment: RefCell<crate::key_establishment::KeyEstablishmentUsage>,
    transforms: TransformExecutionBudget,
    canonicalized: CanonicalizedDataBudget,
    xpath_parse: RefCell<XPathSignatureParseBudget>,
    key_info_materialization: RefCell<KeyInfoMaterializationState>,
    external_resource_fingerprints: RefCell<Map<String, [u8; 32]>>,
    resolved_reference_resources: RefCell<Map<NodeId, OperationResourceIdentity>>,
}

impl<'a> VerificationOperationBudgets<'a> {
    fn with_transforms(
        policy: &crate::policy::VerificationPolicy,
        transforms: TransformExecutionBudget,
        utc_facts: Option<structured_pkix::temporal::LeapTable<'a>>,
    ) -> Self {
        let key_info_parse = super::parse::KeyInfoParseUsage::new(&policy.resources);
        let key_candidates = super::InspectedKeyCandidateBudget::with_ingestion(
            policy,
            &key_info_parse.certificates,
            utc_facts,
        );
        let xpath_parse = XPathSignatureParseBudget::for_execution(
            &policy.resources,
            policy.xml,
            policy.transforms.xslt_stylesheet_semantics,
            &transforms,
        );
        Self {
            key_info_parse: RefCell::new(key_info_parse),
            key_candidates: RefCell::new(key_candidates),
            key_establishment: RefCell::default(),
            transforms,
            canonicalized: CanonicalizedDataBudget::with_limit(
                policy.resources.effective_canonicalized_bytes(),
            ),
            xpath_parse: RefCell::new(xpath_parse),
            key_info_materialization: RefCell::new(KeyInfoMaterializationState::default()),
            external_resource_fingerprints: RefCell::new(Map::default()),
            resolved_reference_resources: RefCell::new(Map::default()),
        }
    }

    /// One resolver borrows the same immutable map for the entire request, so
    /// each URI is hashed at most once, and not at all when `digested` is given.
    fn external_resource_fingerprint(
        &self,
        uri: &str,
        resolver: &UriReferenceResolver<'_>,
        digested: Option<[u8; 32]>,
    ) -> Option<[u8; 32]> {
        if let Some(fingerprint) = self.external_resource_fingerprints.borrow().get(uri) {
            return Some(*fingerprint);
        }
        let fingerprint = digested.or_else(|| resolver.external_resource_fingerprint(uri))?;
        self.external_resource_fingerprints
            .borrow_mut()
            .insert(uri.to_owned(), fingerprint);
        Some(fingerprint)
    }

    fn resource_identity_for_reference(
        &self,
        reference: &Reference,
        index: usize,
        resolver: &UriReferenceResolver<'_>,
        view: DocumentView<'_>,
        origin: Option<Node<'_, '_>>,
    ) -> OperationResourceIdentity {
        let Some(uri) = reference.uri.as_deref() else {
            return OperationResourceIdentity::Generated("omitted-reference", index);
        };
        if uri.is_empty() || uri.starts_with('#') {
            return resolver
                .node_id_for_reference_resource(
                    uri,
                    Some(self.transforms.node_set_materialization()),
                )
                .ok()
                .flatten()
                .map(|node| OperationResourceIdentity::DocumentNode(view.node_identity_by_id(node)))
                .unwrap_or(OperationResourceIdentity::Generated(
                    "missing-document-reference",
                    index,
                ));
        }

        let resolved_uri;
        let uri = if let Some(origin) = origin {
            if let Some(identity) = self.resolved_reference_resources.borrow().get(&origin.id()) {
                return identity.clone();
            }
            // XML Base Second Edition §4.2 resolves the external reference in
            // its owning element's context. Identity and execution must agree.
            // https://www.w3.org/TR/2009/REC-xmlbase-20090128/#resolving
            let Ok(absolute_uri) = crate::c14n::xml_base::resolve_uri_from_node_with_budget(
                origin,
                uri,
                self.transforms.xml_base_resolution(),
            ) else {
                return OperationResourceIdentity::Generated(
                    "unresolved-external-reference",
                    index,
                );
            };
            resolved_uri = absolute_uri;
            resolved_uri.as_str()
        } else {
            uri
        };
        let identity = resolver
            .external_resource_identity(uri)
            .unwrap_or(OperationResourceIdentity::MissingExternal);
        if let Some(origin) = origin {
            self.resolved_reference_resources
                .borrow_mut()
                .insert(origin.id(), identity.clone());
        }
        identity
    }
}

struct VerificationPlanNodes {
    document: OperationNodeId,
    key_materialization: OperationNodeId,
    key: OperationNodeId,
    canonicalization: OperationNodeId,
    crypto: OperationNodeId,
}

/// Plan `SignedInfo` authentication only. Reference digests are added after the
/// signature verifies, as dependencies of the accepted crypto node (W3C XML
/// Signature Best Practices BP1): their URIs are not resolved before that.
/// <https://www.w3.org/TR/xmldsig-bestpractices/#bp-authenticate-signature-first>
fn compile_verification_operation_plan(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
) -> Result<VerificationPlanNodes, SignatureVerificationPipelineError> {
    operation
        .validate_document_view(view)
        .map_err(map_verification_plan_error)?;
    let document_node = operation.add_node(
        OperationNodeKind::Document,
        OperationStage::Parse,
        Some(OperationResourceIdentity::DocumentNode(
            view.node_identity(signature_node),
        )),
    );
    let key_materialization_resource = resolver.external_resource_set_identity();
    let key_materialization = operation.add_node(
        OperationNodeKind::Key { index: 0 },
        OperationStage::Resolve,
        Some(key_materialization_resource.clone()),
    );
    let key_node = operation.add_node(
        OperationNodeKind::Key { index: 1 },
        OperationStage::Resolve,
        None,
    );
    operation
        .add_dependency(key_materialization, document_node)
        .map_err(map_verification_plan_error)?;
    operation
        .add_dependency(key_node, key_materialization)
        .map_err(map_verification_plan_error)?;
    let canonicalization = operation.add_node(
        OperationNodeKind::Canonicalization,
        OperationStage::Canonicalization,
        None,
    );
    operation
        .add_dependency(canonicalization, document_node)
        .map_err(map_verification_plan_error)?;
    let crypto = operation.add_node(OperationNodeKind::Crypto, OperationStage::Crypto, None);
    operation
        .add_dependency(crypto, key_node)
        .map_err(map_verification_plan_error)?;
    operation
        .add_dependency(crypto, canonicalization)
        .map_err(map_verification_plan_error)?;
    operation.compile().map_err(map_verification_plan_error)?;
    Ok(VerificationPlanNodes {
        document: document_node,
        key_materialization,
        key: key_node,
        canonicalization,
        crypto,
    })
}

fn map_verification_plan_error(error: OperationPlanError) -> SignatureVerificationPipelineError {
    SignatureVerificationPipelineError::OperationPlan(error.to_string())
}

impl Default for CanonicalizedDataBudget {
    fn default() -> Self {
        Self {
            remaining: Cell::new(CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING),
            max_bytes: CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING,
        }
    }
}

impl CanonicalizedDataBudget {
    fn remaining(&self) -> usize {
        self.remaining.get()
    }

    fn charge(&self, bytes: usize) -> Result<(), ReferenceProcessingError> {
        self.charge_policy(bytes).map_err(Into::into)
    }

    fn charge_policy(&self, bytes: usize) -> Result<(), crate::policy::PolicyViolation> {
        let available = self.remaining.get();
        let Some(remaining) = available.checked_sub(bytes) else {
            self.remaining.set(0);
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum: self.max_bytes,
                actual: self
                    .max_bytes
                    .saturating_add(bytes.saturating_sub(available)),
            });
        };
        self.remaining.set(remaining);
        Ok(())
    }

    fn with_limit(max_bytes: usize) -> Self {
        Self {
            remaining: Cell::new(max_bytes),
            max_bytes,
        }
    }
}

fn process_reference_with_options<C: VerificationCapture>(
    reference: &Reference,
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    reference_set: ReferenceSet,
    reference_index: usize,
    reference_node: Option<Node<'_, '_>>,
    execution: &ReferenceExecutionContext<'_, C>,
) -> Result<ReferenceResult, ReferenceProcessingError> {
    execution
        .capture
        .admit_digest(reference_node.map(Node::id), reference.digest_method)?;
    // 1. Dereference URI. Omitted URI is distinct from URI="" in XMLDSig and
    // must be rejected until caller-provided external object resolution exists.
    let uri = reference
        .uri
        .as_deref()
        .ok_or(ReferenceProcessingError::MissingUri)?;
    let (
        super::transforms::ReferenceDigest {
            digest: computed_digest,
            pre_digest,
        },
        external_payload,
    ) = match execution
        .capture
        .streamed_digest(reference_set, reference_index)
    {
        Some(digest) => (digest?, None),
        None => digest_reference(
            reference,
            uri,
            resolver,
            signature_node,
            reference_node,
            execution,
        )?,
    };
    execution
        .capture
        .computed_digest(reference_node.map(Node::id))?;
    execution
        .capture
        .digest_value(reference_set, reference_index, &computed_digest);

    // 4. Compare with stored DigestValue (constant-time)
    let status = if constant_time_eq(&computed_digest, &reference.digest_value) {
        DsigStatus::Valid
    } else {
        DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch {
            ref_index: reference_index,
        })
    };

    // Already charged chunk by chunk as it was retained.
    let pre_digest_data = pre_digest;

    Ok(ReferenceResult {
        reference_identity: None,
        target_identity: None,
        external_resource_fingerprint: None,
        external_payload,
        coverage: ReferenceCoverage::TransformedData,
        reference_set,
        reference_index,
        uri: uri.to_owned(),
        digest_algorithm: reference.digest_method,
        status,
        pre_digest_data,
    })
}

/// Dereferences `uri`, applies the transforms of `reference` and digests the
/// result.
fn digest_reference<C: VerificationCapture>(
    reference: &Reference,
    uri: &str,
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    reference_node: Option<Node<'_, '_>>,
    execution: &ReferenceExecutionContext<'_, C>,
) -> Result<(super::transforms::ReferenceDigest, Option<ExternalPayload>), ReferenceProcessingError>
{
    let initial_data = reference_node
        .map_or_else(
            || {
                resolver.dereference_with_budget(
                    uri,
                    execution.transform_budget.node_set_materialization(),
                )
            },
            |node| {
                resolver.dereference_from_with_budget(
                    uri,
                    node,
                    execution.transform_budget.node_set_materialization(),
                    execution.transform_budget.xml_base_resolution(),
                )
            },
        )
        .map_err(ReferenceProcessingError::UriDereference)?;
    // This Reference obtained the bytes of an external resource itself,
    // whether it digests them or the part a fragment selects in them.
    let external_payload = matches!(
        initial_data,
        super::TransformData::Resource { .. } | super::TransformData::ResourceFragment { .. }
    )
    .then_some(ExternalPayload::Resident);

    // 2. Apply transform chain
    let source = reference_node.unwrap_or(signature_node);
    let containing_signature =
        super::transforms::enveloped_signature_for_reference(source, &reference.transforms, || {
            execution.transform_budget.charge_node_filter_work(1)
        })
        .map_err(ReferenceProcessingError::Transform)?;
    // A stylesheet of the chain reads within the operation's external
    // resource budget, which its references are read within.
    #[cfg(feature = "xslt")]
    let options = execution
        .transform_options
        .external_resource_budget(resolver.external_resource_budget());
    #[cfg(not(feature = "xslt"))]
    let options = execution.transform_options;
    // 3. Compute the digest while the final transform output is produced;
    // its bytes are retained only when the caller asked for them.
    let digest = super::transforms::digest_reference_transforms_with_budget(
        source,
        containing_signature,
        initial_data,
        &reference.transforms,
        options,
        execution.transform_budget,
        execution.transform_budget.xml_parse_work(),
        super::transforms::DigestRequest {
            provider: execution.provider,
            algorithm: reference.digest_method,
            retain_pre_digest: execution.store_pre_digest,
            // Each retained chunk is charged to the diagnostic budget before
            // it is copied, so an oversized input is refused uncopied.
            retention: super::transforms::RetainedCharge::Every(&|bytes| {
                execution.canonicalized_data_budget.charge_policy(bytes)
            }),
            empty_input: execution.transform_options.empty_digest_decision(),
        },
    )?;
    Ok((digest, external_payload))
}

impl From<super::transforms::ReferenceDigestError> for ReferenceProcessingError {
    fn from(error: super::transforms::ReferenceDigestError) -> Self {
        match error {
            // The retention allowance is the operation's, as it was when charged
            // after the copy.
            super::transforms::ReferenceDigestError::Transform(TransformError::Policy(
                violation @ crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                    ..
                },
            )) => Self::from(violation),
            super::transforms::ReferenceDigestError::Transform(error) => Self::Transform(error),
            super::transforms::ReferenceDigestError::Provider(error) => error.into(),
        }
    }
}

/// Process every `<Reference>` element in a `<SignedInfo>`, each with its own
/// result (`XMLDSig` 1.1 §3.2.1).
///
/// A digest mismatch, a policy violation, an unavailable external resource
/// and a URI/transform failure are per-reference results;
/// `ReferencesResult::first_failure` names the first of them. This does not
/// verify `SignatureValue`: callers verifying a signature must authenticate
/// `SignedInfo` before trusting these instructions.
///
/// # Errors
///
/// Returns `Err` for a resource refusal or provider failure, which stops all
/// remaining references.
pub fn process_all_references(
    references: &[Reference],
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    store_pre_digest: bool,
) -> Result<ReferencesResult, ReferenceProcessingError> {
    let execution_budget = TransformExecutionBudget::default();
    let canonicalized_data_budget = CanonicalizedDataBudget::default();
    let execution = ReferenceExecutionContext {
        store_pre_digest,
        transform_options: TransformOptions::default().id_attributes(resolver.id_registrations()),
        transform_budget: &execution_budget,
        canonicalized_data_budget: &canonicalized_data_budget,
        provider: crate::provider::default_provider(),
        capture: &(),
    };
    process_all_references_with_options(references, resolver, signature_node, &execution)
}

fn process_all_references_with_options(
    references: &[Reference],
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    execution: &ReferenceExecutionContext<'_>,
) -> Result<ReferencesResult, ReferenceProcessingError> {
    let mut results = Vec::with_capacity(references.len());
    let mut first_failure = None;
    for (i, reference) in references.iter().enumerate() {
        let result = process_reference_with_options(
            reference,
            resolver,
            signature_node,
            ReferenceSet::SignedInfo,
            i,
            reference_origin_node(signature_node, ReferenceSet::SignedInfo, i),
            execution,
        )
        .or_else(|error| {
            let reason = error.into_reference_failure(i)?;
            Ok::<_, ReferenceProcessingError>(reference_failure_result(
                reference,
                ReferenceSet::SignedInfo,
                i,
                DsigStatus::Invalid(reason),
            ))
        })?;
        if result.status != DsigStatus::Valid && first_failure.is_none() {
            first_failure = Some(i);
        }
        results.push(result);
    }
    Ok(ReferencesResult {
        results,
        first_failure,
    })
}

/// Result of a `<Reference>` that produced no digest, before evidence binding.
fn reference_failure_result(
    reference: &Reference,
    reference_set: ReferenceSet,
    reference_index: usize,
    status: DsigStatus,
) -> ReferenceResult {
    ReferenceResult {
        reference_identity: None,
        target_identity: None,
        external_resource_fingerprint: None,
        external_payload: None,
        coverage: ReferenceCoverage::TransformedData,
        reference_set,
        reference_index,
        uri: reference
            .uri
            .clone()
            .unwrap_or_else(|| "<omitted>".to_owned()),
        digest_algorithm: reference.digest_method,
        status,
        pre_digest_data: None,
    }
}

/// Errors during reference processing.
///
/// Distinct from digest mismatch (which is a validation result, not a processing error).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReferenceProcessingError {
    /// The current shared execution refused original digest-receipt retention.
    #[error("shared reference execution: {0}")]
    SharedExecution(#[from] structured_asn1::memory::MemoryError),
    /// The immutable verification policy rejected reference processing.
    #[error("verification policy violation: {0}")]
    Policy(#[from] crate::policy::PolicyViolation),

    /// The selected provider could not compute the declared digest.
    #[error("cryptographic provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    /// `<Reference>` omitted the `URI` attribute, which we do not resolve implicitly.
    #[error("reference URI is required; omitted URI references are not supported")]
    MissingUri,

    /// URI dereference failed.
    #[error("URI dereference failed: {0}")]
    UriDereference(#[source] super::types::TransformError),

    /// Transform execution failed.
    #[error("transform failed: {0}")]
    Transform(#[source] super::types::TransformError),
}

impl ReferenceProcessingError {
    fn into_policy_violation(self) -> Result<crate::policy::PolicyViolation, Self> {
        match self {
            Self::Policy(error)
            | Self::UriDereference(TransformError::Policy(error))
            | Self::Transform(TransformError::Policy(error)) => Ok(error),
            error => Err(error),
        }
    }

    /// The policy refusal this error carries, wherever it was raised.
    fn policy_violation(&self) -> Option<&crate::policy::PolicyViolation> {
        match self {
            Self::Policy(violation)
            | Self::UriDereference(TransformError::Policy(violation))
            | Self::Transform(TransformError::Policy(violation)) => Some(violation),
            _ => None,
        }
    }

    /// Whether this error spent a limit every Reference of the operation
    /// draws on, so a later result would be a refusal, not a finding.
    fn exhausts_operation(&self) -> bool {
        self.policy_violation().is_some_and(exhausts_operation)
    }

    /// The policy refusal that [`Self::into_reference_failure`] turns into this
    /// Reference's own outcome; a refusal of a shared limit stays terminal and
    /// is none.
    fn reference_policy_violation(&self) -> Option<&crate::policy::PolicyViolation> {
        self.policy_violation()
            .filter(|violation| !exhausts_operation(violation))
    }

    /// `Ok` is this Reference's own outcome (`XMLDSig` 1.1 §3.2.1 validates each
    /// Reference independently); `Err` stays terminal for the whole operation.
    fn into_reference_failure(self, ref_index: usize) -> Result<FailureReason, Self> {
        self.reference_failure(ref_index).ok_or(self)
    }

    /// This Reference's own outcome, `None` if the error is terminal.
    fn reference_failure(&self, ref_index: usize) -> Option<FailureReason> {
        match self {
            Self::SharedExecution(_) | Self::Provider(_) => None,
            Self::Policy(violation) => policy_failure(violation, ref_index),
            Self::MissingUri => Some(FailureReason::ReferenceProcessingFailure { ref_index }),
            Self::UriDereference(error) | Self::Transform(error) => {
                transform_failure(error, ref_index)
            }
        }
    }
}

/// The outcome `violation` gives one Reference, `None` if it is terminal.
fn policy_failure(
    violation: &crate::policy::PolicyViolation,
    ref_index: usize,
) -> Option<FailureReason> {
    (!exhausts_operation(violation))
        .then_some(FailureReason::ReferencePolicyViolation { ref_index })
}

/// The outcome `error` gives one Reference, `None` if it is terminal.
fn transform_failure(error: &TransformError, ref_index: usize) -> Option<FailureReason> {
    match error {
        TransformError::Policy(violation) => policy_failure(violation, ref_index),
        // A resource the caller's source lacks, the Reference's own or a
        // stylesheet module of its transforms, is unavailable to it alone.
        TransformError::ExternalResourceUnavailable(_) => {
            Some(FailureReason::ReferenceUnavailable { ref_index })
        }
        error => is_reference_local_transform_error(error)
            .then_some(FailureReason::ReferenceProcessingFailure { ref_index }),
    }
}

/// Whether `violation` spent a limit every Reference of the operation draws
/// on. The document size and its depth, node and namespace-binding limits
/// bound each XML document on its own, so refusing one document spends
/// nothing another Reference shares.
fn exhausts_operation(violation: &crate::policy::PolicyViolation) -> bool {
    use crate::policy::resource_name::{
        XML_DEPTH, XML_DOCUMENT, XML_NAMESPACE_BINDINGS, XML_NODES,
    };
    matches!(
        violation,
        crate::policy::PolicyViolation::ResourceLimit { resource, .. }
            if ![XML_DOCUMENT, XML_DEPTH, XML_NODES, XML_NAMESPACE_BINDINGS].contains(resource)
    )
}

/// Failures determined by one Reference's own URI, transforms or content.
/// Anything else, including stringly typed XSLT errors that can carry work
/// exhaustion, stays terminal.
fn is_reference_local_transform_error(error: &TransformError) -> bool {
    use crate::c14n::C14nError;
    use crate::document::XmlDocumentError;
    // Undecodable content belongs to its Reference, and so does content
    // decoding past the document size, which bounds that document alone.
    if matches!(
        error,
        TransformError::XmlParse(XmlDocumentError::Encoding(_))
            | TransformError::AccountedXmlEncoding(_)
    ) {
        return true;
    }
    matches!(
        error,
        TransformError::TypeMismatch { .. }
            | TransformError::ElementNotFound(_)
            | TransformError::AccountedElementNotFound(_)
            | TransformError::UnsupportedUri(_)
            | TransformError::AccountedUnsupportedUri(_)
            | TransformError::ExternalResourceFragment(_)
            | TransformError::AccountedExternalResourceFragment(_)
            | TransformError::InvalidFragment
            | TransformError::UnsupportedTransform(_)
            | TransformError::AccountedUnsupportedTransform(_)
            | TransformError::Base64(_)
            | TransformError::XPath(_)
            | TransformError::AccountedXPath(_)
            | TransformError::Relationship(_)
            | TransformError::CrossDocumentSignatureNode
            | TransformError::CrossDocumentNodeSetInput
            | TransformError::C14n(
                C14nError::Parse(_)
                    | C14nError::InvalidNode
                    | C14nError::RelativeNamespace
                    | C14nError::UnsupportedAlgorithm(_)
            )
            | TransformError::XmlParse(XmlDocumentError::Parse(_))
    )
}

/// End-to-end `XMLDSig` verification result for one `<Signature>`.
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "inspect status before accepting the document"]
pub struct VerifyResult {
    /// Key authorization, independent of `status`; neither alone authorizes data.
    pub key_trust: super::KeyTrustEvidence,
    /// Core `XMLDSig` status for the `<SignedInfo>` references and signature value.
    ///
    /// Manifest reference failures do not alter this field; inspect
    /// [`Self::manifest_references`] before accepting Manifest-backed data.
    pub status: DsigStatus,
    /// One result per `<SignedInfo>` `<Reference>`, in order. Each Reference
    /// has its own outcome once `SignatureValue` verifies; before that, none
    /// is dereferenced and each reports [`DsigStatus::NotProcessed`].
    pub signed_info_references: Vec<ReferenceResult>,
    /// `<Manifest>` reference results.
    /// Populated only when `VerifyContext::process_manifests(true)` is enabled
    /// and core signature validation succeeds.
    /// Includes references whose original Manifest or ancestor is authenticated
    /// by this Signature's structure-preserving references. Manifests may be
    /// nested or outside Signature; DOM ancestry alone never authenticates them.
    /// Each entry has an independent status that does not alter [`Self::status`].
    /// Callers must inspect every entry before accepting Manifest-backed data.
    /// Unsigned/unreferenced Manifest blocks are skipped, so an
    /// empty list does not imply that no Manifest elements existed in `verify()` input.
    pub manifest_references: Vec<ReferenceResult>,
    /// Canonicalized `<SignedInfo>` bytes when `store_pre_digest` is enabled
    /// and verification reaches `SignedInfo` canonicalization.
    pub canonicalized_signed_info: Option<Vec<u8>>,
    /// What the verification policy decided for this signature, and the
    /// published snapshot it enforced.
    pub policy: crate::policy::PolicyAudit,
}

impl From<structured_base64::Base64Error> for DsigError {
    fn from(error: structured_base64::Base64Error) -> Self {
        Self::SignatureValueBase64(error)
    }
}

/// Errors while running end-to-end `XMLDSig` verification.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DsigError {
    /// The current shared execution refused work or storage admission.
    #[error("shared verification execution: {0}")]
    SharedExecution(#[from] structured_asn1::memory::MemoryError),
    /// Key establishment failed before the consuming MAC.
    #[error(transparent)]
    KeyEstablishment(#[from] crate::key_establishment::KeyEstablishmentError),
    /// Caller-supplied request identities or requirements are inconsistent.
    #[error("invalid verification request: {reason}")]
    InvalidRequest {
        /// Concrete invariant violated before signature execution.
        reason: &'static str,
    },
    /// The compiled verification policy rejected an operation input.
    #[error("verification policy violation: {0}")]
    Policy(#[from] crate::policy::PolicyViolation),

    /// A query-funded algorithm rejection; the URI retains its charge until drop.
    #[error("verification policy violation: {operation} policy rejects algorithm {algorithm}")]
    AccountedPolicyAlgorithm {
        /// Operation evaluating the algorithm.
        operation: &'static str,
        /// Rejected algorithm URI, owned by the current query's account.
        algorithm: structured_asn1::memory::OwnedText,
    },

    /// The selected provider cannot execute the requested operation.
    #[error("cryptographic provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    /// XML parsing failed.
    #[error("XML parse error: {0}")]
    XmlParse(#[from] crate::xml::dom::ParseError),

    /// The owned XML document boundary rejected the document or identity.
    #[error("XML document error: {0}")]
    Document(#[from] crate::document::XmlDocumentError),

    /// Required signature element is missing.
    #[error("missing required element: <{element}>")]
    MissingElement {
        /// Name of the missing element.
        element: &'static str,
    },

    /// Signature element tree shape violates `XMLDSig` structure requirements.
    #[error("invalid Signature structure: {reason}")]
    InvalidStructure {
        /// Validation failure reason.
        reason: &'static str,
    },

    /// The authenticated dependency graph could not be compiled or executed.
    #[error("invalid operation plan: {0}")]
    OperationPlan(String),

    /// The requested operation start node is absent or has a duplicate ID.
    #[error("selected node ID is missing or ambiguous: {id}")]
    SelectedNodeUnavailable {
        /// Caller-provided XML ID value.
        id: String,
    },

    /// `<SignedInfo>` parsing failed.
    #[error("failed to parse SignedInfo: {0}")]
    ParseSignedInfo(#[source] super::parse::ParseError),

    /// `<KeyInfo>` parsing failed.
    #[error("failed to parse KeyInfo: {0}")]
    ParseKeyInfo(#[source] super::parse::ParseError),

    /// Configuration-driven key resolution failed.
    #[error("key resolution failed: {0}")]
    KeyResolution(#[from] super::keys::KeyResolutionError),

    /// `<Object>/<Manifest>/<Reference>` parsing failed.
    #[error("failed to parse Manifest reference: {0}")]
    ParseManifestReference(#[source] ParseError),

    /// Reference processing failed.
    #[error("reference processing failed: {0}")]
    Reference(#[source] ReferenceProcessingError),

    /// `SignedInfo` canonicalization failed.
    #[error("SignedInfo canonicalization failed: {0}")]
    Canonicalization(#[from] crate::c14n::C14nError),

    /// `SignatureValue` base64 decoding failed.
    #[error("invalid SignatureValue base64: {0}")]
    SignatureValueBase64(#[source] structured_base64::Base64Error),

    /// Cryptographic verification failed before validity decision.
    #[error("signature verification failed: {0}")]
    Crypto(#[from] SignatureVerificationError),

    /// The document or the request needs the document's tree; an operation on
    /// the whole document can process it.
    #[error("not processed while reading the document: {0}")]
    NotStreamable(#[from] super::NotStreamable),

    /// The source of a streamed document failed.
    #[error("reading the document failed: {0}")]
    Source(#[source] super::SourceError),

    /// Two reads of a streamed document returned different bytes.
    #[error("the document changed between two reads of its source")]
    SourceChanged,

    /// Signed content starts before its signature, the document has more bytes
    /// than were held, and the source cannot be read again.
    #[error(
        "signed content starts before its signature in a document that has more than the {maximum} bytes held, and its source is read once"
    )]
    SourceReadOnce {
        /// Effective `max_streamed_prefix_bytes` of the policy.
        maximum: usize,
    },
}

impl From<super::parse::ParseError> for DsigError {
    fn from(error: super::parse::ParseError) -> Self {
        match error {
            super::parse::ParseError::Policy(error) => Self::Policy(error),
            super::parse::ParseError::Transform(super::TransformError::Policy(error)) => {
                Self::Policy(error)
            }
            error => Self::ParseSignedInfo(error),
        }
    }
}

fn map_key_info_parse_error(error: super::parse::ParseError) -> DsigError {
    match error {
        super::parse::ParseError::Policy(error)
        | super::parse::ParseError::Transform(super::TransformError::Policy(error)) => {
            DsigError::Policy(error)
        }
        error => DsigError::ParseKeyInfo(error),
    }
}

fn map_manifest_parse_error(error: super::parse::ParseError) -> DsigError {
    match error {
        super::parse::ParseError::Policy(error)
        | super::parse::ParseError::Transform(super::TransformError::Policy(error)) => {
            DsigError::Policy(error)
        }
        error => DsigError::ParseManifestReference(error),
    }
}

impl From<ReferenceProcessingError> for DsigError {
    fn from(error: ReferenceProcessingError) -> Self {
        match error.into_policy_violation() {
            Ok(error) => Self::Policy(error),
            Err(error) => Self::Reference(error),
        }
    }
}

type SignatureVerificationPipelineError = DsigError;

impl From<OperationPlanError> for DsigError {
    fn from(error: OperationPlanError) -> Self {
        Self::OperationPlan(error.to_string())
    }
}

/// Verify one `XMLDSig` `<Signature>` end-to-end with a PEM public key.
///
/// Pipeline:
/// 1. Parse `<Signature>` children and enforce structural constraints
/// 2. Parse `<SignedInfo>`
/// 3. Validate all `<Reference>` digests (fail-fast)
/// 4. Canonicalize `<SignedInfo>`
/// 5. Base64-decode `<SignatureValue>`
/// 6. Verify signature bytes against canonicalized `<SignedInfo>` using the provided PEM key
///
/// If any `<Reference>` digest mismatches, returns `Ok` with
/// `status == Invalid(ReferenceDigestMismatch { .. })`.
///
/// This API uses only the provided PEM key and does not parse embedded
/// `<KeyInfo>` key material for key selection/validation. Consequently,
/// malformed optional `<KeyInfo>` does not produce `DsigError::ParseKeyInfo`
/// on this API path.
///
/// Structural constraints enforced by this API:
/// - The document must contain exactly one `XMLDSig` `<Signature>` element.
/// - `<SignedInfo>` must be the first element child of `<Signature>` and appear once.
/// - `<SignatureValue>` must be the second element child of `<Signature>` and appear once.
/// - `<KeyInfo>` is optional and, when present, must be the third element child.
/// - Only `XMLDSig` namespace element children are allowed under `<Signature>`.
/// - Non-whitespace mixed text content under `<Signature>` is rejected.
/// - After `<SignedInfo>`, `<SignatureValue>`, and optional `<KeyInfo>`, only `<Object>` elements are allowed.
/// - `<SignatureValue>` must not contain nested element children.
///
/// # Errors
/// Returns an error for invalid XML, signature structure, key encoding, denied
/// algorithms, resource exhaustion, or reference-processing failures.
#[cfg(feature = "rustcrypto")]
pub fn verify_signature_with_pem_key(
    xml: &str,
    public_key_pem: &str,
    store_pre_digest: bool,
) -> Result<VerifyResult, DsigError> {
    struct PemVerifyingKey<'a> {
        public_key_pem: &'a str,
    }

    impl VerifyingKey for PemVerifyingKey<'_> {
        fn verify_with_context(
            &self,
            algorithm: SignatureAlgorithm,
            context: &super::SignatureContext,
            signed_data: &[u8],
            signature_value: &[u8],
        ) -> Result<bool, DsigError> {
            if context.as_bytes().is_empty() {
                return self.verify(algorithm, signed_data, signature_value);
            }
            if !algorithm.takes_signature_context() {
                return Err(SignatureVerificationError::UnsupportedAlgorithm {
                    uri: algorithm.uri().to_owned(),
                }
                .into());
            }
            let pem = super::signature::PemBlock::decode(self.public_key_pem)
                .filter(|pem| pem.label == "PUBLIC KEY")
                .ok_or(SignatureVerificationError::InvalidKeyPem)?;
            // Like any opaque caller key, this PEM key reads its own material.
            Ok(super::modern::verify_with_context(
                algorithm,
                &pem.contents,
                context,
                signed_data,
                signature_value,
                &super::pkix::CertificateSession::standalone(),
            )?)
        }

        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            signed_data: &[u8],
            signature_value: &[u8],
        ) -> Result<bool, DsigError> {
            verify_with_algorithm(algorithm, self.public_key_pem, signed_data, signature_value)
        }
    }

    let key = PemVerifyingKey { public_key_pem };
    VerifyContext::new()
        .key(&key)
        .store_pre_digest(store_pre_digest)
        .verify(xml)
}

fn verify_signature_with_context(
    xml: &str,
    ctx: &VerifyContext<'_>,
) -> Result<VerifyResult, SignatureVerificationPipelineError> {
    ctx.policy.validate()?;
    ctx.policy.signature_constraints.require_targets(false)?;
    ctx.policy.resources.validate_xml_document_len(xml.len())?;
    let execution_budget = ctx.transform_budget();
    #[cfg(feature = "xslt")]
    ctx.resume_stylesheets(&execution_budget)?;
    let settings = DocumentParseSettings::from_policy(ctx.policy.xml, &ctx.policy.resources)
        .with_backend(ctx.xml_backend);
    let document = XmlDocument::parse_with_settings_and_budget(
        xml.to_owned(),
        settings,
        execution_budget.xml_parse_work(),
    )
    .map_err(|error| map_document_parse_error(error, settings))?;
    verify_signature_document_with_context_and_transforms(&document, ctx, execution_budget)
}

fn map_document_parse_error(error: XmlDocumentError, settings: DocumentParseSettings) -> DsigError {
    match error.into_policy_violation(settings) {
        Ok(error) => DsigError::Policy(error),
        Err(XmlDocumentError::Parse(error)) => DsigError::XmlParse(error),
        Err(error) => DsigError::Document(error),
    }
}

#[cfg(test)]
mod xml_parse_budget_tests;

fn verify_signature_document_with_context(
    document: &XmlDocument,
    ctx: &VerifyContext<'_>,
) -> Result<VerifyResult, SignatureVerificationPipelineError> {
    document.validate_operation_policy(ctx.policy.xml, &ctx.policy.resources)?;
    let budget = ctx.transform_budget();
    #[cfg(feature = "xslt")]
    ctx.resume_stylesheets(&budget)?;
    verify_signature_document_with_context_and_transforms(document, ctx, budget)
}

fn verify_signature_parsed_with_context(
    document: &XmlDocument,
    ctx: &VerifyContext<'_>,
) -> Result<VerifyResult, SignatureVerificationPipelineError> {
    document.validate_operation_policy(ctx.policy.xml, &ctx.policy.resources)?;
    let budget = ctx.transform_budget();
    #[cfg(feature = "xslt")]
    ctx.resume_stylesheets(&budget)?;
    // max_xml_parse_work_bytes is cumulative over the whole operation, whose
    // initial parse the caller ran on its behalf.
    budget
        .xml_parse_work()
        .charge(document.parse_work())
        .map_err(|error| {
            map_document_parse_error(
                error,
                DocumentParseSettings::from_policy(ctx.policy.xml, &ctx.policy.resources)
                    .with_backend(ctx.xml_backend),
            )
        })?;
    verify_signature_document_with_context_and_transforms(document, ctx, budget)
}

fn count_signature_nodes(view: DocumentView<'_>, maximum: usize) -> Result<usize, DsigError> {
    let mut count = 0;
    for node in view.document().descendants() {
        if !node.has_tag_name((XMLDSIG_NS, "Signature")) {
            continue;
        }
        if count == maximum {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::VERIFICATION_SIGNATURES,
                maximum,
                actual: count + 1,
            }
            .into());
        }
        count += 1;
    }
    Ok(count)
}

trait SignatureBuffer: core::ops::Deref<Target = [SignatureEvidence]> {
    fn push_signature(
        &mut self,
        evidence: SignatureEvidence,
    ) -> Result<(), structured_asn1::memory::MemoryError>;
}

impl SignatureBuffer for Vec<SignatureEvidence> {
    fn push_signature(
        &mut self,
        evidence: SignatureEvidence,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        self.push(evidence);
        Ok(())
    }
}

impl<W: structured_asn1::memory::Work> SignatureBuffer
    for structured_asn1::memory::OwnedVec<SignatureEvidence, W>
{
    fn push_signature(
        &mut self,
        evidence: SignatureEvidence,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        self.try_push(evidence)
    }
}

trait OperationRetention<P, B, C> {
    fn retain(
        &mut self,
        operation: OperationExecutionContext<P, B>,
        capture: C,
    ) -> Result<(), structured_asn1::memory::MemoryError>;
}

impl<P, B, C> OperationRetention<P, B, C> for () {
    fn retain(
        &mut self,
        operation: OperationExecutionContext<P, B>,
        _capture: C,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        drop(operation);
        Ok(())
    }
}

impl<P, B, C, W: structured_asn1::memory::Work> OperationRetention<P, B, C>
    for structured_asn1::memory::OwnedVec<CapturedOperation<P, B, C>, W>
{
    fn retain(
        &mut self,
        operation: OperationExecutionContext<P, B>,
        capture: C,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        self.try_push(CapturedOperation { operation, capture })
    }
}

trait RequestStorage {
    type Signatures: SignatureBuffer;
    type Capture: VerificationCapture;
    // Actual reference types preserve their lifetimes without the implied
    // 'static bound of a lifetime-GAT projection under the scoped callback.
    type Operations<P, B>: OperationRetention<P, B, Self::Capture>;

    fn capture(&self) -> Self::Capture;

    fn admit_request(
        &self,
        document: &XmlDocument,
    ) -> Result<(), structured_asn1::memory::MemoryError>;
    fn signatures(
        &self,
        count: usize,
    ) -> Result<Self::Signatures, structured_asn1::memory::MemoryError>;
    fn operations<P, B>(
        &self,
        count: usize,
    ) -> Result<Self::Operations<P, B>, structured_asn1::memory::MemoryError>;
}

struct CollectedRequestStorage;

impl RequestStorage for CollectedRequestStorage {
    type Signatures = Vec<SignatureEvidence>;
    type Capture = ();
    type Operations<P, B> = ();

    fn capture(&self) {}

    fn admit_request(
        &self,
        _document: &XmlDocument,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        Ok(())
    }
    fn signatures(
        &self,
        count: usize,
    ) -> Result<Self::Signatures, structured_asn1::memory::MemoryError> {
        Ok(Vec::with_capacity(count))
    }
    fn operations<P, B>(
        &self,
        _count: usize,
    ) -> Result<Self::Operations<P, B>, structured_asn1::memory::MemoryError> {
        Ok(())
    }
}

struct ScopedRequestStorage<'work, W: structured_asn1::memory::Work>(&'work W);

impl<'work, W: structured_asn1::memory::Work> RequestStorage for ScopedRequestStorage<'work, W> {
    type Signatures = structured_asn1::memory::OwnedVec<SignatureEvidence, W>;
    type Capture = ScopedCapture<'work, W>;
    type Operations<P, B> =
        structured_asn1::memory::OwnedVec<CapturedOperation<P, B, ScopedCapture<'work, W>>, W>;

    fn capture(&self) -> Self::Capture {
        ScopedCapture::new(self.0)
    }

    fn admit_request(
        &self,
        document: &XmlDocument,
    ) -> Result<(), structured_asn1::memory::MemoryError> {
        let units = document
            .with_view(|view| {
                u64::try_from(view.node_count())
                    .ok()
                    .and_then(|count| count.checked_mul(2))
                    .and_then(|count| count.checked_add(1))
            })
            .ok_or(structured_asn1::memory::MemoryError::WorkExceeded)?;
        self.0.charge_work(units)
    }
    fn signatures(
        &self,
        count: usize,
    ) -> Result<Self::Signatures, structured_asn1::memory::MemoryError> {
        let mut values = self.0.vector();
        values.try_reserve_exact(count)?;
        Ok(values)
    }
    fn operations<P, B>(
        &self,
        count: usize,
    ) -> Result<Self::Operations<P, B>, structured_asn1::memory::MemoryError> {
        let mut values = self.0.vector();
        values.try_reserve_exact(count)?;
        Ok(values)
    }
}

fn verify_all_document(
    document: &XmlDocument,
    ctx: &VerifyContext<'_>,
    request: &VerificationRequest<'_>,
) -> Result<VerifyEvidence, DsigError> {
    with_verified_document(
        document,
        ctx,
        request,
        &CollectedRequestStorage,
        |_, _, _, evidence, (), _| Ok(evidence),
    )
}

fn validate_verification_request(
    view: DocumentView<'_>,
    request: &VerificationRequest<'_>,
    policy: &crate::policy::VerificationPolicy,
) -> Result<(), DsigError> {
    match request.signatures {
        SignatureRequirement::AtLeast(0) | SignatureRequirement::Exactly(0) => {
            return Err(DsigError::InvalidRequest {
                reason: "signature requirement must be nonzero",
            });
        }
        _ => {}
    }
    VerificationRequest::check_target_count(policy, request.expected_targets.len())?;
    if request.trusted_keys.len() > policy.resources.max_signatures {
        return Err(DsigError::InvalidRequest {
            reason: "too many trusted signature keys",
        });
    }
    for (index, target) in request.expected_targets.iter().copied().enumerate() {
        if !view.resolve_node(target)?.is_element() {
            return Err(DsigError::InvalidRequest {
                reason: "coverage target must be an element",
            });
        }
        if request.expected_targets[..index].contains(&target) {
            return Err(DsigError::InvalidRequest {
                reason: "duplicate expected coverage target",
            });
        }
    }
    for (index, entry) in request.trusted_keys.iter().enumerate() {
        if !view
            .resolve_node(entry.signature)?
            .has_tag_name((XMLDSIG_NS, "Signature"))
        {
            return Err(DsigError::InvalidRequest {
                reason: "trusted key target must be a Signature",
            });
        }
        if request.trusted_keys[..index]
            .iter()
            .any(|prior| prior.signature == entry.signature)
        {
            return Err(DsigError::InvalidRequest {
                reason: "ambiguous trusted keys for one Signature",
            });
        }
    }
    Ok(())
}

/// Apply the request's cardinality and target requirements to the outcomes.
/// A verified session calls this again after completing detached References.
fn accept_verification_evidence<V: core::ops::Deref<Target = [SignatureEvidence]>>(
    view: DocumentView<'_>,
    requirement: SignatureRequirement,
    expected_targets: &[NodeIdentity],
    evidence: &mut VerifyEvidence<V>,
) -> Result<(), DsigError> {
    let count = evidence.signatures.len();
    let valid = evidence
        .signatures
        .iter()
        .filter(|entry| {
            entry.result.as_ref().is_ok_and(|result| {
                result.status == DsigStatus::Valid
                    && result
                        .manifest_references
                        .iter()
                        .all(|reference| reference.status == DsigStatus::Valid)
            })
        })
        .count();
    evidence.accepted = match requirement {
        SignatureRequirement::All => valid > 0 && valid == count,
        SignatureRequirement::AtLeast(minimum) => valid >= minimum,
        SignatureRequirement::Exactly(required) => valid == required && count == required,
    };
    for target in expected_targets {
        if !evidence.covers_element_in(view, *target)? {
            evidence.accepted = false;
            break;
        }
    }
    Ok(())
}

fn with_verified_document<'inputs, R, S: RequestStorage>(
    document: &XmlDocument,
    ctx: &VerifyContext<'inputs>,
    request: &VerificationRequest<'inputs>,
    storage: &S,
    continuation: impl for<'view, 'scope> FnOnce(
        DocumentView<'view>,
        &'scope VerifyContext<'inputs>,
        &'scope VerificationOperationBudgets<'inputs>,
        VerifyEvidence<S::Signatures>,
        S::Operations<
            &'scope crate::policy::VerificationPolicy,
            &'scope VerificationOperationBudgets<'inputs>,
        >,
        UriReferenceResolver<'view>,
    ) -> Result<R, DsigError>,
) -> Result<R, DsigError> {
    storage.admit_request(document)?;
    ctx.policy.validate()?;
    document.validate_operation_policy(ctx.policy.xml, &ctx.policy.resources)?;
    ctx.policy
        .signature_constraints
        .require_targets(!request.expected_targets.is_empty())?;
    if request.external_resources.is_some() && ctx.external_resources.is_some() {
        return Err(DsigError::InvalidRequest {
            reason: "external resources configured in both context and request",
        });
    }
    // RFC 5280 §6.1.1: validation time is one operation input, including
    // alternate certification paths and all Signatures in a batch.
    // https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1
    let capture_time =
        ctx.policy.key_trust.verify_x509_chains && ctx.policy.key_trust.verification_time.is_none();
    let captured_context;
    let ctx = if capture_time || request.external_resources.is_some() {
        captured_context = {
            let mut captured = ctx.clone();
            if let Some(resources) = request.external_resources {
                captured.external_resources = Some(ExternalResourceSet::Map(resources));
            }
            if capture_time {
                // Without a host clock this stays `None`; key resolution then
                // reports the missing verification time. The clock reading
                // enforces the snapshot as published, so its identity stays.
                captured.policy_without_time = Some(Arc::clone(&ctx.policy));
                Arc::make_mut(&mut captured.policy)
                    .key_trust
                    .verification_time = crate::policy::clock::host_now();
            }
            captured
        };
        &captured_context
    } else {
        ctx
    };
    let transforms = ctx.transform_budget();
    #[cfg(feature = "xslt")]
    ctx.resume_stylesheets(&transforms)?;
    let budgets = ctx.operation_budgets(transforms);
    document.with_view(|view| {
        validate_verification_request(view, request, &ctx.policy)?;
        let is_signature = |node: &Node<'_, '_>| node.has_tag_name((XMLDSIG_NS, "Signature"));
        let count = count_signature_nodes(view, ctx.policy.resources.max_signatures)?;
        // Cardinality is checked before allocating the report or calling a
        // resolver. No Vec of backend handles or cloned XML is needed.
        let mut signatures = storage.signatures(count)?;
        let mut operations = storage.operations(count)?;
        let resolver = verification_resolver(view, ctx);
        for signature in view.document().descendants().filter(is_signature) {
            // Authentication is signature-local; work accounting is request-
            // wide. A valid first signature cannot authenticate a Manifest
            // belonging to an invalid second signature.
            let mut operation = OperationExecutionContext::new(
                &*ctx.policy,
                &budgets,
                Some((view.identity(), view.generation())),
            );
            let signature_identity = view.node_identity(signature);
            let key = request
                .trusted_keys
                .iter()
                .find(|entry| entry.signature == signature_identity)
                .map(|entry| entry.key)
                .or(ctx.key);
            let capture = storage.capture();
            let result = verify_signature_node(
                view,
                ctx,
                key,
                &mut operation,
                &resolver,
                signature,
                &capture,
            );
            signatures.push_signature(SignatureEvidence::new(
                view.node_identity(signature),
                result,
                &operation,
                ctx.identity.as_ref(),
            ))?;
            operations.retain(operation, capture)?;
        }
        let mut evidence = VerifyEvidence {
            document: view.root(),
            signatures,
            accepted: false,
            correlation: request.correlation,
            policy_identity: ctx.identity.clone(),
        };
        accept_verification_evidence(
            view,
            request.signatures,
            request.expected_targets,
            &mut evidence,
        )?;
        continuation(view, ctx, &budgets, evidence, operations, resolver)
    })
}

/// `ctx` with the time certificate paths are validated at.
///
/// RFC 5280 §6.1.1 makes that time an input to path validation. It is captured
/// once, not separately for each source or alternate path:
/// <https://www.rfc-editor.org/rfc/rfc5280#section-6.1.1>
fn with_validation_time<'c, 'a>(ctx: &'c VerifyContext<'a>) -> Cow<'c, VerifyContext<'a>> {
    let trust = &ctx.policy.key_trust;
    if !trust.verify_x509_chains || trust.verification_time.is_some() {
        return Cow::Borrowed(ctx);
    }
    let mut context = ctx.clone();
    // Filling in the operation's clock reading enforces the snapshot as
    // published, so its identity stays.
    Arc::make_mut(&mut context.policy)
        .key_trust
        .verification_time = crate::policy::clock::host_now();
    Cow::Owned(context)
}

fn verify_signature_document_with_context_and_transforms(
    document: &XmlDocument,
    ctx: &VerifyContext<'_>,
    transforms: TransformExecutionBudget,
) -> Result<VerifyResult, SignatureVerificationPipelineError> {
    let ctx = &*with_validation_time(ctx);
    let budgets = ctx.operation_budgets(transforms);
    let mut operation = OperationExecutionContext::new(
        &*ctx.policy,
        &budgets,
        Some((document.identity(), document.generation())),
    );
    document.with_view(|view| verify_signature_view(view, ctx, &mut operation))
}

fn verify_signature_view(
    view: DocumentView<'_>,
    ctx: &VerifyContext<'_>,
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
) -> Result<VerifyResult, SignatureVerificationPipelineError> {
    ctx.policy.validate()?;
    ctx.policy.signature_constraints.require_targets(false)?;
    let resolver = verification_resolver(view, ctx);
    let signature_node = selected_signature(view, ctx, &resolver)?;
    verify_signature_node(
        view,
        ctx,
        ctx.key,
        operation,
        &resolver,
        signature_node,
        &(),
    )
}

/// The resolver of a verification over `view`: the context's ID
/// registrations, same-document semantics and external-resource fragment
/// decision, its external resources within the policy's external-resource
/// limits.
fn verification_resolver<'v, 'a: 'v>(
    view: DocumentView<'v>,
    ctx: &VerifyContext<'a>,
) -> UriReferenceResolver<'v> {
    let resolver = UriReferenceResolver::with_document_view(view, ctx.id_attributes)
        .with_same_document_id_semantics(ctx.policy.transforms.same_document_id_semantics)
        .with_external_resource_fragments(ctx.policy.transforms.external_resource_fragments)
        .with_reference_locations(ctx.policy.uris.references)
        .with_plain_path_reading(ctx.plain_path_reading);
    // Only a stylesheet's read is offered less for the supplied resources,
    // and verification hands no reservation on: without a source and a
    // grant to read through, it keeps none and copies none of their keys.
    #[cfg(feature = "xslt")]
    let resolver = if ctx.stylesheet_resources.is_none()
        || ctx.policy.uris.stylesheet_resources == UriTypeSet::NONE
    {
        resolver.without_supplied_reservation()
    } else {
        resolver
    };
    let resolver = resolver
        .with_external_resource_limits(
            ctx.policy.resources.max_external_resource_bytes,
            ctx.policy.resources.max_external_resource_total_bytes,
        )
        .with_reads_ended(ctx.reads_ended);
    match ctx.external_resources {
        Some(resources) => resolver.with_external_resource_set(resources),
        None => resolver,
    }
}

/// The `Signature` element the context's selection names in `view`.
fn selected_signature<'v>(
    view: DocumentView<'v>,
    ctx: &VerifyContext<'_>,
    resolver: &UriReferenceResolver<'v>,
) -> Result<Node<'v, 'v>, SignatureVerificationPipelineError> {
    let doc = view.document();
    let start_node = match ctx.signature_selection {
        SignatureSelection::FirstSignatureUnderId(id) => {
            resolver.node_for_id(id).ok_or_else(|| {
                SignatureVerificationPipelineError::SelectedNodeUnavailable { id: id.to_owned() }
            })?
        }
        SignatureSelection::Exact(identity) => {
            let node = view.resolve_node(identity)?;
            if !node.has_tag_name((XMLDSIG_NS, "Signature")) {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "the selected node is not a Signature element",
                });
            }
            return Ok(node);
        }
        SignatureSelection::UniqueDocumentSignature
        | SignatureSelection::FirstDocumentSignature => doc.root(),
    };
    let mut signatures = start_node.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "Signature"
            && node.tag_name().namespace() == Some(XMLDSIG_NS)
    });
    let signature_node = match (signatures.next(), ctx.signature_selection) {
        (None, _) => {
            return Err(SignatureVerificationPipelineError::MissingElement {
                element: "Signature",
            });
        }
        // libxmlsec1 treats --node-id as an operation start node and performs
        // a depth-first xmlSecFindNode lookup from there. Without a selector,
        // the library API retains its fail-closed document-wide cardinality.
        (
            Some(node),
            SignatureSelection::FirstDocumentSignature
            | SignatureSelection::FirstSignatureUnderId(_)
            | SignatureSelection::Exact(_),
        ) => node,
        (Some(node), SignatureSelection::UniqueDocumentSignature)
            if signatures.next().is_none() =>
        {
            node
        }
        (Some(_), SignatureSelection::UniqueDocumentSignature) => {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "Signature must appear exactly once in document",
            });
        }
    };
    Ok(signature_node)
}

fn canonicalize_verification_signed_info(
    signed_info_node: Node<'_, '_>,
    method: &crate::c14n::C14nAlgorithm,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
) -> Result<Vec<u8>, DsigError> {
    let doc = signed_info_node.document();
    let mut canonical_signed_info = Vec::new();
    let signed_info_limit = operation
        .budgets()
        .canonicalized
        .remaining()
        .min(operation.budgets().transforms.remaining_c14n_output());
    crate::c14n::canonicalize_visible_to_writer_bounded(
        doc,
        Some(&crate::c14n::SubtreeVisibility {
            apex: signed_info_node,
        }),
        method,
        signed_info_limit,
        operation.budgets().transforms.xml_base_resolution(),
        &mut canonical_signed_info,
        0,
    )
    .map_err(|error| {
        if let Some(violation) = map_c14n_resource_policy_violation(
            &error,
            crate::policy::resource_name::CANONICALIZED_BYTES,
            operation.budgets().canonicalized.max_bytes,
        ) {
            SignatureVerificationPipelineError::Policy(violation)
        } else {
            SignatureVerificationPipelineError::Canonicalization(error)
        }
    })?;
    operation
        .budgets()
        .transforms
        .charge_c14n_output(canonical_signed_info.len())
        .map_err(ReferenceProcessingError::Transform)?;
    operation
        .budgets()
        .canonicalized
        .charge(canonical_signed_info.len())?;
    Ok::<_, SignatureVerificationPipelineError>(canonical_signed_info)
}

/// The accepted signature authenticates these instructions; only now are
/// their URIs resolved into resource identities and planned.
fn plan_signed_info_digests(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    signed_info_references: &[Reference],
    crypto: OperationNodeId,
) -> Result<Vec<OperationNodeId>, DsigError> {
    operation.extend();
    let mut digests = Vec::with_capacity(signed_info_references.len());
    for (index, reference) in signed_info_references.iter().enumerate() {
        let resource = operation.budgets().resource_identity_for_reference(
            reference,
            index,
            resolver,
            view,
            reference_origin_node(signature_node, ReferenceSet::SignedInfo, index),
        );
        let digest = operation.add_node(
            OperationNodeKind::Digest { index },
            OperationStage::AuthenticatedDependency,
            Some(resource),
        );
        operation
            .add_dependency(digest, crypto)
            .map_err(map_verification_plan_error)?;
        digests.push(digest);
    }
    operation.compile().map_err(map_verification_plan_error)?;
    Ok(digests)
}

fn process_signed_info_references<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    signed_info_references: &[Reference],
    crypto: OperationNodeId,
) -> Result<(ReferencesResult, Vec<OperationNodeId>), DsigError> {
    let ctx = verification.context;
    let capture = verification.capture;
    capture.authenticated(signed_info_references, resolver, operation.budgets())?;
    let digests = plan_signed_info_digests(
        operation,
        view,
        signature_node,
        resolver,
        signed_info_references,
        crypto,
    )?;
    let mut reference_results = Vec::with_capacity(signed_info_references.len());
    let mut first_failure = None;
    for (index, (node, reference)) in digests
        .iter()
        .copied()
        .zip(signed_info_references)
        .enumerate()
    {
        let origin = reference_origin_node(signature_node, ReferenceSet::SignedInfo, index);
        let observed = operation
            .budgets()
            .resource_identity_for_reference(reference, index, resolver, view, origin);
        let mut result = operation.run_with_resource(node, &observed, || {
            let budgets = operation.budgets();
            let execution = ReferenceExecutionContext {
                store_pre_digest: ctx.store_pre_digest.signed_info_references(),
                transform_options: ctx.transform_options(),
                transform_budget: &budgets.transforms,
                canonicalized_data_budget: &budgets.canonicalized,
                provider: ctx.provider,
                capture,
            };
            process_reference_with_options(
                reference,
                resolver,
                signature_node,
                ReferenceSet::SignedInfo,
                index,
                origin,
                &execution,
            )
            .or_else(|error| {
                if let Some(violation) = error.reference_policy_violation() {
                    operation
                        .record_policy(crate::policy::PolicyDecision::Rejected(violation.clone()));
                }
                let reason = error.into_reference_failure(index)?;
                Ok::<_, ReferenceProcessingError>(reference_failure_result(
                    reference,
                    ReferenceSet::SignedInfo,
                    index,
                    DsigStatus::Invalid(reason),
                ))
            })
            .map_err(SignatureVerificationPipelineError::from)
        })?;
        bind_reference_evidence(&mut result, reference, view, origin, &observed);
        bind_external_evidence(
            &mut result,
            reference,
            &observed,
            operation.budgets(),
            resolver,
        );
        let accepted = result.status == DsigStatus::Valid;
        operation.set_outcome(
            node,
            accepted,
            if accepted {
                OperationDecisionReason::ReferenceDigestVerified
            } else {
                OperationDecisionReason::ReferenceDigestRejected
            },
        );
        if result.status == DsigStatus::Valid
            && let Some(reference) = signed_info_references.get(result.reference_index)
            && reference
                .transforms
                .iter()
                .all(transform_preserves_manifest_structure)
            && let Some(uri) = reference.uri.as_deref()
            && let Ok(Some(target)) = resolver.node_id_for_same_document_reference(uri)
        {
            let identity = view.node_identity_by_id(target);
            operation.authenticate(identity);
            debug_assert!(operation.is_authenticated(identity));
        }
        reference_results.push(result);
        if !accepted && first_failure.is_none() {
            first_failure = Some(index);
        }
    }
    Ok((
        ReferencesResult {
            results: reference_results,
            first_failure,
        },
        digests,
    ))
}

/// Result of a signature whose `SignedInfo` was not authenticated.
fn unauthenticated_result(
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    completion: VerificationCompletion<'_>,
    store_pre_digest: bool,
    (key_trust, policy): (super::KeyTrustEvidence, crate::policy::PolicyAudit),
    reason: FailureReason,
) -> VerifyResult {
    VerifyResult {
        key_trust,
        status: DsigStatus::Invalid(reason),
        signed_info_references: unprocessed_signed_info_references(
            view,
            signature_node,
            &completion.signed_info.references,
        ),
        manifest_references: Vec::new(),
        canonicalized_signed_info: store_pre_digest.then_some(completion.canonical_signed_info),
        policy,
    }
}

/// `SignedInfo` References of a signature that did not verify: reported, never
/// dereferenced or transformed (W3C XML Signature Best Practices BP1).
fn unprocessed_signed_info_references(
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    references: &[Reference],
) -> Vec<ReferenceResult> {
    // Parsed references follow the SignedInfo Reference children in order.
    let mut origins = signature_node
        .children()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "SignedInfo")))
        .into_iter()
        .flat_map(Node::children)
        .filter(|node| node.has_tag_name((XMLDSIG_NS, "Reference")));
    references
        .iter()
        .enumerate()
        .map(|(index, reference)| {
            let mut result = reference_failure_result(
                reference,
                ReferenceSet::SignedInfo,
                index,
                DsigStatus::NotProcessed,
            );
            result.reference_identity = origins.next().map(|node| view.node_identity(node));
            result
        })
        .collect()
}

fn materialize_verification_hints(
    key_info_node: Option<Node<'_, '_>>,
    ctx: &VerifyContext<'_>,
    budgets: &VerificationOperationBudgets<'_>,
    resolver: &UriReferenceResolver<'_>,
    should_parse_key_info: bool,
    key_info: &mut Option<KeyInfo>,
    mut origins: Option<&mut Vec<SourceOrigin>>,
) -> Result<RetrievalMaterialization, DsigError> {
    let mut materialization = budgets.key_info_materialization.borrow_mut();
    materialization.collect_encapsulation = true;
    materialization.encapsulation = None;
    materialization.unread = origins.is_some().then(Vec::new);
    if let Some(node) = key_info_node {
        // A pinned key ignores lookup hints, not mechanism instructions.
        // Apply the same bounded reference discovery before key work.
        if ctx.encapsulated() {
            discover_encapsulation_with_budget(
                node,
                resolver,
                &ctx.policy.resources,
                &budgets.transforms,
                Some((&*ctx.policy, ctx.xml_backend)),
                Some(&mut materialization),
            )?;
        } else if !should_parse_key_info {
            if has_encapsulation_with_budget(
                node,
                resolver,
                &ctx.policy.resources,
                &budgets.transforms,
                Some((&*ctx.policy, ctx.xml_backend)),
            )? {
                return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                    "mechanism and explicit recipient key must be supplied together",
                )
                .into());
            }
        } else {
            materialization.observe_encapsulation(node, resolver, 0)?;
        }
    }
    if let Some(info) = key_info.as_mut() {
        let mut xpath_parse = budgets.xpath_parse.borrow_mut();
        let mut retrieval_budgets = RetrievalMaterializationBudgets {
            key_info_parse: &budgets.key_info_parse,
            xpath_parse: &mut xpath_parse,
            execution: &budgets.transforms,
            resources: &ctx.policy.resources,
            certificate_signature_algorithms: ctx
                .policy
                .key_trust
                .certificate_signature_algorithms
                .as_ref(),
            xml_backend: ctx.xml_backend,
        };
        let mut outcome = materialize_key_info_references_with_budgets(
            info,
            origins.as_deref_mut(),
            resolver,
            &*ctx.policy,
            ctx.provider,
            &mut retrieval_budgets,
            &mut materialization,
        )?;
        outcome.merge(materialize_retrieval_methods_with_budgets(
            info,
            origins,
            resolver,
            &*ctx.policy,
            ctx.provider,
            &mut retrieval_budgets,
            &mut materialization.candidate_work,
        )?);
        outcome
            .unavailable
            .append(&mut materialization.probe_missing);
        Ok::<_, SignatureVerificationPipelineError>(outcome)
    } else {
        Ok(RetrievalMaterialization {
            unavailable: core::mem::take(&mut materialization.probe_missing),
            ..RetrievalMaterialization::default()
        })
    }
}

fn validate_verification_inputs(
    signed_info: &super::parse::SignedInfo,
    ctx: &VerifyContext<'_>,
) -> Result<(), DsigError> {
    if signed_info.references.len() > ctx.policy.resources.max_references {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
            maximum: ctx.policy.resources.max_references,
            actual: signed_info.references.len(),
        }
        .into());
    }
    for reference in &signed_info.references {
        ctx.policy
            .resources
            .validate_transform_count(reference.transforms.len())?;
    }
    ctx.policy
        .check_signature_algorithm(signed_info.signature_method)?;
    // Refuse an inadmissible authenticator before reference resolution/transforms.
    // XMLDSig 1.1 section 4.4.2 explicitly requires max(80, hash_bits/2),
    // independently of data; section 6.3.1 separately requires octet alignment.
    // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-SignatureMethod
    if let Some(full_output_bits) = signed_info.signature_method.hmac_output_bits() {
        ctx.policy.hmac.validate_output(
            signed_info.signature_method,
            signed_info
                .hmac_output_length_bits
                .unwrap_or(full_output_bits),
        )?;
    }
    for reference in &signed_info.references {
        ctx.policy.check_digest_algorithm(reference.digest_method)?;
        super::transforms::validate_relationship_chain(
            &reference.transforms,
            ctx.policy.transforms.opc_relationship_edition,
        )
        .map_err(ReferenceProcessingError::Transform)?;
    }
    enforce_reference_policies(
        &signed_info.references,
        ctx.policy.uris.references,
        ctx.allowed_transform_uris(),
    )?;
    enforce_transform_allowed(ctx.allowed_transform_uris(), signed_info.c14n_method.uri())?;
    if let Some(resources) = ctx
        .external_resources
        .and_then(ExternalResourceSet::supplied)
    {
        // A resource map continues no earlier part: only a lazy set records
        // the reads of one.
        validate_external_resource_map(
            resources,
            ctx.policy.resources.max_external_resource_bytes,
            ctx.policy.resources.max_external_resource_total_bytes,
            |_| false,
        )
        .map_err(|error| match error {
            ExternalResourceMapError::Policy(error) => error.into(),
            ExternalResourceMapError::TotalLengthOverflow => {
                SignatureVerificationPipelineError::InvalidStructure {
                    reason: "external resource total length overflow",
                }
            }
        })?;
    }
    Ok(())
}

/// Record what [`validate_verification_inputs`] permitted: it checks every
/// `SignedInfo` method, Reference URI class, digest and transform before any
/// of them runs, so each one it passed is a decision of this operation.
fn record_signed_info_decisions(
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    signed_info: &super::parse::SignedInfo,
    policy: &crate::policy::VerificationPolicy,
    caller_nodes: bool,
) {
    use crate::policy::{AlgorithmRole, PolicyDecision, UriRole};
    if let Some(validity) = &policy.validity {
        operation.record_policy(PolicyDecision::exception(validity));
    }
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Signature,
        signed_info.signature_method.uri(),
    ));
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Canonicalization,
        signed_info.c14n_method.uri(),
    ));
    for reference in &signed_info.references {
        record_reference_decisions(operation, reference, UriRole::Reference, caller_nodes);
    }
}

/// Record the URI class, digest and transforms of one admitted Reference of
/// a document that names the caller's nodes when `caller_nodes`.
fn record_reference_decisions<P, B>(
    operation: &OperationExecutionContext<P, B>,
    reference: &Reference,
    role: crate::policy::UriRole,
    caller_nodes: bool,
) {
    use crate::policy::{AlgorithmRole, PolicyDecision};
    let class = reference.uri.as_deref().map(classify_uri);
    if let Some(class) = class {
        operation.record_policy(PolicyDecision::Uri { role, class });
    }
    operation.record_policy(PolicyDecision::algorithm(
        AlgorithmRole::Digest,
        reference.digest_method.uri(),
    ));
    for algorithm in super::transforms::reference_transform_algorithms(
        reference.uri.as_deref(),
        &reference.transforms,
        caller_nodes,
    ) {
        operation.record_policy(PolicyDecision::algorithm(
            AlgorithmRole::Transform,
            algorithm,
        ));
    }
}

struct PreparedVerificationSignature<'a> {
    children: SignatureChildNodes<'a, 'a>,
    signed_info: super::parse::SignedInfo,
    key_info: Option<KeyInfo>,
    // Source elements of `key_info`, kept only when the capture retains it.
    key_info_origins: Option<Vec<SourceOrigin>>,
    should_parse_key_info: bool,
    remaining_reference_capacity: usize,
}

fn prepare_verification_signature<'a, C: VerificationCapture>(
    view: DocumentView<'a>,
    signature_node: Node<'a, 'a>,
    key: Option<&dyn VerifyingKey>,
    verification: &ManifestVerification<'_, '_, C>,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
) -> Result<PreparedVerificationSignature<'a>, DsigError> {
    let ctx = verification.context;
    let capture = verification.capture;
    if ctx.policy.resources.max_signatures == 0 {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::VERIFICATION_SIGNATURES,
            maximum: 0,
            actual: 1,
        }
        .into());
    }
    let signature_children = parse_signature_children(signature_node)?;
    ctx.policy.signature_constraints.check(
        ctx.policy.xades_syntax,
        signature_node,
        &operation.budgets().transforms,
    )?;
    if ctx.encapsulated() {
        // Public-key encapsulation establishes a recipient secret, not sender
        // identity. Reject an impossible trust requirement before key work.
        check_kem_signature_trust(&ctx.policy)?;
    }
    let signed_info_node = signature_children.signed_info;
    let should_parse_key_info = !ctx.encapsulated()
        && match (key, ctx.key_resolver) {
            (Some(_), _) => false,
            (None, Some(resolver)) => resolver.consumes_document_key_info(),
            (None, None) => true,
        };
    let mut key_info_origins = C::RETAINS_KEY_INFO.then(Vec::new);
    let key_info = if should_parse_key_info {
        signature_children
            .key_info
            .map(|node| {
                if !skips_x509_data(ctx.policy.key_source_skipping()) {
                    super::parse::validate_x509_digest_policy(
                        node,
                        ctx.policy.xml.empty_x509_values,
                        &|algorithm| ctx.policy.check_digest_algorithm(algorithm),
                    )?;
                }
                super::parse::parse_key_info_in_session(
                    node,
                    ctx.provider,
                    operation.budgets().transforms.xml_base_resolution(),
                    &ctx.policy.resources,
                    super::parse::SourceContext {
                        document_base: None,
                        origins: key_info_origins.as_mut(),
                        xml: ctx.policy.xml,
                        skipping: ctx.policy.key_source_skipping(),
                    },
                    ctx.policy
                        .key_trust
                        .certificate_signature_algorithms
                        .as_ref(),
                    &mut operation.budgets().key_info_parse.borrow_mut(),
                )
            })
            .transpose()
            .map_err(map_key_info_parse_error)?
    } else {
        None
    };
    let key_info_origins = key_info.as_ref().and(key_info_origins);

    let signed_info = parse_signed_info_with_xpath_budget(
        signed_info_node,
        &mut operation.budgets().xpath_parse.borrow_mut(),
        &ctx.policy.resources,
    )?;
    capture.method(view, signed_info_node, signed_info.signature_method)?;
    validate_verification_inputs(&signed_info, ctx)?;
    record_signed_info_decisions(
        operation,
        &signed_info,
        &ctx.policy,
        super::transforms::names_caller_nodes(signed_info_node),
    );
    let remaining_reference_capacity = ctx
        .policy
        .resources
        .max_references
        .checked_sub(signed_info.references.len())
        .ok_or(SignatureVerificationPipelineError::InvalidStructure {
            reason: "SignedInfo exceeds the per-signature Reference limit",
        })?;
    Ok(PreparedVerificationSignature {
        children: signature_children,
        signed_info,
        key_info,
        key_info_origins,
        should_parse_key_info,
        remaining_reference_capacity,
    })
}

fn check_verification_encapsulation(
    encapsulation: Option<&ResolvedEncapsulation>,
    ctx: &VerifyContext<'_>,
) -> Result<(), DsigError> {
    if ctx.decapsulation_key.is_some() && ctx.established_encapsulation.is_some() {
        return Err(crate::key_establishment::KeyEstablishmentError::Structure(
            "ambiguous verification key request",
        )
        .into());
    }
    if encapsulation.is_some() != ctx.encapsulated() {
        return Err(crate::key_establishment::KeyEstablishmentError::Structure(
            "mechanism and explicit recipient key must be supplied together",
        )
        .into());
    }
    if let Some(mechanism) = encapsulation {
        ctx.policy
            .key_establishment
            .check_encapsulation(mechanism.algorithm)?;
        if ctx
            .decapsulation_key
            .is_some_and(|key| key.algorithm() != mechanism.algorithm)
        {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "recipient parameter set mismatch",
            )
            .into());
        }
        // The ciphertext is the encapsulation's own, so a key recovered from
        // any other EncryptedKey never stands for this one.
        if ctx
            .established_encapsulation
            .is_some_and(|established| !mechanism.is(established))
        {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "the established key belongs to another encapsulation",
            )
            .into());
        }
    }
    Ok(())
}

struct VerificationCompletion<'a> {
    signature_value_node: Node<'a, 'a>,
    signed_info: super::parse::SignedInfo,
    key_info: Option<KeyInfo>,
    key_info_origins: Option<Vec<SourceOrigin>>,
    key_info_unread: Vec<(super::parse::KeyInfoSource, Option<SourceOrigin>)>,
    key_info_reading: KeyInfoReading,
    plan_nodes: VerificationPlanNodes,
    encapsulation: Option<ResolvedEncapsulation>,
    retrieval_materialization: RetrievalMaterialization,
    canonical_signed_info: Vec<u8>,
    remaining_reference_capacity: usize,
}

fn resolve_operation_verification_key<'k>(
    ctx: &VerifyContext<'k>,
    key: Option<&'k dyn VerifyingKey>,
    key_info: Option<&KeyInfo>,
    algorithm: SignatureAlgorithm,
    encapsulation: Option<&ResolvedEncapsulation>,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
) -> Result<Option<ResolvedVerifyingKey<'k>>, DsigError> {
    if let Some(recipient) = ctx.decapsulation_key {
        if key.is_some() || ctx.key_resolver.is_some() {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "ambiguous verification key request",
            )
            .into());
        }
        require_verifying_key_candidate_capacity(&ctx.policy)?;
        if !ctx
            .policy
            .key_sources
            .contains(crate::policy::KeySourceKind::PresetKey)
            || algorithm.hmac_output_bits().is_none()
        {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "encapsulation requires permitted explicit key and HMAC",
            )
            .into());
        }
        ctx.policy.hmac.validate_key_bits(256)?;
        let mechanism = encapsulation.ok_or(
            crate::key_establishment::KeyEstablishmentError::Structure("missing mechanism"),
        )?;
        operation.budgets().key_candidates.borrow_mut().charge()?;
        operation
            .budgets()
            .key_establishment
            .borrow_mut()
            .commit_all(&ctx.policy.key_establishment, 0, 0, 32)?;
        let secret = operation
            .budgets()
            .key_establishment
            .borrow_mut()
            .decapsulate(
                &ctx.policy.key_establishment,
                ctx.provider,
                recipient,
                mechanism.algorithm,
                &mechanism.ciphertext[..mechanism.algorithm.ciphertext_len()],
            )?;
        let hmac = super::HmacVerificationKey::new(secret.to_vec())?;
        return Ok(Some(ResolvedVerifyingKey::Established(hmac)));
    }
    if ctx.established_encapsulation.is_some() {
        // The caller recovered the secret and charged its establishment; the
        // rest of the contract is the decapsulating one's: a permitted
        // explicit key and HMAC with an admitted 256-bit key.
        if key.is_none()
            || !ctx
                .policy
                .key_sources
                .contains(crate::policy::KeySourceKind::PresetKey)
            || algorithm.hmac_output_bits().is_none()
        {
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "encapsulation requires permitted explicit key and HMAC",
            )
            .into());
        }
        ctx.policy.hmac.validate_key_bits(256)?;
        let resolved = resolve_verifying_key(
            ctx,
            key,
            None,
            algorithm,
            &mut operation.budgets().key_candidates.borrow_mut(),
        )?;
        // The caller's key stands for the KEM secret, not for a sender.
        return Ok(resolved.map(|resolved| match resolved {
            ResolvedVerifyingKey::Borrowed(key) => ResolvedVerifyingKey::EstablishedBy(key),
            resolved => resolved,
        }));
    }
    resolve_verifying_key(
        ctx,
        key,
        key_info,
        algorithm,
        &mut operation.budgets().key_candidates.borrow_mut(),
    )
}

fn verify_operation_authenticator<C: VerificationCapture>(
    verifier: &dyn VerifyingKey,
    ctx: &VerifyContext<'_>,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    capture: &C,
    input: crate::provider::SignatureVerificationInput<'_>,
) -> Result<bool, DsigError> {
    // A handle on the operation's certificate account: key reads below share
    // its allowance and usage without holding the candidate budget borrowed.
    let certificates = operation
        .budgets()
        .key_candidates
        .borrow()
        .certificates()
        .share();
    let scope = VerificationScope::new(&ctx.policy, &certificates);
    verifier.validate_policy(&scope)?;
    if !verifier.validate_signature_value_with_policy(&scope, input.algorithm, input.signature)? {
        return Ok::<_, SignatureVerificationPipelineError>(false);
    }
    ctx.provider
        .require_capability(crate::provider::ProviderCapability::Verify(input.algorithm))?;
    let candidate_refusal = RefCell::new(None);
    let policy_verifier = PolicyVerifyingKey {
        key: verifier,
        scope,
        candidates: &operation.budgets().key_candidates,
        candidate_refusal: &candidate_refusal,
    };
    #[cfg(feature = "aws-lc-fips")]
    let input = input.with_certificates(&certificates);
    let result = capture.verify(ctx.provider, &policy_verifier, input);
    if let Some(error) = candidate_refusal.into_inner() {
        return Err(error.into());
    }
    result
}

fn finish_authenticated_verification<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    key_trust: super::KeyTrustEvidence,
    completion: VerificationCompletion<'_>,
) -> Result<VerifyResult, DsigError> {
    let ctx = verification.context;
    operation.set_outcome(
        completion.plan_nodes.crypto,
        true,
        OperationDecisionReason::SignatureVerified,
    );
    let (references, signed_info_digests) = process_signed_info_references(
        operation,
        view,
        signature_node,
        resolver,
        verification,
        &completion.signed_info.references,
        completion.plan_nodes.crypto,
    )?;
    let canonicalized_signed_info = ctx
        .store_pre_digest
        .signed_info()
        .then_some(completion.canonical_signed_info);
    if let Some(first_failure) = references.first_failure {
        // Core validation failed (XMLDSig 1.1 §3.2): Manifest content stays
        // unparsed, while the verified signature keeps its key evidence.
        return Ok(VerifyResult {
            key_trust,
            status: references.results[first_failure].status,
            signed_info_references: references.results,
            manifest_references: Vec::new(),
            canonicalized_signed_info,
            policy: operation.audit(ctx.identity.as_ref()),
        });
    }
    // Every node core validation completed: the evidence and the first
    // Manifest frontier depend on all of them.
    let mut core_validation = signed_info_digests;
    core_validation.push(completion.plan_nodes.crypto);
    let manifest_references = finish_core_validation(
        operation,
        view,
        signature_node,
        resolver,
        verification,
        completion.remaining_reference_capacity,
        core_validation,
    )?;
    Ok(VerifyResult {
        key_trust,
        status: DsigStatus::Valid,
        signed_info_references: references.results,
        manifest_references,
        canonicalized_signed_info,
        policy: operation.audit(ctx.identity.as_ref()),
    })
}

/// Core validation succeeded (`XMLDSig` 1.1 §3.2): process the authenticated
/// Manifests and finalize the evidence node. `core_validation` holds every
/// `SignedInfo` digest node and the accepted crypto node.
fn finish_core_validation<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    remaining_reference_capacity: usize,
    core_validation: Vec<OperationNodeId>,
) -> Result<Vec<ReferenceResult>, SignatureVerificationPipelineError> {
    // Manifest syntax and references are authenticated content. Delay parsing
    // until core validation succeeds, then extend the same operation graph with
    // the newly trusted dependency subgraph and its evidence node.
    let processing = verification.context.policy.manifest_processing;
    operation.record_policy(crate::policy::PolicyDecision::Manifests(processing));
    let (manifest_references, manifest_digests) =
        if processing == crate::policy::ManifestProcessing::Process {
            process_authenticated_manifest_references(
                operation,
                view,
                signature_node,
                resolver,
                verification,
                remaining_reference_capacity,
                &core_validation,
            )?
        } else {
            (Vec::new(), Vec::new())
        };
    operation.extend();
    let evidence = operation.add_node(OperationNodeKind::Evidence, OperationStage::Evidence, None);
    for prerequisite in core_validation.into_iter().chain(manifest_digests) {
        operation
            .add_dependency(evidence, prerequisite)
            .map_err(map_verification_plan_error)?;
    }
    operation.compile().map_err(map_verification_plan_error)?;
    operation.run(evidence, || Ok::<_, SignatureVerificationPipelineError>(()))?;
    Ok(manifest_references)
}

fn verify_signature_authenticator<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    key: Option<&dyn VerifyingKey>,
    mut completion: VerificationCompletion<'_>,
) -> Result<VerifyResult, DsigError> {
    let ctx = verification.context;
    let signature_value = decode_signature_value(
        completion.signature_value_node,
        completion.signed_info.signature_method,
        &ctx.policy.resources,
    )?;
    if let Some(full_output_bits) = completion.signed_info.signature_method.hmac_output_bits() {
        let expected_bits = completion
            .signed_info
            .hmac_output_length_bits
            .unwrap_or(full_output_bits);
        if signature_value.len() != expected_bits / 8 {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "SignatureValue length does not match HMACOutputLength",
            });
        }
    }
    let resolved_key = operation.run(completion.plan_nodes.key, || {
        resolve_operation_verification_key(
            ctx,
            key,
            completion.key_info.as_ref(),
            completion.signed_info.signature_method,
            completion.encapsulation.as_ref(),
            operation,
        )
    })?;
    let Some(resolved_key) = resolved_key else {
        operation.set_outcome(
            completion.plan_nodes.key,
            false,
            OperationDecisionReason::KeyUnavailable,
        );
        if let Some(error) = completion.retrieval_materialization.deferred_error {
            return Err(error);
        }
        return Ok(unauthenticated_result(
            view,
            signature_node,
            completion,
            ctx.store_pre_digest.signed_info(),
            (
                super::KeyTrustEvidence::NotEvaluated,
                operation.audit(ctx.identity.as_ref()),
            ),
            FailureReason::KeyNotFound,
        ));
    };
    operation.set_outcome(
        completion.plan_nodes.key,
        true,
        OperationDecisionReason::KeyResolved,
    );
    // BP1 establishes trust in the key before SignedInfo or any Reference is
    // validated with it; an unauthorized key costs no crypto or transform work.
    // <https://www.w3.org/TR/xmldsig-bestpractices/#bp-authenticate-signature-first>
    let key_trust = resolved_key.evidence(&ctx.policy)?;
    let verifier = resolved_key.as_ref();
    let signature_valid = operation.run(completion.plan_nodes.crypto, || {
        verify_operation_authenticator(
            verifier,
            ctx,
            operation,
            verification.capture,
            crate::provider::SignatureVerificationInput::new(
                completion.signed_info.signature_method,
                &completion.signed_info.signature_context,
                &completion.canonical_signed_info,
                &signature_value,
            ),
        )
    })?;
    if !signature_valid {
        operation.set_outcome(
            completion.plan_nodes.crypto,
            false,
            OperationDecisionReason::SignatureRejected,
        );
        return Ok(unauthenticated_result(
            view,
            signature_node,
            completion,
            ctx.store_pre_digest.signed_info(),
            (key_trust, operation.audit(ctx.identity.as_ref())),
            FailureReason::SignatureMismatch,
        ));
    }
    // Only an authenticated Signature's candidates outlive key selection.
    verification.capture.key_info(
        view,
        completion.key_info_reading,
        completion.key_info.take(),
        completion.key_info_origins.take(),
        core::mem::take(&mut completion.key_info_unread),
    )?;
    finish_authenticated_verification(
        operation,
        view,
        signature_node,
        resolver,
        verification,
        key_trust,
        completion,
    )
}

fn verify_signature_node<'a, C: VerificationCapture>(
    view: DocumentView<'a>,
    ctx: &VerifyContext<'_>,
    key: Option<&dyn VerifyingKey>,
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    resolver: &UriReferenceResolver<'a>,
    signature_node: Node<'a, 'a>,
    capture: &C,
) -> Result<VerifyResult, DsigError> {
    let verification = ManifestVerification {
        context: ctx,
        capture,
    };
    let PreparedVerificationSignature {
        children: signature_children,
        signed_info,
        mut key_info,
        mut key_info_origins,
        should_parse_key_info,
        remaining_reference_capacity,
    } = prepare_verification_signature(view, signature_node, key, &verification, operation)?;
    let key_info_reading = match (signature_children.key_info, should_parse_key_info) {
        (None, _) => KeyInfoReading::Absent,
        (Some(_), false) => KeyInfoReading::NotRead,
        (Some(_), true) => KeyInfoReading::Read,
    };
    let signed_info_node = signature_children.signed_info;
    let plan_nodes =
        compile_verification_operation_plan(operation, view, signature_node, resolver)?;
    let signature_identity =
        OperationResourceIdentity::DocumentNode(view.node_identity(signature_node));
    operation.run_with_resource(plan_nodes.document, &signature_identity, || {
        operation
            .validate_document_view(view)
            .map_err(map_verification_plan_error)
    })?;
    let observed_key_resources = resolver.external_resource_set_identity();
    let retrieval_materialization = operation.run_with_resource(
        plan_nodes.key_materialization,
        &observed_key_resources,
        || {
            materialize_verification_hints(
                signature_children.key_info,
                ctx,
                operation.budgets(),
                resolver,
                should_parse_key_info,
                &mut key_info,
                key_info_origins.as_mut(),
            )
        },
    )?;
    let (encapsulation, key_info_unread) = {
        let mut materialization = operation.budgets().key_info_materialization.borrow_mut();
        (
            materialization.encapsulation.take(),
            materialization.unread.take().unwrap_or_default(),
        )
    };
    check_verification_encapsulation(encapsulation.as_ref(), ctx)?;
    let canonical_signed_info = operation.run(plan_nodes.canonicalization, || {
        canonicalize_verification_signed_info(signed_info_node, &signed_info.c14n_method, operation)
    })?;

    verify_signature_authenticator(
        operation,
        view,
        signature_node,
        resolver,
        &verification,
        key,
        VerificationCompletion {
            signature_value_node: signature_children.signature_value,
            signed_info,
            key_info,
            key_info_origins,
            key_info_unread,
            key_info_reading,
            plan_nodes,
            encapsulation,
            retrieval_materialization,
            canonical_signed_info,
            remaining_reference_capacity,
        },
    )
}

struct PolicyVerifyingKey<'a, 'inputs> {
    key: &'a dyn VerifyingKey,
    scope: VerificationScope<'a>,
    candidates: &'a RefCell<super::InspectedKeyCandidateBudget<'inputs>>,
    candidate_refusal: &'a RefCell<Option<crate::policy::PolicyViolation>>,
}

impl VerifyingKey for PolicyVerifyingKey<'_, '_> {
    fn association_spki(&self, algorithm: SignatureAlgorithm) -> Option<&[u8]> {
        self.key.association_spki(algorithm)
    }
    fn provider_binding(&self) -> Option<&crate::provider::ProviderBinding> {
        self.key.provider_binding()
    }
    fn verify_candidate_keys(
        &self,
        verify: &mut dyn FnMut(&dyn VerifyingKey) -> Result<bool, DsigError>,
    ) -> Result<Option<bool>, DsigError> {
        self.key.verify_candidate_keys(&mut |key| {
            if let Some(error) = self.candidate_refusal.borrow().as_ref() {
                return Err(error.clone().into());
            }
            // The resolver already admitted this handle. Every child exposed
            // by it is another attempt in that same operation-wide budget.
            if let Err(error) = self.candidates.borrow_mut().charge_policy(1) {
                *self.candidate_refusal.borrow_mut() = Some(error.clone());
                return Err(error.into());
            }
            key.validate_policy(&self.scope)?;
            verify(&PolicyVerifyingKey {
                key,
                scope: self.scope,
                candidates: self.candidates,
                candidate_refusal: self.candidate_refusal,
            })
        })
    }
    fn verification_spki(&self, algorithm: SignatureAlgorithm) -> Result<Option<&[u8]>, DsigError> {
        self.key.verification_spki(algorithm)
    }

    fn ecdsa_encoding(&self) -> crate::policy::EcdsaSignatureValueEncoding {
        self.scope.policy().ecdsa_signature_value_encoding
    }
    fn verify_with_context(
        &self,
        algorithm: SignatureAlgorithm,
        context: &super::SignatureContext,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, DsigError> {
        let verified =
            self.key
                .verify_with_policy(&self.scope, algorithm, context, data, signature)?;
        if verified
            || self.scope.policy().rsa_pkcs1_digest_info
                != crate::policy::RsaPkcs1DigestInfo::AbsentParametersAccepted
            || !context.as_bytes().is_empty()
        {
            return Ok(verified);
        }
        // A signature the standard check refused may still carry a DigestInfo
        // without parameters, which the policy admits; the built-in backends
        // check that form with the key's SPKI. A provider that verifies with
        // its own module (aws-lc-fips) never reaches this key hook and keeps
        // refusing the form, as libxmlsec1's backends other than OpenSSL do;
        // NULL-parameter signatures verify there as usual.
        #[cfg(feature = "rustcrypto")]
        {
            let Some(spki) = self.key.verification_spki(algorithm)? else {
                return Ok(false);
            };
            super::signature::verify_rsa_pkcs1_absent_digest_parameters(
                algorithm,
                spki,
                data,
                signature,
                self.scope.certificates(),
            )
            .map_err(DsigError::Crypto)
        }
        #[cfg(not(feature = "rustcrypto"))]
        {
            Ok(false)
        }
    }
    fn validate_policy(&self, scope: &VerificationScope<'_>) -> Result<(), DsigError> {
        self.key.validate_policy(scope)
    }

    fn validate_signature_value(
        &self,
        algorithm: SignatureAlgorithm,
        signature_value: &[u8],
    ) -> Result<bool, DsigError> {
        self.key
            .validate_signature_value_with_policy(&self.scope, algorithm, signature_value)
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        signed_data: &[u8],
        signature_value: &[u8],
    ) -> Result<bool, DsigError> {
        self.verify_with_context(
            algorithm,
            &super::SignatureContext::default(),
            signed_data,
            signature_value,
        )
    }
}

#[derive(Debug, Default)]
struct RetrievalMaterialization {
    deferred_error: Option<SignatureVerificationPipelineError>,
    /// External key material the read asked for and the caller did not
    /// supply, in the order it was asked for.
    unavailable: Vec<UnavailableKeyResource>,
}

impl RetrievalMaterialization {
    fn merge(&mut self, other: Self) {
        if self.deferred_error.is_none() {
            self.deferred_error = other.deferred_error;
        }
        self.unavailable.extend(other.unavailable);
    }
}

/// External key material a `KeyInfo` read needed and did not have.
#[derive(Debug)]
struct UnavailableKeyResource {
    kind: super::ExternalResourceKind,
    /// The resource identity the read looked the bytes up by.
    key: String,
    /// The element of the operation's document it is attributed to, once
    /// known: a read inside a retrieved document knows none, and the
    /// instruction that retrieved the document attributes it.
    origin: Option<SourceOrigin>,
    /// Whether the instruction holding `origin` asked for it itself, rather
    /// than the document it retrieved.
    direct: bool,
}

impl RetrievalMaterialization {
    /// Attributes the entries from `from` on that know no element to
    /// `origin`, the instruction whose read produced them. Without one the
    /// read ran inside a retrieved document, whose instructions are not
    /// tracked: its entries are left to the instruction that retrieved it.
    fn attribute(&mut self, from: usize, origin: Option<SourceOrigin>) {
        for entry in self.unavailable[from..]
            .iter_mut()
            .filter(|entry| entry.origin.is_none())
        {
            match origin {
                Some(origin) if entry.direct => entry.origin = Some(origin),
                Some(origin) => entry.origin = Some(origin.retrieved()),
                None => entry.direct = false,
            }
        }
    }
}

struct RetrievalMaterializationBudgets<'a> {
    key_info_parse: &'a RefCell<super::parse::KeyInfoParseUsage>,
    certificate_signature_algorithms: Option<&'a crate::policy::CertificateSignatureAlgorithms>,
    xpath_parse: &'a mut XPathSignatureParseBudget,
    execution: &'a TransformExecutionBudget,
    resources: &'a crate::policy::ResourcePolicy,
    xml_backend: crate::XmlBackend,
}

#[derive(Default)]
struct KeyInfoMaterializationState {
    active: Set<(super::uri::TraversalDocumentIdentity, String)>,
    candidate_work: usize,
    collect_encapsulation: bool,
    encapsulation_template: bool,
    retain_encapsulation_target: bool,
    encapsulation_depth: usize,
    reference_depth_base: usize,
    /// Document, `CipherValue` and the optional recipient `KeyInfo` of the
    /// ML-KEM `EncryptedKey`.
    encapsulation_target: Option<(
        super::uri::TraversalDocumentIdentity,
        NodeId,
        Option<NodeId>,
    )>,
    encapsulation: Option<ResolvedEncapsulation>,
    // Present while candidates are retained: RetrievalMethods left unread
    // inside an external KeyInfo. They never reach key selection, which would
    // resolve them against the wrong document; the top-level reference
    // attributes them.
    unread: Option<Vec<(super::parse::KeyInfoSource, Option<SourceOrigin>)>>,
    missing_documents: MissingKeyDocument,
    /// Mechanism documents the encapsulation probe found missing while
    /// listing, handed to the listing with the read's own.
    probe_missing: Vec<UnavailableKeyResource>,
}

/// What a key read does with an external `KeyInfo` document the caller did
/// not supply.
#[derive(Default, Clone, Copy)]
enum MissingKeyDocument {
    /// Verification fails on it.
    #[default]
    Fail,
    /// The listing of an operation's key resources records it and reads on.
    List,
}

pub(crate) struct ResolvedEncapsulation {
    algorithm: crate::provider::KeyEncapsulationAlgorithm,
    ciphertext: [u8; 1568],
    /// False for a signing template's empty `CipherValue`.
    filled: bool,
}

impl ResolvedEncapsulation {
    /// Whether this is the mechanism `established` names; an empty template
    /// ciphertext names none.
    pub(crate) fn is(
        &self,
        established: crate::key_establishment::EstablishedEncapsulation<'_>,
    ) -> bool {
        self.filled
            && self.algorithm == established.algorithm
            && self.ciphertext[..self.algorithm.ciphertext_len()] == *established.ciphertext
    }
}

impl KeyInfoMaterializationState {
    fn observe_encapsulation(
        &mut self,
        node: Node<'_, '_>,
        resolver: &UriReferenceResolver<'_>,
        depth: usize,
    ) -> Result<(), SignatureVerificationPipelineError> {
        if !self.collect_encapsulation {
            return Ok(());
        }
        // XMLDSig 1.1 §4.5.10 references KeyInfo, including its extension
        // children. Collect metadata in the gated reference traversal, not a
        // separate unbounded scan; external document nodes cannot escape it.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
        let Some(mechanism) =
            crate::key_establishment::direct_encapsulation(node, self.encapsulation_template)
                .map_err(|_| SignatureVerificationPipelineError::InvalidStructure {
                    reason: "invalid encapsulation mechanism in resolved KeyInfo",
                })?
        else {
            return Ok(());
        };
        self.record_encapsulation(mechanism, resolver, depth)
    }

    fn record_encapsulation(
        &mut self,
        mechanism: crate::key_establishment::ParsedEncapsulation<'_, '_>,
        resolver: &UriReferenceResolver<'_>,
        depth: usize,
    ) -> Result<(), SignatureVerificationPipelineError> {
        if self.encapsulation.is_some() {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "multiple encapsulation mechanisms in resolved KeyInfo",
            });
        }
        if self.retain_encapsulation_target {
            self.encapsulation_depth = depth;
            self.encapsulation_target = Some((
                resolver.traversal_document_identity(),
                mechanism.cipher_value.id(),
                mechanism.key_info.map(Node::id),
            ));
        }
        self.encapsulation = Some(ResolvedEncapsulation {
            algorithm: mechanism.algorithm,
            filled: !mechanism.ciphertext().is_empty(),
            ciphertext: mechanism.into_ciphertext(),
        });
        Ok(())
    }
}

trait KeyInfoReferencePolicy {
    fn key_establishment(&self) -> &crate::policy::KeyEstablishmentPolicy;
    fn check_digest_algorithm(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), crate::policy::PolicyViolation>;
    fn certificate_signature_algorithms(
        &self,
    ) -> Option<&crate::policy::CertificateSignatureAlgorithms>;
    fn resources(&self) -> &crate::policy::ResourcePolicy;
    fn xml(&self) -> &crate::policy::XmlInputPolicy;
    /// The semantics the operation compiles its stylesheets under.
    fn xslt_semantics(&self) -> crate::policy::XsltStylesheetSemantics;
    fn key_info_reference_uris(&self) -> UriTypeSet;
    /// Whether the key reference classes admit `uri` for a reader that
    /// opens a plain path by `reading`.
    fn admits_key_info_reference(&self, uri: &str, reading: PlainPathReading) -> bool {
        self.key_info_reference_uris().allows_read(uri, reading)
    }
    fn retrieval_method_uris(&self) -> UriTypeSet;
    fn key_info_reference_source_enabled(&self) -> bool;
    /// Whether a `KeyInfoReference` the policy does not enable is skipped
    /// as absent rather than refusing the operation.
    fn key_info_reference_source_skipped(&self) -> bool;
    /// The key-source policy whose disabled children a `KeyInfo` read
    /// passes over unread, `None` when every child is read.
    fn key_source_skipping(&self) -> Option<crate::policy::KeySourcePolicy>;
    /// Whether a `RetrievalMethod` is followed: `Ok(true)` when permitted,
    /// `Ok(false)` when the policy skips it as absent, the refusal otherwise.
    fn retrieval_method_source(&self) -> Result<bool, crate::policy::PolicyViolation>;
    fn allowed_transforms(&self) -> crate::policy::TransformAdmission<'_>;
}

impl KeyInfoReferencePolicy for crate::policy::SigningPolicy {
    fn key_establishment(&self) -> &crate::policy::KeyEstablishmentPolicy {
        &self.key_establishment
    }
    fn check_digest_algorithm(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), crate::policy::PolicyViolation> {
        self.check_digest_algorithm(algorithm)
    }
    fn certificate_signature_algorithms(
        &self,
    ) -> Option<&crate::policy::CertificateSignatureAlgorithms> {
        None
    }
    fn resources(&self) -> &crate::policy::ResourcePolicy {
        &self.resources
    }

    fn xml(&self) -> &crate::policy::XmlInputPolicy {
        &self.xml
    }

    fn xslt_semantics(&self) -> crate::policy::XsltStylesheetSemantics {
        self.transforms.xslt_stylesheet_semantics
    }

    fn key_info_reference_uris(&self) -> UriTypeSet {
        self.uris.key_info_references
    }

    fn retrieval_method_uris(&self) -> UriTypeSet {
        self.uris.retrieval_methods
    }

    fn key_info_reference_source_enabled(&self) -> bool {
        true
    }

    fn key_info_reference_source_skipped(&self) -> bool {
        false
    }

    fn key_source_skipping(&self) -> Option<crate::policy::KeySourcePolicy> {
        None
    }

    fn retrieval_method_source(&self) -> Result<bool, crate::policy::PolicyViolation> {
        Ok(true)
    }

    fn allowed_transforms(&self) -> crate::policy::TransformAdmission<'_> {
        self.transforms.admission()
    }
}

impl KeyInfoReferencePolicy for crate::policy::VerificationPolicy {
    fn key_establishment(&self) -> &crate::policy::KeyEstablishmentPolicy {
        &self.key_establishment
    }
    fn check_digest_algorithm(
        &self,
        algorithm: DigestAlgorithm,
    ) -> Result<(), crate::policy::PolicyViolation> {
        self.check_digest_algorithm(algorithm)
    }
    fn certificate_signature_algorithms(
        &self,
    ) -> Option<&crate::policy::CertificateSignatureAlgorithms> {
        self.key_trust.certificate_signature_algorithms.as_ref()
    }
    fn resources(&self) -> &crate::policy::ResourcePolicy {
        &self.resources
    }

    fn xml(&self) -> &crate::policy::XmlInputPolicy {
        &self.xml
    }

    fn xslt_semantics(&self) -> crate::policy::XsltStylesheetSemantics {
        self.transforms.xslt_stylesheet_semantics
    }

    fn key_info_reference_uris(&self) -> UriTypeSet {
        self.uris.key_info_references
    }

    fn retrieval_method_uris(&self) -> UriTypeSet {
        self.uris.retrieval_methods
    }

    fn key_info_reference_source_enabled(&self) -> bool {
        self.key_sources
            .contains(crate::policy::KeySourceKind::KeyInfoReference)
    }

    fn key_info_reference_source_skipped(&self) -> bool {
        !self.key_info_reference_source_enabled() && self.key_sources.skips_disabled()
    }

    fn key_source_skipping(&self) -> Option<crate::policy::KeySourcePolicy> {
        self.key_sources
            .skips_disabled()
            .then_some(self.key_sources)
    }

    fn retrieval_method_source(&self) -> Result<bool, crate::policy::PolicyViolation> {
        if self
            .key_sources
            .contains(crate::policy::KeySourceKind::RetrievalMethod)
        {
            Ok(true)
        } else if self.key_sources.skips_disabled() {
            Ok(false)
        } else {
            Err(crate::policy::PolicyViolation::KeyTrust {
                reason: "RetrievalMethod key sources are disabled",
            })
        }
    }

    fn allowed_transforms(&self) -> crate::policy::TransformAdmission<'_> {
        self.transforms.admission()
    }
}

/// Whether a `RetrievalMethod` of `resource_type` is followed under `policy`:
/// refused or skipped as a source before anything it names is read, and
/// skipped too when it retrieves `X509Data` a skipping policy passes over,
/// as it passes over a direct `X509Data`.
fn retrieval_followed<P: KeyInfoReferencePolicy>(
    policy: &P,
    resource_type: Option<&str>,
) -> Result<bool, crate::policy::PolicyViolation> {
    if !policy.retrieval_method_source()? {
        return Ok(false);
    }
    Ok(!policy
        .key_source_skipping()
        .is_some_and(|sources| sources.skips_retrieval(resource_type)))
}

/// Whether a `KeyInfo` read under `skipping` passes over `X509Data`, so its
/// selector digests are neither read nor checked.
fn skips_x509_data(skipping: Option<crate::policy::KeySourcePolicy>) -> bool {
    skipping.is_some_and(|sources| !sources.contains(crate::policy::KeySourceKind::X509Data))
}

struct KeyInfoReferenceMaterializationContext<'a, 'budget, P> {
    policy: &'a P,
    provider: &'a dyn crate::provider::CryptoProvider,
    budgets: &'a mut RetrievalMaterializationBudgets<'budget>,
}

fn materialize_key_info_references_with_budgets<P: KeyInfoReferencePolicy>(
    key_info: &mut KeyInfo,
    origins: Option<&mut Vec<SourceOrigin>>,
    resolver: &UriReferenceResolver<'_>,
    policy: &P,
    provider: &dyn crate::provider::CryptoProvider,
    budgets: &mut RetrievalMaterializationBudgets<'_>,
    materialization: &mut KeyInfoMaterializationState,
) -> Result<RetrievalMaterialization, SignatureVerificationPipelineError> {
    let mut context = KeyInfoReferenceMaterializationContext {
        policy,
        provider,
        budgets,
    };
    let depth = materialization.reference_depth_base;
    materialize_key_info_visit(
        key_info,
        origins,
        resolver,
        &mut context,
        materialization,
        depth,
    )
}

fn parse_referenced_key_info<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    materialization: &mut KeyInfoMaterializationState,
    depth: usize,
    source: super::parse::SourceContext<'_>,
) -> Result<KeyInfo, SignatureVerificationPipelineError> {
    materialization.observe_encapsulation(node, resolver, depth)?;
    if let Some(mechanism) = &materialization.encapsulation {
        context
            .policy
            .key_establishment()
            .check_encapsulation(mechanism.algorithm)?;
    }
    if !skips_x509_data(source.skipping) {
        super::parse::validate_x509_digest_policy(
            node,
            source.xml.empty_x509_values,
            &|algorithm| context.policy.check_digest_algorithm(algorithm),
        )
        .map_err(map_key_info_parse_error)?;
    }
    super::parse::parse_key_info_in_session(
        node,
        context.provider,
        context.budgets.execution.xml_base_resolution(),
        context.policy.resources(),
        source,
        context.policy.certificate_signature_algorithms(),
        &mut context.budgets.key_info_parse.borrow_mut(),
    )
    .map_err(map_key_info_parse_error)
}

/// The read of an external `KeyInfo` document the caller did not supply:
/// verification fails on it, while a listing records it and reads on, so
/// what the document names is listed once the caller supplies it.
fn missing_key_info_document(
    resource_uri: &str,
    missing: MissingKeyDocument,
) -> Result<(KeyInfo, RetrievalMaterialization), SignatureVerificationPipelineError> {
    match missing {
        MissingKeyDocument::Fail => Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "KeyInfoReference external resource is unavailable",
        }),
        MissingKeyDocument::List => {
            let mut outcome = RetrievalMaterialization::default();
            outcome.unavailable.push(UnavailableKeyResource {
                kind: super::ExternalResourceKind::KeyInfoReference,
                key: resource_uri.to_owned(),
                origin: None,
                direct: true,
            });
            Ok((KeyInfo::default(), outcome))
        }
    }
}

fn materialize_external_key_info<P: KeyInfoReferencePolicy>(
    uri: &str,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    materialization: &mut KeyInfoMaterializationState,
    next_depth: usize,
) -> Result<(KeyInfo, RetrievalMaterialization), SignatureVerificationPipelineError> {
    // The fragment selects a node inside the retrieved document; it
    // is not part of either the caller-owned resource identity or
    // the base URI used by references nested in that document.
    let (resource_uri, fragment) = uri
        .split_once('#')
        .map_or((uri, None), |(resource, fragment)| {
            (resource, (!fragment.is_empty()).then_some(fragment))
        });
    let bytes = resolver
        .key_material_resource(resource_uri)
        .map_err(|error| {
            SignatureVerificationPipelineError::from(ReferenceProcessingError::UriDereference(
                error,
            ))
        })?;
    let Some(bytes) = bytes else {
        return missing_key_info_document(resource_uri, materialization.missing_documents);
    };
    // External KeyInfo bytes share the operation's work allowance even if decoding
    // fails before a document exists. Parsing the decoded text is a separate pass.
    context
        .budgets
        .execution
        .xml_parse_work()
        .charge_policy(bytes.len())?;
    let xml = crate::encoding::decode_xml_octets(
        bytes,
        context.policy.resources().max_xml_document_bytes,
    )
    .map_err(|error| map_key_info_xml_decode_error(&error))?;
    let settings =
        DocumentParseSettings::from_policy(*context.policy.xml(), context.policy.resources())
            .with_backend(context.budgets.xml_backend);
    let document = XmlDocument::parse_with_settings_and_budget(
        xml.into_owned(),
        settings,
        context.budgets.execution.xml_parse_work(),
    )
    .map_err(|error| map_document_parse_error(error, settings))?;
    document.with_view(|view| {
        let external_resolver = resolver.for_external_document_view(view, resource_uri);
        let target = match fragment {
            Some(fragment) => external_resolver
                .node_for_same_document_reference(&format!("#{fragment}"))
                .map_err(|error| {
                    SignatureVerificationPipelineError::from(
                        ReferenceProcessingError::UriDereference(error),
                    )
                })?
                .ok_or(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "KeyInfoReference external target is missing or ambiguous",
                })?,
            _ => view.document().root_element(),
        };
        if !target.has_tag_name((XMLDSIG_NS, "KeyInfo")) {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "KeyInfoReference external target must be KeyInfo",
            });
        }
        let mut referenced = parse_referenced_key_info(
            target,
            &external_resolver,
            context,
            materialization,
            next_depth,
            super::parse::SourceContext {
                document_base: Some(resource_uri),
                origins: None,
                xml: *context.policy.xml(),
                skipping: context.policy.key_source_skipping(),
            },
        )?;
        let mut nested_outcome = materialize_key_info_visit(
            &mut referenced,
            None,
            &external_resolver,
            context,
            materialization,
            next_depth,
        )?;
        nested_outcome.merge(materialize_retrieval_methods_with_budgets(
            &mut referenced,
            None,
            &external_resolver,
            context.policy,
            context.provider,
            context.budgets,
            &mut materialization.candidate_work,
        )?);
        // RetrievalMethod nodes are meaningful only in the document
        // whose resolver owns their same-document URI context.
        let retrieval = |source: &super::parse::KeyInfoSource| {
            matches!(source, super::parse::KeyInfoSource::RetrievalMethod { .. })
        };
        if let Some(unread) = materialization.unread.as_mut() {
            let removed = referenced
                .sources
                .extract_if(.., |source| retrieval(source));
            unread.extend(removed.map(|source| (source, None)));
        } else {
            referenced.sources.retain(|source| !retrieval(source));
        }
        Ok((referenced, nested_outcome))
    })
}

/// Parse the `KeyInfo` a same-document `KeyInfoReference` selects, with the
/// element of each source when `track` is set.
fn parse_same_document_key_info<P: KeyInfoReferencePolicy>(
    uri: &str,
    track: bool,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    materialization: &mut KeyInfoMaterializationState,
    depth: usize,
) -> Result<(KeyInfo, Option<Vec<SourceOrigin>>), SignatureVerificationPipelineError> {
    let node = resolver
        .node_for_same_document_reference(uri)
        .map_err(|error| {
            SignatureVerificationPipelineError::from(ReferenceProcessingError::UriDereference(
                error,
            ))
        })?;
    resolver.admit_key_reference(uri, node)?;
    let node = node.ok_or(SignatureVerificationPipelineError::InvalidStructure {
        reason: "KeyInfoReference target is missing or ambiguous",
    })?;
    if !node.has_tag_name((XMLDSIG_NS, "KeyInfo")) {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "KeyInfoReference target must be KeyInfo",
        });
    }
    let mut origins = track.then(Vec::new);
    let referenced = parse_referenced_key_info(
        node,
        resolver,
        context,
        materialization,
        depth,
        super::parse::SourceContext {
            document_base: None,
            origins: origins.as_mut(),
            xml: *context.policy.xml(),
            skipping: context.policy.key_source_skipping(),
        },
    )?;
    Ok((referenced, origins))
}

/// Materialize an external `KeyInfoReference`. Material from another document
/// has no element in this one: when `origin` is tracked, it is attributed to
/// the instruction that retrieved it, as are the hints that document left unread.
fn materialize_attributed_external_key_info<P: KeyInfoReferencePolicy>(
    uri: &str,
    origin: Option<SourceOrigin>,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    materialization: &mut KeyInfoMaterializationState,
    depth: usize,
) -> Result<
    (KeyInfo, Option<Vec<SourceOrigin>>, RetrievalMaterialization),
    SignatureVerificationPipelineError,
> {
    let unread_before = materialization.unread.as_ref().map_or(0, Vec::len);
    let (referenced, mut outcome) =
        materialize_external_key_info(uri, resolver, context, materialization, depth)?;
    outcome.attribute(0, origin);
    let origins = origin.map(|origin| {
        if let Some(unread) = materialization.unread.as_mut() {
            for (_, unread) in &mut unread[unread_before..] {
                *unread = Some(origin.retrieved());
            }
        }
        vec![origin.retrieved(); referenced.sources.len()]
    });
    Ok((referenced, origins, outcome))
}

fn materialize_key_info_visit<P: KeyInfoReferencePolicy>(
    key_info: &mut KeyInfo,
    mut origins: Option<&mut Vec<SourceOrigin>>,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    materialization: &mut KeyInfoMaterializationState,
    depth: usize,
) -> Result<RetrievalMaterialization, SignatureVerificationPipelineError> {
    let mut materialized = Vec::new();
    // Origins, when tracked, stay index for index with the sources.
    let mut pending = origins
        .as_deref_mut()
        .map(|origins| core::mem::take(origins).into_iter());
    let mut materialized_origins = Vec::new();
    let mut outcome = RetrievalMaterialization::default();
    for source in core::mem::take(&mut key_info.sources) {
        let origin = pending.as_mut().and_then(Iterator::next);
        let source_work = match &source {
            super::parse::KeyInfoSource::X509Data(info) => info.certificates.len().max(1),
            _ => 1,
        };
        materialization.candidate_work = materialization.candidate_work.saturating_add(source_work);
        context
            .policy
            .resources()
            .validate_key_candidates(materialization.candidate_work)?;

        let super::parse::KeyInfoSource::KeyInfoReference { uri } = source else {
            materialized.push(source);
            materialized_origins.extend(origin);
            continue;
        };
        if context.policy.key_info_reference_source_skipped() {
            continue;
        }
        if !context.policy.key_info_reference_source_enabled() {
            return Err(crate::policy::PolicyViolation::KeyTrust {
                reason: "KeyInfoReference key sources are disabled",
            }
            .into());
        }
        if !context
            .policy
            .admits_key_info_reference(&uri, resolver.plain_path_reading())
        {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "KeyInfoReference",
                reason: "URI class is disabled",
            }
            .into());
        }
        let next_depth = depth.saturating_add(1);
        context
            .policy
            .resources()
            .validate_key_info_reference_depth(next_depth)?;
        let cycle_key = (resolver.traversal_document_identity(), uri.clone());
        if !materialization.active.insert(cycle_key.clone()) {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "KeyInfoReference cycle detected",
            });
        }

        let is_same_document = uri.is_empty() || uri.starts_with('#');
        let (mut referenced, mut referenced_origins, mut nested_outcome) = if is_same_document {
            let (referenced, origins) = parse_same_document_key_info(
                &uri,
                origin.is_some(),
                resolver,
                context,
                materialization,
                next_depth,
            )?;
            (referenced, origins, RetrievalMaterialization::default())
        } else {
            materialize_attributed_external_key_info(
                &uri,
                origin,
                resolver,
                context,
                materialization,
                next_depth,
            )?
        };
        if is_same_document {
            nested_outcome.merge(materialize_key_info_visit(
                &mut referenced,
                referenced_origins.as_mut(),
                resolver,
                context,
                materialization,
                next_depth,
            )?);
        }
        outcome.merge(nested_outcome);
        materialization.active.remove(&cycle_key);
        materialized.extend(referenced.sources);
        materialized_origins.extend(referenced_origins.into_iter().flatten());
    }
    key_info.sources = materialized;
    if let Some(origins) = origins {
        debug_assert_eq!(materialized_origins.len(), key_info.sources.len());
        *origins = materialized_origins;
    }
    context
        .policy
        .resources()
        .validate_key_candidates(key_info.embedded_candidate_count())?;
    Ok(outcome)
}

fn map_key_info_xml_decode_error(
    error: &crate::encoding::XmlEncodingError,
) -> SignatureVerificationPipelineError {
    match error {
        crate::encoding::XmlEncodingError::DecodedLimit { maximum, actual } => {
            SignatureVerificationPipelineError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_DOCUMENT,
                    maximum: *maximum,
                    actual: *actual,
                },
            )
        }
        _ => SignatureVerificationPipelineError::InvalidStructure {
            reason: "KeyInfoReference external resource has an invalid XML encoding",
        },
    }
}

/// Resolved signature hints and experimental recipient mechanism metadata.
/// No key hint establishes trust or permission. The mutation handle is private
/// and bound to the original document, never an external document's local ID.
pub struct SignatureKeyInfoMetadata {
    /// Materialized recipient hints for KEM, ordinary hints otherwise.
    pub key_info: KeyInfo,
    /// Exact KEM parameter set, if the resolved graph contains one mechanism.
    pub encapsulation: Option<crate::provider::KeyEncapsulationAlgorithm>,
    /// Signing fills this `CipherValue`; verification only validates its target.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) cipher_value: Option<NodeId>,
    /// The mechanism as found, its ciphertext included.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) mechanism: Option<ResolvedEncapsulation>,
}

/// Discover operation instructions in local `KeyInfo` references without consuming
/// unrelated key hints. A positive result requires full metadata validation.
///
/// # Errors
/// Returns an error for invalid resource limits, mismatched document identity,
/// or exhausted traversal, parsing, or reference-depth budgets.
pub fn has_same_document_encapsulation(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    resources: &crate::policy::ResourcePolicy,
) -> Result<bool, DsigError> {
    resources.validate()?;
    let execution = TransformExecutionBudget::from_resources(resources);
    has_same_document_encapsulation_with_budget(node, resolver, resources, &execution)
}

pub(crate) fn has_same_document_encapsulation_with_budget(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    resources: &crate::policy::ResourcePolicy,
    execution: &TransformExecutionBudget,
) -> Result<bool, DsigError> {
    has_encapsulation_with_budget::<crate::policy::SigningPolicy>(
        node, resolver, resources, execution, None,
    )
}

#[cfg(feature = "xmldsig-sign")]
pub(crate) fn has_signing_encapsulation_with_budget(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    policy: &crate::policy::SigningPolicy,
    execution: &TransformExecutionBudget,
    backend: crate::XmlBackend,
) -> Result<bool, DsigError> {
    has_encapsulation_with_budget(
        node,
        resolver,
        &policy.resources,
        execution,
        Some((policy, backend)),
    )
}

fn has_encapsulation_with_budget<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    resources: &crate::policy::ResourcePolicy,
    execution: &TransformExecutionBudget,
    external: Option<(&P, crate::XmlBackend)>,
) -> Result<bool, DsigError> {
    discover_encapsulation_with_budget(node, resolver, resources, execution, external, None)
}

struct ExternalProbePath<'a> {
    uri: &'a str,
    parent: Option<&'a ExternalProbePath<'a>>,
}

struct ProbeContext<'a, P> {
    resources: &'a crate::policy::ResourcePolicy,
    external: Option<(&'a P, crate::XmlBackend)>,
    document_base: Option<&'a str>,
    external_path: Option<&'a ExternalProbePath<'a>>,
}

struct DiscoveryState<'a> {
    path: [Option<(usize, NodeId)>; crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING + 1],
    work: usize,
    materialization: Option<&'a mut KeyInfoMaterializationState>,
    /// The `KeyInfoReference` of the operation's document whose retrieved
    /// document the probe is in, which a missing document deeper is
    /// attributed to.
    reached_through: Option<NodeId>,
}

fn discover_encapsulation_with_budget<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    resources: &crate::policy::ResourcePolicy,
    execution: &TransformExecutionBudget,
    external: Option<(&P, crate::XmlBackend)>,
    materialization: Option<&mut KeyInfoMaterializationState>,
) -> Result<bool, DsigError> {
    if resolver.node_for_node_id(node.id()) != Some(node) {
        return Err(DsigError::InvalidStructure {
            reason: "KeyInfo and resolver belong to different documents",
        });
    }
    visit_encapsulation(
        node,
        resolver,
        &ProbeContext {
            resources,
            external,
            document_base: None,
            external_path: None,
        },
        &mut DiscoveryState {
            path: [None; crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING + 1],
            work: 0,
            materialization,
            reached_through: None,
        },
        0,
        execution,
    )
}

fn record_probe_encapsulation<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    context: &ProbeContext<'_, P>,
    state: &mut DiscoveryState<'_>,
    depth: usize,
) -> Result<(), DsigError> {
    if let Some(materialization) = state.materialization.as_deref_mut() {
        let mechanism = crate::key_establishment::parse_encapsulation(
            node,
            materialization.encapsulation_template,
        )
        .map_err(|_| DsigError::InvalidStructure {
            reason: "invalid encapsulation mechanism in resolved KeyInfo",
        })?;
        materialization.record_encapsulation(mechanism, resolver, depth)?;
        if let (Some(mechanism), Some((policy, _))) =
            (&materialization.encapsulation, context.external)
        {
            policy
                .key_establishment()
                .check_encapsulation(mechanism.algorithm)?;
        }
    }
    Ok(())
}

fn resolve_probe_uri<P: KeyInfoReferencePolicy>(
    (child, uri): (Node<'_, '_>, &str),
    context: &ProbeContext<'_, P>,
    (materializing, reading): (bool, PlainPathReading),
    execution: &TransformExecutionBudget,
) -> Result<Option<String>, DsigError> {
    let Some((policy, _)) = context.external else {
        return Ok(None);
    };
    // XMLDSig 1.1 section 4.5.10 gives KeyInfoReference the same URI
    // dereferencing behavior as Reference, including external XML.
    // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
    let resolved = crate::c14n::xml_base::resolve_uri_from_node_with_document_base_with_budget(
        child,
        uri,
        context.document_base,
        execution.xml_base_resolution(),
    )
    .map_err(|error| {
        ReferenceProcessingError::UriDereference(super::uri::map_xml_base_resolution_error(error))
    })?;
    if !policy.admits_key_info_reference(&resolved, reading) {
        if materializing {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "KeyInfoReference",
                reason: "URI class is disabled",
            }
            .into());
        }
        return Ok(None);
    }
    // Resource identity, not a reparsed arena ID, detects external
    // cycles. The active URI chain borrows stack frames, no clones.
    let mut ancestor = context.external_path;
    while let Some(entry) = ancestor {
        if entry.uri == resolved {
            break;
        }
        ancestor = entry.parent;
    }
    if ancestor.is_some() {
        if materializing {
            return Err(DsigError::InvalidStructure {
                reason: "KeyInfoReference cycle detected",
            });
        }
        return Ok(None);
    }
    Ok(Some(resolved))
}

fn visit_external_encapsulation<P: KeyInfoReferencePolicy>(
    child: Node<'_, '_>,
    uri: &str,
    resolver: &UriReferenceResolver<'_>,
    context: &ProbeContext<'_, P>,
    state: &mut DiscoveryState<'_>,
    depth: usize,
    execution: &TransformExecutionBudget,
) -> Result<bool, DsigError> {
    let resources = context.resources;
    let Some((policy, backend)) = context.external else {
        return Ok(false);
    };
    let Some(absolute_uri) = resolve_probe_uri(
        (child, uri),
        context,
        (
            state.materialization.is_some(),
            resolver.plain_path_reading(),
        ),
        execution,
    )?
    else {
        return Ok(false);
    };
    let external_entry = ExternalProbePath {
        uri: &absolute_uri,
        parent: context.external_path,
    };
    let (resource, fragment) = absolute_uri
        .split_once('#')
        .map_or((absolute_uri.as_str(), None), |(resource, fragment)| {
            (resource, Some(fragment))
        });
    resources.validate_key_info_reference_depth(depth + 1)?;
    if depth == crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING {
        return Err(DsigError::InvalidStructure {
            reason: "KeyInfoReference safety depth exceeded",
        });
    }
    let bytes = match resolver.key_material_resource(resource) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            record_missing_mechanism_document(child, resource, context, state);
            return Ok(false);
        }
        Err(TransformError::Policy(violation)) => {
            return Err(DsigError::Policy(violation));
        }
        Err(_) => return Ok(false),
    };
    execution.xml_parse_work().charge_policy(bytes.len())?;
    let xml = crate::encoding::decode_xml_octets(bytes, resources.max_xml_document_bytes)
        .map_err(|error| map_key_info_xml_decode_error(&error))?;
    let settings =
        DocumentParseSettings::from_policy(*policy.xml(), resources).with_backend(backend);
    let document = XmlDocument::parse_with_settings_and_budget(
        xml.into_owned(),
        settings,
        execution.xml_parse_work(),
    )
    .map_err(|error| map_document_parse_error(error, settings))?;
    document.with_view(|view| {
        let external_resolver = resolver.for_external_document_view(view, resource);
        let target = match fragment {
            Some(fragment) if !fragment.is_empty() => external_resolver
                .node_for_same_document_reference_with_budget(
                    &absolute_uri[resource.len()..],
                    Some(execution.node_set_materialization()),
                )
                .map_err(ReferenceProcessingError::UriDereference)?,
            _ => Some(view.document().root_element()),
        };
        let Some(target) = target else {
            return Ok(false);
        };
        if !target.has_tag_name((XMLDSIG_NS, "KeyInfo")) {
            return Ok(false);
        }
        // A document the operation's document retrieves is attributed to the
        // KeyInfoReference that retrieved it, however deep the probe goes.
        let outermost = context.external_path.is_none();
        if outermost {
            state.reached_through = Some(child.id());
        }
        let found = visit_encapsulation(
            target,
            &external_resolver,
            &ProbeContext {
                document_base: Some(resource),
                external_path: Some(&external_entry),
                resources,
                external: context.external,
            },
            state,
            depth + 1,
            execution,
        );
        if outermost {
            state.reached_through = None;
        }
        found
    })
}

/// Records, for a listing, the external document `resource` the
/// `KeyInfoReference` `child` names and the caller has not supplied: the
/// mechanism it may hold is read before the signature value is checked.
/// Verification reads on and fails for want of the mechanism.
fn record_missing_mechanism_document<P: KeyInfoReferencePolicy>(
    child: Node<'_, '_>,
    resource: &str,
    context: &ProbeContext<'_, P>,
    state: &mut DiscoveryState<'_>,
) {
    let Some(materialization) = state.materialization.as_deref_mut() else {
        return;
    };
    if !matches!(materialization.missing_documents, MissingKeyDocument::List) {
        return;
    }
    let origin = match (context.external_path, state.reached_through) {
        (None, _) => Some(SourceOrigin::Element(child.id())),
        (Some(_), Some(instruction)) => Some(SourceOrigin::Retrieved(instruction)),
        (Some(_), None) => None,
    };
    materialization.probe_missing.push(UnavailableKeyResource {
        kind: super::ExternalResourceKind::KeyInfoReference,
        key: resource.to_owned(),
        origin,
        direct: context.external_path.is_none(),
    });
}

/// Puts `node` on the active path at `depth`. `false` when it is on the path
/// already and the probe reads nothing from it.
fn enter_key_info(
    node: Node<'_, '_>,
    resources: &crate::policy::ResourcePolicy,
    state: &mut DiscoveryState<'_>,
    depth: usize,
) -> Result<bool, DsigError> {
    resources.validate_key_info_reference_depth(depth)?;
    if depth > crate::hard_limits::KEY_INFO_REFERENCE_DEPTH_CEILING {
        return Err(DsigError::InvalidStructure {
            reason: "KeyInfoReference safety depth exceeded",
        });
    }
    // Every document on the active stack remains alive for this traversal;
    // arena identity distinguishes equal node IDs in different documents.
    let identity = (core::ptr::from_ref(node.document()) as usize, node.id());
    if state.path[..depth].contains(&Some(identity)) {
        if state.materialization.is_some() {
            return Err(DsigError::InvalidStructure {
                reason: "KeyInfoReference cycle detected",
            });
        }
        return Ok(false);
    }
    state.path[depth] = Some(identity);
    Ok(true)
}

fn visit_encapsulation<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    context: &ProbeContext<'_, P>,
    state: &mut DiscoveryState<'_>,
    depth: usize,
    execution: &TransformExecutionBudget,
) -> Result<bool, DsigError> {
    let ProbeContext {
        resources,
        external,
        ..
    } = *context;
    if !enter_key_info(node, resources, state, depth)? {
        return Ok(false);
    }
    let mut found = false;
    for child in node.children().filter(Node::is_element) {
        let work = match state.materialization.as_deref_mut() {
            Some(materialization) => &mut materialization.candidate_work,
            None => &mut state.work,
        };
        *work += 1;
        resources.validate_key_candidates(*work)?;
        if crate::key_establishment::encapsulation_algorithm(child).is_some() {
            if state.materialization.is_none() {
                return Ok(true);
            }
            record_probe_encapsulation(child, resolver, context, state, depth)?;
            found = true;
            continue;
        }
        if !child.has_tag_name(("http://www.w3.org/2009/xmldsig11#", "KeyInfoReference")) {
            continue;
        }
        let Some(uri) = child.attribute("URI") else {
            continue;
        };
        if uri.len() > super::parse::MAX_KEY_NAME_TEXT_LEN {
            continue;
        }
        // A skipped source is absent for the discovery probe too, which runs
        // without materialization for an explicit key; refusing applies only
        // where the source is read.
        if let Some((policy, _)) = external
            && policy.key_info_reference_source_skipped()
        {
            continue;
        }
        if state.materialization.is_some()
            && let Some((policy, _)) = external
            && !policy.key_info_reference_source_enabled()
        {
            return Err(crate::policy::PolicyViolation::KeyTrust {
                reason: "KeyInfoReference key sources are disabled",
            }
            .into());
        }
        if !uri.is_empty() && !uri.starts_with('#') {
            let target_found = visit_external_encapsulation(
                child, uri, resolver, context, state, depth, execution,
            )?;
            if target_found {
                if state.materialization.is_none() {
                    return Ok(true);
                }
                found = true;
            }
            continue;
        }
        // Unconsumed key hints are not validity requirements. Mechanism
        // discovery checks only reachable KeyInfo instructions, not key
        // candidates that an explicitly supplied recipient never uses.
        // The target type is defined by XMLDSig 1.1 section 4.5.10.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
        if state.materialization.is_some()
            && let Some((policy, _)) = external
            && !policy.admits_key_info_reference(uri, resolver.plain_path_reading())
        {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "KeyInfoReference",
                reason: "URI class is disabled",
            }
            .into());
        }
        let target = match resolver.node_for_same_document_reference_with_budget(
            uri,
            Some(execution.node_set_materialization()),
        ) {
            Ok(target) => target,
            Err(TransformError::Policy(violation)) => return Err(DsigError::Policy(violation)),
            Err(_) => continue,
        };
        resolver.admit_key_reference(uri, target)?;
        if let Some(target) = target
            && target.has_tag_name((XMLDSIG_NS, "KeyInfo"))
            && visit_encapsulation(target, resolver, context, state, depth + 1, execution)?
        {
            if state.materialization.is_none() {
                return Ok(true);
            }
            found = true;
        }
    }
    Ok(found)
}

fn inspect_signature_key_info_with_budgets<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    policy: &P,
    provider: &dyn crate::provider::CryptoProvider,
    budgets: &mut RetrievalMaterializationBudgets<'_>,
    template: bool,
    retain_recipient_hints: bool,
) -> Result<SignatureKeyInfoMetadata, DsigError> {
    if resolver.node_for_node_id(node.id()) != Some(node) {
        return Err(DsigError::InvalidStructure {
            reason: "KeyInfo and resolver belong to different documents",
        });
    }
    let mut materialization = KeyInfoMaterializationState {
        collect_encapsulation: true,
        encapsulation_template: template,
        retain_encapsulation_target: true,
        ..Default::default()
    };
    materialization.observe_encapsulation(node, resolver, 0)?;
    if let Some(mechanism) = &materialization.encapsulation {
        policy
            .key_establishment()
            .check_encapsulation(mechanism.algorithm)?;
    }
    let mut key_info = super::parse::parse_key_info_in_session(
        node,
        provider,
        budgets.execution.xml_base_resolution(),
        policy.resources(),
        // The policy's skipped sources are passed over unread here too, as
        // verification's own read passes over them.
        super::parse::SourceContext {
            xml: *policy.xml(),
            skipping: policy.key_source_skipping(),
            ..super::parse::SourceContext::default()
        },
        policy.certificate_signature_algorithms(),
        &mut budgets.key_info_parse.borrow_mut(),
    )
    .map_err(map_key_info_parse_error)?;
    materialize_key_info_references_with_budgets(
        &mut key_info,
        None,
        resolver,
        policy,
        provider,
        budgets,
        &mut materialization,
    )?;
    let encapsulation = materialization
        .encapsulation
        .as_ref()
        .map(|value| value.algorithm);
    let cipher_value =
        if let Some((resource, cipher, recipient)) = materialization.encapsulation_target.take() {
            // Product mutation boundary: immutable external resources cannot be
            // updated by signing, and foreign node IDs must not address this DOM.
            if resource != resolver.traversal_document_identity() {
                return Err(DsigError::InvalidStructure {
                    reason: "recipient metadata requires its original document context",
                });
            }
            // An EncryptedKey without KeyInfo names no recipient key: the
            // signature's own KeyInfo hints describe the HMAC key, not it.
            if retain_recipient_hints && recipient.is_none() {
                key_info = super::parse::KeyInfo::default();
            }
            if retain_recipient_hints && let Some(recipient) = recipient {
                let recipient =
                    resolver
                        .node_for_node_id(recipient)
                        .ok_or(DsigError::InvalidStructure {
                            reason: "recipient KeyInfo target is unavailable",
                        })?;
                key_info = super::parse::parse_key_info_in_session(
                    recipient,
                    provider,
                    budgets.execution.xml_base_resolution(),
                    policy.resources(),
                    // The recipient's hints are read as the signature's are:
                    // a source the policy skips is passed over unread.
                    super::parse::SourceContext {
                        xml: *policy.xml(),
                        skipping: policy.key_source_skipping(),
                        ..super::parse::SourceContext::default()
                    },
                    policy.certificate_signature_algorithms(),
                    &mut budgets.key_info_parse.borrow_mut(),
                )
                .map_err(map_key_info_parse_error)?;
                // Recipient references use the same cumulative candidate, parse and
                // external-resource allowances as the containing mechanism graph.
                materialization.reference_depth_base = materialization.encapsulation_depth;
                materialize_key_info_references_with_budgets(
                    &mut key_info,
                    None,
                    resolver,
                    policy,
                    provider,
                    budgets,
                    &mut materialization,
                )?;
            }
            Some(cipher)
        } else {
            None
        };
    #[cfg(not(feature = "xmldsig-sign"))]
    let _ = cipher_value;
    Ok(SignatureKeyInfoMetadata {
        key_info,
        encapsulation,
        #[cfg(feature = "xmldsig-sign")]
        cipher_value,
        #[cfg(feature = "xmldsig-sign")]
        mechanism: materialization.encapsulation,
    })
}

#[cfg(feature = "xmldsig-sign")]
pub(crate) fn inspect_signing_key_info_with_budgets(
    node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    policy: &crate::policy::SigningPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    execution: &TransformExecutionBudget,
    xpath_parse: &mut XPathSignatureParseBudget,
    xml_backend: crate::XmlBackend,
) -> Result<SignatureKeyInfoMetadata, DsigError> {
    inspect_signature_key_info_with_budgets(
        node,
        resolver,
        policy,
        provider,
        &mut RetrievalMaterializationBudgets {
            key_info_parse: &RefCell::new(super::parse::KeyInfoParseUsage::new(&policy.resources)),
            xpath_parse,
            execution,
            resources: &policy.resources,
            certificate_signature_algorithms: None,
            xml_backend,
        },
        true,
        false,
    )
}

fn inspect_signature_key_info_for_policy<P: KeyInfoReferencePolicy>(
    node: Node<'_, '_>,
    resolver: UriReferenceResolver<'_>,
    policy: &P,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
    template: bool,
) -> Result<SignatureKeyInfoMetadata, DsigError> {
    let resolver = resolver.with_external_resource_limits(
        policy.resources().max_external_resource_bytes,
        policy.resources().max_external_resource_total_bytes,
    );
    let execution = TransformExecutionBudget::from_resources(policy.resources());
    let mut xpath_parse = XPathSignatureParseBudget::for_execution(
        policy.resources(),
        *policy.xml(),
        policy.xslt_semantics(),
        &execution,
    );
    inspect_signature_key_info_with_budgets(
        node,
        &resolver,
        policy,
        provider,
        &mut RetrievalMaterializationBudgets {
            key_info_parse: &RefCell::new(super::parse::KeyInfoParseUsage::new(policy.resources())),
            xpath_parse: &mut xpath_parse,
            execution: &execution,
            resources: policy.resources(),
            certificate_signature_algorithms: policy.certificate_signature_algorithms(),
            xml_backend,
        },
        template,
        true,
    )
}

/// Inspect signing hints and KEM targets through the bounded `KeyInfoReference`
/// graph. KEM targets must belong to the document that will be mutated.
///
/// # Errors
/// Returns an error for invalid policy, malformed or cyclic references, denied
/// sources or URIs, exhausted resources, or a KEM target outside the document.
pub fn inspect_signing_key_info(
    node: Node<'_, '_>,
    resolver: UriReferenceResolver<'_>,
    policy: &crate::policy::SigningPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<SignatureKeyInfoMetadata, DsigError> {
    policy.validate()?;
    inspect_signature_key_info_for_policy(node, resolver, policy, provider, xml_backend, true)
}

/// Inspect verification hints and KEM metadata with the same source, URI,
/// candidate, depth and cycle gates as core verification.
/// This original-document metadata API requires KEM targets in that document;
/// core verification also supports caller-supplied external KEM resources.
///
/// # Errors
/// Returns an error for invalid policy or metadata, denied key sources or URIs,
/// exhausted resources, reference cycles, or an external KEM mutation target.
pub fn inspect_verification_key_info(
    node: Node<'_, '_>,
    resolver: UriReferenceResolver<'_>,
    policy: &crate::policy::VerificationPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<SignatureKeyInfoMetadata, DsigError> {
    policy.validate()?;
    inspect_signature_key_info_for_policy(node, resolver, policy, provider, xml_backend, false)
}

/// Inspect operation instructions for a caller-pinned key, leaving unrelated
/// lookup hints unconsumed. Discovery and materialization share one allowance.
/// Like `inspect_verification_key_info`, this original-document metadata API
/// rejects external KEM targets; it never reports a permitted external mechanism
/// as absent. Use core verification with a decapsulation key for those targets.
///
/// # Errors
/// Returns an error when discovery or required metadata processing fails policy,
/// structure, identity, or resource checks. No reachable mechanism yields `None`.
pub fn inspect_pinned_verification_key_info(
    node: Node<'_, '_>,
    resolver: UriReferenceResolver<'_>,
    policy: &crate::policy::VerificationPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<Option<SignatureKeyInfoMetadata>, DsigError> {
    policy.validate()?;
    let resolver = resolver.with_external_resource_limits(
        policy.resources.max_external_resource_bytes,
        policy.resources.max_external_resource_total_bytes,
    );
    let execution = TransformExecutionBudget::from_resources(&policy.resources);
    if !has_encapsulation_with_budget(
        node,
        &resolver,
        &policy.resources,
        &execution,
        Some((policy, xml_backend)),
    )? {
        return Ok(None);
    }
    let mut xpath_parse = XPathSignatureParseBudget::for_execution(
        &policy.resources,
        policy.xml,
        policy.transforms.xslt_stylesheet_semantics,
        &execution,
    );
    inspect_signature_key_info_with_budgets(
        node,
        &resolver,
        policy,
        provider,
        &mut RetrievalMaterializationBudgets {
            key_info_parse: &RefCell::new(super::parse::KeyInfoParseUsage::new(&policy.resources)),
            xpath_parse: &mut xpath_parse,
            execution: &execution,
            resources: &policy.resources,
            certificate_signature_algorithms: policy.certificate_signature_algorithms(),
            xml_backend,
        },
        false,
        true,
    )
    .map(Some)
}

fn materialize_key_info_references_for_policy<P: KeyInfoReferencePolicy>(
    key_info: &mut KeyInfo,
    resolver: UriReferenceResolver<'_>,
    policy: &P,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<(), DsigError> {
    let resolver = resolver.with_external_resource_limits(
        policy.resources().max_external_resource_bytes,
        policy.resources().max_external_resource_total_bytes,
    );
    let execution_budget = TransformExecutionBudget::from_resources(policy.resources());
    let mut xpath_parse_budget = XPathSignatureParseBudget::for_execution(
        policy.resources(),
        *policy.xml(),
        policy.xslt_semantics(),
        &execution_budget,
    );
    let mut budgets = RetrievalMaterializationBudgets {
        key_info_parse: &RefCell::new(super::parse::KeyInfoParseUsage::new(policy.resources())),
        xpath_parse: &mut xpath_parse_budget,
        execution: &execution_budget,
        resources: policy.resources(),
        certificate_signature_algorithms: policy.certificate_signature_algorithms(),
        xml_backend,
    };
    let mut materialization = KeyInfoMaterializationState::default();
    // Candidate-local retrieval failures remain deferred: this metadata-only
    // entry point cannot know whether a later key-selection stage needs them.
    materialize_key_info_references_with_budgets(
        key_info,
        None,
        &resolver,
        policy,
        provider,
        &mut budgets,
        &mut materialization,
    )?;
    Ok(())
}

/// Resolve and recursively expand policy-allowed `KeyInfoReference` sources
/// while preparing caller-supplied key material for signing.
///
/// The recursive reference traversal shares the verifier's candidate-work,
/// depth, cycle, target, XML parsing, and external-resource bounds. Retrieval
/// methods nested in an external referenced document are materialized while
/// that document's URI context is active; retrieval methods in the caller's
/// document remain the responsibility of the complete signing pipeline.
/// candidate failures are deferred so an earlier usable key source can still
/// be selected; the complete signing pipeline reports the retained failure if
/// no source resolves to a key. URI classes remain controlled by the signing
/// policy's `uris` field; external
/// bytes must be attached to `resolver` explicitly by the caller. The resolver
/// is consumed so this operation can bind a fresh aggregate external-resource
/// budget to the supplied policy. `xml_backend` is used for every recursively
/// referenced XML document, preserving the caller's parser semantics.
///
/// # Errors
/// Returns an error for invalid policy, denied references, missing or malformed
/// targets, cycles, or exhausted reference and materialization budgets.
pub fn materialize_signing_key_info_references(
    key_info: &mut KeyInfo,
    resolver: UriReferenceResolver<'_>,
    policy: &crate::policy::SigningPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<(), DsigError> {
    policy.validate()?;
    materialize_key_info_references_for_policy(key_info, resolver, policy, provider, xml_backend)
}

/// Resolve and recursively expand policy-allowed `KeyInfoReference` sources
/// before verification key selection.
///
/// In addition to URI and resource policy, this entry point enforces the
/// verification policy's `KeySourceKind::KeyInfoReference` trust gate. Retrieval
/// methods nested in an external referenced document are materialized in that
/// document's URI context; retrieval methods in the caller's document remain
/// the responsibility of the complete verification pipeline. Candidate-local
/// retrieval failures remain deferred so usable sibling sources survive; the
/// complete pipeline reports one only when key selection has no fallback.
/// External bytes must be attached to `resolver` explicitly by the caller. The resolver is
/// consumed so this operation can bind a fresh aggregate external-resource
/// budget to the supplied policy. `xml_backend` is used for every recursively
/// referenced XML document, preserving the caller's parser semantics.
///
/// # Errors
/// Returns an error for invalid policy, disabled reference sources or URI classes,
/// missing or malformed targets, cycles, or exhausted materialization budgets.
pub fn materialize_verification_key_info_references(
    key_info: &mut KeyInfo,
    resolver: UriReferenceResolver<'_>,
    policy: &crate::policy::VerificationPolicy,
    provider: &dyn crate::provider::CryptoProvider,
    xml_backend: crate::XmlBackend,
) -> Result<(), DsigError> {
    policy.validate()?;
    materialize_key_info_references_for_policy(key_info, resolver, policy, provider, xml_backend)
}

struct RetrievalHint {
    uri: String,
    resource_type: Option<String>,
    transforms: RetrievalMethodTransforms,
}

struct RetrievalUsage<'a> {
    total_binary_len: &'a mut usize,
    candidate_work: &'a mut usize,
    outcome: &'a mut RetrievalMaterialization,
}

fn materialize_raw_certificate<P: KeyInfoReferencePolicy>(
    hint: RetrievalHint,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    usage: &mut RetrievalUsage<'_>,
) -> Result<super::parse::KeyInfoSource, DsigError> {
    let RetrievalHint {
        uri: resolved_uri,
        resource_type,
        transforms,
    } = hint;
    let allowed_uri_types = context.policy.retrieval_method_uris();
    let budgets = &mut *context.budgets;
    let candidate_work = &mut *usage.candidate_work;
    let total_binary_len = &mut *usage.total_binary_len;
    let outcome = &mut *usage.outcome;
    if transforms != RetrievalMethodTransforms::None
        || classify_uri(&resolved_uri) != UriClass::External
    {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "raw X509 RetrievalMethod requires an untransformed external URI",
        });
    }
    if !allowed_uri_types.allows_read(&resolved_uri, resolver.plain_path_reading()) {
        return Err(crate::policy::PolicyViolation::Uri {
            operation: "verification",
            reason: "retrieval method URI class is not permitted",
        }
        .into());
    }
    let certificate = resolver
        .key_material_resource(&resolved_uri)
        .map_err(|error| {
            SignatureVerificationPipelineError::from(ReferenceProcessingError::Transform(error))
        })?;
    let Some(certificate) = certificate else {
        outcome.deferred_error.get_or_insert_with(|| {
            SignatureVerificationPipelineError::Reference(ReferenceProcessingError::Transform(
                super::TransformError::UnsupportedUri(resolved_uri.clone()),
            ))
        });
        outcome.unavailable.push(UnavailableKeyResource {
            kind: super::ExternalResourceKind::RetrievalMethod,
            // Listed under the key the lookup above used.
            key: super::uri::resource_key(&resolved_uri).to_owned(),
            origin: None,
            direct: true,
        });
        return Ok(super::parse::KeyInfoSource::RetrievalMethod {
            uri: resolved_uri,
            resource_type,
            transforms,
        });
    };
    *candidate_work = candidate_work.saturating_add(1);
    budgets.resources.validate_key_candidates(*candidate_work)?;
    if certificate.len() > MAX_X509_DECODED_BINARY_LEN {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "raw X509 RetrievalMethod certificate exceeds maximum allowed length",
        });
    }
    add_retrieval_binary_usage(total_binary_len, certificate.len())?;
    let parsed = match super::parse::parse_x509_certificate_in(
        certificate,
        &budgets.key_info_parse.borrow().certificates,
    ) {
        Ok(parsed) => parsed,
        Err(error) => {
            let error = map_key_info_parse_error(error);
            if matches!(error, SignatureVerificationPipelineError::Policy(_)) {
                return Err(error);
            }
            outcome.deferred_error.get_or_insert(error);
            return Ok(super::parse::KeyInfoSource::RetrievalMethod {
                uri: resolved_uri,
                resource_type,
                transforms,
            });
        }
    };
    Ok(super::parse::KeyInfoSource::X509Data(
        super::parse::X509DataInfo {
            certificates: vec![certificate.to_vec()],
            parsed_certificates: vec![parsed],
            certificate_chain: vec![0],
            ..super::parse::X509DataInfo::default()
        },
    ))
}

/// The materialized source and, when read, the selected `X509Data` element.
fn materialize_x509_data<P: KeyInfoReferencePolicy>(
    hint: RetrievalHint,
    resolver: &UriReferenceResolver<'_>,
    context: &mut KeyInfoReferenceMaterializationContext<'_, '_, P>,
    usage: &mut RetrievalUsage<'_>,
) -> Result<(super::parse::KeyInfoSource, Option<NodeId>), DsigError> {
    let RetrievalHint {
        uri: resolved_uri,
        resource_type,
        transforms,
    } = hint;
    let policy = context.policy;
    let provider = context.provider;
    let allowed_uri_types = policy.retrieval_method_uris();
    let allowed_transforms = policy.allowed_transforms();
    let budgets = &mut *context.budgets;
    let candidate_work = &mut *usage.candidate_work;
    let total_binary_len = &mut *usage.total_binary_len;
    let outcome = &mut *usage.outcome;
    if !allowed_uri_types.allows_read(&resolved_uri, resolver.plain_path_reading()) {
        return Err(crate::policy::PolicyViolation::Uri {
            operation: "verification",
            reason: "retrieval method URI class is not permitted",
        }
        .into());
    }
    let target = resolver
        .node_for_same_document_reference(&resolved_uri)
        .map_err(ReferenceProcessingError::Transform)?;
    resolver.admit_key_reference(&resolved_uri, target)?;
    let Some(target) = target else {
        outcome.deferred_error.get_or_insert(
            SignatureVerificationPipelineError::InvalidStructure {
                reason: "X509Data RetrievalMethod target is missing or ambiguous",
            },
        );
        return Ok((
            super::parse::KeyInfoSource::RetrievalMethod {
                uri: resolved_uri,
                resource_type,
                transforms,
            },
            None,
        ));
    };
    let node = match transforms {
        RetrievalMethodTransforms::None if target.has_tag_name((XMLDSIG_NS, "X509Data")) => target,
        RetrievalMethodTransforms::None => {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "untransformed X509Data RetrievalMethod must target X509Data directly",
            });
        }
        RetrievalMethodTransforms::X509DataNodeSetFilter {
            expression,
            namespaces,
        } => {
            enforce_transform_allowed(allowed_transforms, XPATH_TRANSFORM_URI)?;
            budgets
                .xpath_parse
                .validate_expression(&expression)
                .map_err(ReferenceProcessingError::Transform)?;
            budgets
                .xpath_parse
                .validate_namespaces(&namespaces)
                .map_err(ReferenceProcessingError::Transform)?;
            select_retrieved_x509_data_root(target, budgets.execution)?
        }
        RetrievalMethodTransforms::Unsupported => {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "X509Data RetrievalMethod contains unsupported transforms",
            });
        }
    };
    super::parse::validate_x509_digest_policy(node, policy.xml().empty_x509_values, &|algorithm| {
        policy.check_digest_algorithm(algorithm)
    })
    .map_err(map_key_info_parse_error)?;
    let data = parse_x509_data_in_session(
        node,
        (total_binary_len, candidate_work),
        provider,
        budgets.resources,
        budgets.certificate_signature_algorithms,
        &budgets.key_info_parse.borrow().certificates,
        *policy.xml(),
    )
    .map_err(map_key_info_parse_error)?;
    Ok((super::parse::KeyInfoSource::X509Data(data), Some(node.id())))
}

fn materialize_retrieval_methods_with_budgets<P: KeyInfoReferencePolicy>(
    key_info: &mut KeyInfo,
    mut origins: Option<&mut Vec<SourceOrigin>>,
    resolver: &UriReferenceResolver<'_>,
    policy: &P,
    provider: &dyn crate::provider::CryptoProvider,
    budgets: &mut RetrievalMaterializationBudgets<'_>,
    candidate_work: &mut usize,
) -> Result<RetrievalMaterialization, SignatureVerificationPipelineError> {
    let retrieval_count = key_info
        .sources
        .iter()
        .filter(|source| matches!(source, super::parse::KeyInfoSource::RetrievalMethod { .. }))
        .count();
    if retrieval_count > MAX_RETRIEVAL_METHOD_COUNT {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "KeyInfo contains too many RetrievalMethod elements",
        });
    }

    let mut total_binary_len = existing_x509_binary_len(key_info)?;
    let mut seen = Set::default();
    let mut materialized = Vec::with_capacity(key_info.sources.len());
    // Origins, when tracked, stay index for index with the sources.
    let mut pending = origins
        .as_deref_mut()
        .map(|origins| core::mem::take(origins).into_iter());
    let mut materialized_origins = Vec::new();
    let mut outcome = RetrievalMaterialization::default();
    for source in core::mem::take(&mut key_info.sources) {
        let origin = pending.as_mut().and_then(Iterator::next);
        let super::parse::KeyInfoSource::RetrievalMethod {
            uri: resolved_uri,
            resource_type,
            transforms,
        } = source
        else {
            materialized.push(source);
            materialized_origins.extend(origin);
            continue;
        };
        if !retrieval_followed(policy, resource_type.as_deref())? {
            continue;
        }

        let identity = (
            resolved_uri.clone(),
            resource_type.clone(),
            transforms.clone(),
        );
        if !seen.insert(identity) {
            continue;
        }

        let hint = RetrievalHint {
            uri: resolved_uri,
            resource_type,
            transforms,
        };
        let mut context = KeyInfoReferenceMaterializationContext {
            policy,
            provider,
            budgets,
        };
        let unavailable_before = outcome.unavailable.len();
        let mut usage = RetrievalUsage {
            total_binary_len: &mut total_binary_len,
            candidate_work,
            outcome: &mut outcome,
        };
        let (source, element) = if hint.resource_type.as_deref()
            == Some("http://www.w3.org/2000/09/xmldsig#rawX509Certificate")
        {
            (
                materialize_raw_certificate(hint, resolver, &mut context, &mut usage)?,
                None,
            )
        } else if hint.resource_type.as_deref()
            == Some("http://www.w3.org/2000/09/xmldsig#X509Data")
        {
            materialize_x509_data(hint, resolver, &mut context, &mut usage)?
        } else {
            (
                super::parse::KeyInfoSource::RetrievalMethod {
                    uri: hint.uri,
                    resource_type: hint.resource_type,
                    transforms: hint.transforms,
                },
                None,
            )
        };
        // A certificate this read could not have is attributed to its
        // RetrievalMethod, as the material it yields would be.
        outcome.attribute(unavailable_before, origin);
        // A selected X509Data element of this document is the source; a raw
        // external certificate is attributed to its RetrievalMethod.
        materialized_origins.extend(origin.map(|origin| match (&source, element) {
            (_, Some(element)) => SourceOrigin::Element(element),
            (super::parse::KeyInfoSource::RetrievalMethod { .. }, None) => origin,
            (_, None) => origin.retrieved(),
        }));
        materialized.push(source);
    }
    key_info.sources = materialized;
    if let Some(origins) = origins {
        debug_assert_eq!(materialized_origins.len(), key_info.sources.len());
        *origins = materialized_origins;
    }
    Ok(outcome)
}

fn select_retrieved_x509_data_root<'a, 'input>(
    target: Node<'a, 'input>,
    execution_budget: &TransformExecutionBudget,
) -> Result<Node<'a, 'input>, SignatureVerificationPipelineError> {
    // XMLDSig XPath filtering evaluates the predicate for every node in the
    // dereferenced node-set, including attribute and namespace nodes. The
    // element-only scan below selects X509Data but must not undercount that
    // XPath context cardinality.
    let context_nodes = NodeSet::ensure_subtree_materialization_fits_with_budget(
        target,
        false,
        execution_budget.node_set_materialization(),
    )
    .map_err(ReferenceProcessingError::Transform)?;
    execution_budget
        .validate_xpath_context_evaluations(context_nodes)
        .map_err(ReferenceProcessingError::Transform)?;
    execution_budget
        .charge_xpath_work(context_nodes)
        .map_err(ReferenceProcessingError::Transform)?;
    execution_budget
        .charge_node_filter_work(context_nodes)
        .map_err(ReferenceProcessingError::Transform)?;
    let mut root = None;
    for candidate in target.descendants() {
        if !candidate.is_element()
            || candidate.tag_name().namespace() != Some(XMLDSIG_NS)
            || candidate.tag_name().name() != "X509Data"
        {
            continue;
        }
        if root.replace(candidate).is_some() {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "X509Data RetrievalMethod selected multiple X509Data elements",
            });
        }
    }
    root.ok_or(SignatureVerificationPipelineError::InvalidStructure {
        reason: "X509Data RetrievalMethod selected no X509Data element",
    })
}

#[cfg(test)]
fn materialize_retrieval_methods(
    key_info: &mut KeyInfo,
    resolver: &UriReferenceResolver<'_>,
    allowed_uri_types: UriTypeSet,
    allowed_transforms: Option<&BTreeSet<String>>,
    provider: &dyn crate::provider::CryptoProvider,
) -> Result<RetrievalMaterialization, SignatureVerificationPipelineError> {
    let mut xpath_parse_budget = XPathSignatureParseBudget::default();
    let execution_budget = TransformExecutionBudget::default();
    let resources = crate::policy::ResourcePolicy::default();
    let mut budgets = RetrievalMaterializationBudgets {
        key_info_parse: &RefCell::new(super::parse::KeyInfoParseUsage::new(&resources)),
        xpath_parse: &mut xpath_parse_budget,
        execution: &execution_budget,
        resources: &resources,
        certificate_signature_algorithms: None,
        xml_backend: crate::XmlBackend::default(),
    };
    let mut candidate_work = key_info.embedded_candidate_count();
    let mut policy = crate::policy::VerificationPolicy::default();
    policy.uris.retrieval_methods = allowed_uri_types;
    policy.transforms.allowed_algorithms = allowed_transforms.cloned();
    materialize_retrieval_methods_with_budgets(
        key_info,
        None,
        resolver,
        &policy,
        provider,
        &mut budgets,
        &mut candidate_work,
    )
}

fn existing_x509_binary_len(
    key_info: &KeyInfo,
) -> Result<usize, SignatureVerificationPipelineError> {
    let mut total = 0usize;
    for source in &key_info.sources {
        if let super::parse::KeyInfoSource::X509Data(info) = source {
            for len in info
                .certificates
                .iter()
                .chain(&info.skis)
                .chain(&info.crls)
                .map(Vec::len)
                .chain(info.digests.iter().map(|(_, digest)| digest.len()))
            {
                add_retrieval_binary_usage(&mut total, len)?;
            }
        }
    }
    Ok(total)
}

fn add_retrieval_binary_usage(
    total: &mut usize,
    delta: usize,
) -> Result<(), SignatureVerificationPipelineError> {
    *total =
        total
            .checked_add(delta)
            .ok_or(SignatureVerificationPipelineError::InvalidStructure {
                reason: "RetrievalMethod X509Data binary length overflow",
            })?;
    if *total > MAX_X509_DATA_TOTAL_BINARY_LEN {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "RetrievalMethod X509Data exceeds maximum aggregate binary length",
        });
    }
    Ok(())
}

fn manifest_reference_failure_reason(
    error: ReferenceProcessingError,
    ref_index: usize,
) -> Result<FailureReason, ReferenceProcessingError> {
    // A spent ceiling says nothing about this Reference and would refuse every
    // later one too, so it ends the operation instead of becoming a finding.
    // A caller's step that fails, or gives other data than it declares, fails
    // the operation too, as for a SignedInfo Reference: the caller transform
    // contract has no invalid-Reference outcome.
    if error.exhausts_operation()
        || matches!(
            error,
            ReferenceProcessingError::SharedExecution(_)
                | ReferenceProcessingError::Provider(crate::provider::ProviderError::Resource(_))
                | ReferenceProcessingError::Transform(
                    TransformError::Caller(_) | TransformError::CallerShape { .. }
                )
        )
    {
        return Err(error);
    }
    // Same Unavailable outcome as a SignedInfo Reference without caller bytes.
    if matches!(
        error,
        ReferenceProcessingError::UriDereference(TransformError::ExternalResourceUnavailable(_))
            | ReferenceProcessingError::Transform(TransformError::ExternalResourceUnavailable(_))
    ) {
        return Ok(FailureReason::ReferenceUnavailable { ref_index });
    }
    Ok(match error.into_policy_violation() {
        Ok(_) => FailureReason::ReferencePolicyViolation { ref_index },
        Err(_) => FailureReason::ReferenceProcessingFailure { ref_index },
    })
}

struct CompiledManifestReference {
    index: usize,
    reference: Reference,
    reference_node_id: NodeId,
}

struct CompiledManifestInvalid {
    result: ReferenceResult,
}

enum ScheduledManifestReference {
    Parsed {
        node: OperationNodeId,
        reference: CompiledManifestReference,
    },
    Invalid {
        node: OperationNodeId,
        invalid: CompiledManifestInvalid,
    },
}

impl ScheduledManifestReference {
    fn index(&self) -> usize {
        match self {
            Self::Parsed { reference, .. } => reference.index,
            Self::Invalid { invalid, .. } => invalid.result.reference_index,
        }
    }
}

struct ManifestVerification<'context, 'inputs, C> {
    context: &'context VerifyContext<'inputs>,
    capture: &'context C,
}

fn schedule_manifest_references(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    resolver: &UriReferenceResolver<'_>,
    parsed: ParsedManifestReferences,
    discovery: OperationNodeId,
) -> Result<Vec<ScheduledManifestReference>, DsigError> {
    operation.extend();
    let mut scheduled = Vec::with_capacity(parsed.references.len() + parsed.invalid_results.len());
    for item in parsed.references {
        let resource = operation.budgets().resource_identity_for_reference(
            &item.reference,
            item.index,
            resolver,
            view,
            resolver.node_for_node_id(item.reference_node_id),
        );
        let node = operation.add_node(
            OperationNodeKind::Digest { index: item.index },
            OperationStage::AuthenticatedDependency,
            Some(resource.clone()),
        );
        operation
            .add_dependency(node, discovery)
            .map_err(map_verification_plan_error)?;
        scheduled.push(ScheduledManifestReference::Parsed {
            node,
            reference: item,
        });
    }
    for item in parsed.invalid_results {
        let node = operation.add_node(
            OperationNodeKind::Digest {
                index: item.result.reference_index,
            },
            OperationStage::AuthenticatedDependency,
            None,
        );
        operation
            .add_dependency(node, discovery)
            .map_err(map_verification_plan_error)?;
        scheduled.push(ScheduledManifestReference::Invalid {
            node,
            invalid: item,
        });
    }
    scheduled.sort_by_key(ScheduledManifestReference::index);
    operation.compile().map_err(map_verification_plan_error)?;
    Ok(scheduled)
}

fn evaluate_manifest_reference<C: VerificationCapture>(
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    compiled: &CompiledManifestReference,
    execution: &ReferenceExecutionContext<'_, C>,
    resolver: &UriReferenceResolver<'_>,
    signature_node: Node<'_, '_>,
    ctx: &VerifyContext<'_>,
) -> Result<ReferenceResult, SignatureVerificationPipelineError> {
    use crate::policy::{PolicyDecision, PolicyViolation, UriRole};
    let (reference, index) = (&compiled.reference, compiled.index);
    let reference_node = resolver.node_for_node_id(compiled.reference_node_id);
    let refused = |violation: Option<PolicyViolation>| {
        if let Some(violation) = violation {
            operation.record_policy(PolicyDecision::Rejected(violation));
        }
        Ok(manifest_reference_invalid_result(
            reference,
            index,
            FailureReason::ReferencePolicyViolation { ref_index: index },
        ))
    };
    if super::transforms::validate_relationship_chain(
        &reference.transforms,
        ctx.policy.transforms.opc_relationship_edition,
    )
    .is_err()
    {
        return refused(None);
    }
    if let Err(violation) = ctx
        .policy
        .resources
        .validate_transform_count(reference.transforms.len())
    {
        return refused(Some(violation));
    }
    if let Err(violation) = ctx.policy.check_digest_algorithm(reference.digest_method) {
        return refused(Some(violation));
    }
    match enforce_reference_policies(
        core::slice::from_ref(reference),
        ctx.policy.uris.references,
        ctx.allowed_transform_uris(),
    ) {
        Ok(()) => {
            record_reference_decisions(
                operation,
                reference,
                UriRole::ManifestReference,
                super::transforms::names_caller_nodes(signature_node),
            );
            match process_reference_with_options(
                reference,
                resolver,
                signature_node,
                ReferenceSet::Manifest,
                index,
                reference_node,
                execution,
            ) {
                Ok(result) => Ok(result),
                Err(error) => {
                    if let Some(violation) = error.reference_policy_violation() {
                        operation.record_policy(PolicyDecision::Rejected(violation.clone()));
                    }
                    Ok(manifest_reference_invalid_result(
                        reference,
                        index,
                        manifest_reference_failure_reason(error, index)?,
                    ))
                }
            }
        }
        Err(SignatureVerificationPipelineError::Policy(violation)) => refused(Some(violation)),
        Err(_) => Ok(manifest_reference_invalid_result(
            reference,
            index,
            FailureReason::ReferenceProcessingFailure { ref_index: index },
        )),
    }
}

fn execute_manifest_reference<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    scheduled_reference: ScheduledManifestReference,
) -> Result<(OperationNodeId, ReferenceResult), DsigError> {
    let ctx = verification.context;
    let capture = verification.capture;
    match scheduled_reference {
        ScheduledManifestReference::Invalid { node, invalid } => {
            let result = operation.run(node, || {
                Ok::<_, SignatureVerificationPipelineError>(invalid.result)
            })?;
            Ok((node, result))
        }
        ScheduledManifestReference::Parsed {
            node,
            reference: compiled,
        } => {
            let observed = operation.budgets().resource_identity_for_reference(
                &compiled.reference,
                compiled.index,
                resolver,
                view,
                resolver.node_for_node_id(compiled.reference_node_id),
            );
            let result = operation.run_with_resource(node, &observed, || {
                let reference = &compiled.reference;
                let budgets = operation.budgets();
                let execution = ReferenceExecutionContext {
                    store_pre_digest: ctx.store_pre_digest.manifest_references(),
                    transform_options: ctx.transform_options(),
                    transform_budget: &budgets.transforms,
                    canonicalized_data_budget: &budgets.canonicalized,
                    provider: ctx.provider,
                    capture,
                };
                let mut result = evaluate_manifest_reference(
                    operation,
                    &compiled,
                    &execution,
                    resolver,
                    signature_node,
                    ctx,
                )?;
                bind_reference_evidence(
                    &mut result,
                    reference,
                    view,
                    resolver.node_for_node_id(compiled.reference_node_id),
                    &observed,
                );
                bind_external_evidence(&mut result, reference, &observed, budgets, resolver);
                if result.status == DsigStatus::Valid
                    && reference
                        .transforms
                        .iter()
                        .all(transform_preserves_manifest_structure)
                    && let Some(uri) = reference.uri.as_deref()
                    && let Ok(Some(target)) = resolver.node_id_for_same_document_reference(uri)
                {
                    operation.authenticate(view.node_identity_by_id(target));
                }
                Ok::<_, SignatureVerificationPipelineError>(result)
            })?;
            Ok((node, result))
        }
    }
}

fn process_authenticated_manifest_references<C: VerificationCapture>(
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    signature_node: Node<'_, '_>,
    resolver: &UriReferenceResolver<'_>,
    verification: &ManifestVerification<'_, '_, C>,
    mut remaining_reference_capacity: usize,
    // The accepted crypto node and the SignedInfo digests that authenticate
    // the first Manifest frontier.
    core_validation: &[OperationNodeId],
) -> Result<(Vec<ReferenceResult>, Vec<OperationNodeId>), SignatureVerificationPipelineError> {
    let ctx = verification.context;
    let mut processed_manifests = Set::default();
    let mut next_reference_index = 0usize;
    let mut frontier_index = 0usize;
    let mut completed_digests = Vec::new();
    let mut results = Vec::new();
    loop {
        operation.extend();
        let discovery = operation.add_node(
            OperationNodeKind::Manifest {
                index: frontier_index,
            },
            OperationStage::AuthenticatedDependency,
            None,
        );
        for digest in core_validation.iter().chain(&completed_digests) {
            operation
                .add_dependency(discovery, *digest)
                .map_err(map_verification_plan_error)?;
        }
        operation.compile().map_err(map_verification_plan_error)?;
        let parsed = operation.run(discovery, || {
            let mut xpath_parse = operation.budgets().xpath_parse.borrow_mut();
            let mut state = ManifestDiscoveryState {
                processed: &mut processed_manifests,
                remaining_capacity: &mut remaining_reference_capacity,
                next_reference_index: &mut next_reference_index,
                xpath_parse: &mut xpath_parse,
            };
            parse_manifest_references(
                signature_node,
                operation,
                view,
                &mut state,
                ctx.allowed_transform_uris(),
            )
        })?;
        let discovered = parsed.references.len() + parsed.invalid_results.len();
        if discovered == 0 {
            break;
        }

        let scheduled = schedule_manifest_references(operation, view, resolver, parsed, discovery)?;

        for scheduled_reference in scheduled {
            let (node, result) = execute_manifest_reference(
                operation,
                view,
                signature_node,
                resolver,
                verification,
                scheduled_reference,
            )?;
            let accepted = result.status == DsigStatus::Valid;
            operation.set_outcome(
                node,
                accepted,
                if accepted {
                    OperationDecisionReason::ReferenceDigestVerified
                } else {
                    OperationDecisionReason::ReferenceDigestRejected
                },
            );
            completed_digests.push(node);
            results.push(result);
        }
        frontier_index += 1;
    }
    results.sort_by_key(|result| result.reference_index);
    Ok((results, completed_digests))
}

fn manifest_reference_invalid_result(
    reference: &Reference,
    index: usize,
    reason: FailureReason,
) -> ReferenceResult {
    reference_failure_result(
        reference,
        ReferenceSet::Manifest,
        index,
        DsigStatus::Invalid(reason),
    )
}

/// Why a Manifest Reference with transform `uri` this build cannot run fails:
/// a policy refusal, recorded in the operation's audit, when the allowlist
/// excludes it, and a processing failure otherwise.
fn unsupported_manifest_transform_reason(
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    allowed_transforms: crate::policy::TransformAdmission<'_>,
    uri: &str,
    ref_index: usize,
) -> FailureReason {
    if allowed_transforms.admits(uri) {
        return FailureReason::ReferenceProcessingFailure { ref_index };
    }
    // The refusal enforce_transform_allowed reports. This build does not
    // recognize the transform, so its Algorithm is document text, not a
    // public identifier, and stays out of the audit.
    operation.record_policy(crate::policy::PolicyDecision::Rejected(
        crate::policy::PolicyViolation::Algorithm {
            operation: "verification transform",
            algorithm: crate::policy::UNRECOGNIZED_ALGORITHM.into(),
        },
    ));
    FailureReason::ReferencePolicyViolation { ref_index }
}

fn parse_manifest_references(
    signature_node: Node<'_, '_>,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
    state: &mut ManifestDiscoveryState<'_>,
    allowed_transforms: crate::policy::TransformAdmission<'_>,
) -> Result<ParsedManifestReferences, SignatureVerificationPipelineError> {
    let mut references = Vec::new();
    let mut invalid = Vec::new();
    // XMLDSig 1.1 §5.1 binds a Manifest through references, independently of
    // physical Signature/Object ancestry. Use only this operation's existing
    // authentication state; another Signature's successes cannot admit it.
    // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Manifest
    let document = signature_node.document();
    let scan = &operation.budgets().transforms;
    for manifest_node in document.descendants() {
        scan.charge_node_filter_work(1)
            .map_err(ReferenceProcessingError::Transform)?;
        if !manifest_node.has_tag_name((XMLDSIG_NS, "Manifest"))
            || state.processed.contains(&manifest_node.id())
        {
            continue;
        }
        // Leave unauthenticated Manifests unmarked so a verified outer
        // Manifest can make them eligible on the next discovery pass.
        if !manifest_is_authenticated(manifest_node, operation, view)? {
            continue;
        }
        if !state.processed.insert(manifest_node.id()) {
            continue;
        }
        let mut manifest_children = Vec::new();
        for child in manifest_node.children() {
            if child.is_text()
                && child.text().is_some_and(|text| {
                    text.chars().any(|c| !matches!(c, ' ' | '\t' | '\n' | '\r'))
                })
            {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "Manifest contains non-whitespace mixed content",
                });
            }
            if child.is_element() {
                manifest_children.push(child);
            }
        }
        if manifest_children.is_empty() {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "Manifest must contain at least one ds:Reference element child",
            });
        }
        for child in manifest_children {
            if child.tag_name().namespace() != Some(XMLDSIG_NS)
                || child.tag_name().name() != "Reference"
            {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "Manifest must contain only ds:Reference element children",
                });
            }
            if *state.remaining_capacity == 0 {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "signed Manifests exceed the per-signature Reference limit",
                });
            }
            *state.remaining_capacity -= 1;
            let reference_index = *state.next_reference_index;
            *state.next_reference_index += 1;
            match parse_reference_with_xpath_budget(child, state.xpath_parse) {
                Ok(reference) => references.push(CompiledManifestReference {
                    index: reference_index,
                    reference,
                    reference_node_id: child.id(),
                }),
                Err(ParseError::Transform(super::TransformError::UnsupportedTransform(uri))) => {
                    let digest_algorithm =
                        reference_digest_method(child).map_err(map_manifest_parse_error)?;
                    let reason = unsupported_manifest_transform_reason(
                        operation,
                        allowed_transforms,
                        &uri,
                        reference_index,
                    );
                    invalid.push(CompiledManifestInvalid {
                        result: ReferenceResult {
                            reference_identity: Some(view.node_identity(child)),
                            target_identity: None,
                            external_resource_fingerprint: None,
                            external_payload: None,
                            coverage: ReferenceCoverage::TransformedData,
                            reference_set: ReferenceSet::Manifest,
                            reference_index,
                            uri: child.attribute("URI").unwrap_or("<omitted>").to_owned(),
                            digest_algorithm,
                            status: DsigStatus::Invalid(reason),
                            pre_digest_data: None,
                        },
                    });
                }
                Err(error) => return Err(map_manifest_parse_error(error)),
            }
        }
    }
    Ok(ParsedManifestReferences {
        references,
        invalid_results: invalid,
    })
}

fn manifest_is_authenticated(
    manifest_node: Node<'_, '_>,
    operation: &OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
    view: DocumentView<'_>,
) -> Result<bool, DsigError> {
    for ancestor in manifest_node.ancestors() {
        operation
            .budgets()
            .transforms
            .charge_node_filter_work(1)
            .map_err(ReferenceProcessingError::Transform)?;
        if operation.is_authenticated(view.node_identity(ancestor)) {
            return Ok(true);
        }
    }
    Ok(false)
}

struct ParsedManifestReferences {
    references: Vec<CompiledManifestReference>,
    invalid_results: Vec<CompiledManifestInvalid>,
}

struct ManifestDiscoveryState<'a> {
    processed: &'a mut Set<NodeId>,
    remaining_capacity: &'a mut usize,
    next_reference_index: &'a mut usize,
    xpath_parse: &'a mut XPathSignatureParseBudget,
}

fn transform_preserves_manifest_structure(transform: &Transform) -> bool {
    match transform {
        Transform::C14n(_) => true,
        // Both eligible ID targets are descendants of the owning Signature.
        // Enveloped subtraction therefore removes their intersection with that
        // Signature subtree, even though the Signature node itself is not in the
        // dereferenced node set.
        Transform::Enveloped
        | Transform::XpathExcludeAllSignatures
        | Transform::XPath(_)
        | Transform::XPathFilter2(_)
        | Transform::Base64Decode
        | Transform::Relationship(_)
        // The core cannot see what a caller's transform keeps.
        | Transform::Caller(_) => false,
        #[cfg(feature = "xslt")]
        Transform::Xslt(_) => false,
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "single bounded authorization result avoids heap allocation"
)]
enum ResolvedVerifyingKey<'a> {
    /// Decapsulated by the operation.
    Established(super::HmacVerificationKey),
    /// Recovered by the caller from the operation's own encapsulation.
    EstablishedBy(&'a dyn VerifyingKey),
    Borrowed(&'a dyn VerifyingKey),
    Owned(super::ResolvedVerificationKey<'a>),
}

/// A KEM/HMAC key authenticates no sender: a verification that requires a
/// trusted key takes one only when policy lets the recipient key stand for it.
fn check_kem_signature_trust(
    policy: &crate::policy::VerificationPolicy,
) -> Result<(), crate::policy::PolicyViolation> {
    if policy.key_trust.mode != crate::policy::VerificationTrustMode::CryptographicOnly
        && policy.key_establishment.kem_signature_trust
            == crate::policy::KemSignatureTrust::RequireCryptographicOnly
    {
        return Err(crate::policy::PolicyViolation::KeyTrust {
            reason: "KEM/HMAC does not authenticate sender identity",
        });
    }
    Ok(())
}

impl ResolvedVerifyingKey<'_> {
    fn evidence(
        &self,
        policy: &crate::policy::VerificationPolicy,
    ) -> Result<super::KeyTrustEvidence, DsigError> {
        match self {
            Self::Established(_) | Self::EstablishedBy(_) => {
                check_kem_signature_trust(policy)?;
                Ok(super::KeyTrustEvidence::NotEstablished)
            }
            Self::Borrowed(_)
                if policy.key_trust.mode
                    == crate::policy::VerificationTrustMode::CryptographicOnly =>
            {
                Ok(super::KeyTrustEvidence::NotEstablished)
            }
            Self::Borrowed(_) => Ok(super::KeyTrustEvidence::CallerTrusted),
            Self::Owned(key) => key.authorize(policy),
        }
    }
    fn as_ref(&self) -> &dyn VerifyingKey {
        match self {
            Self::Established(key) => key,
            Self::EstablishedBy(key) | Self::Borrowed(key) => *key,
            Self::Owned(key) => key.as_ref(),
        }
    }
}

fn resolve_verifying_key<'k>(
    ctx: &VerifyContext<'k>,
    key: Option<&'k dyn VerifyingKey>,
    key_info: Option<&KeyInfo>,
    algorithm: SignatureAlgorithm,
    budget: &mut super::InspectedKeyCandidateBudget,
) -> Result<Option<ResolvedVerifyingKey<'k>>, SignatureVerificationPipelineError> {
    if let Some(key) = key {
        if !ctx
            .policy
            .key_sources
            .contains(crate::policy::KeySourceKind::PresetKey)
        {
            return Err(crate::policy::PolicyViolation::KeyTrust {
                reason: "pre-resolved verification keys are disabled",
            }
            .into());
        }
        require_verifying_key_candidate_capacity(&ctx.policy)?;
        budget.charge()?;
        return Ok(Some(ResolvedVerifyingKey::Borrowed(key)));
    }
    if let Some(resolver) = ctx.key_resolver {
        require_verifying_key_candidate_capacity(&ctx.policy)?;
        let resolved = resolver.resolve_for_verification_with_budget(
            key_info,
            algorithm,
            &ctx.policy,
            ctx.provider,
            budget,
        )?;
        if let Some(key) = &resolved {
            key.authorize(&ctx.policy)?;
        }
        return Ok(resolved.map(ResolvedVerifyingKey::Owned));
    }
    Ok(None)
}

fn require_verifying_key_candidate_capacity(
    policy: &crate::policy::VerificationPolicy,
) -> Result<(), SignatureVerificationPipelineError> {
    policy
        .resources
        .validate_key_candidates(1)
        .map_err(Into::into)
}

fn enforce_reference_policies(
    references: &[Reference],
    allowed_uri_types: UriTypeSet,
    allowed_transforms: crate::policy::TransformAdmission<'_>,
) -> Result<(), SignatureVerificationPipelineError> {
    for reference in references {
        let uri = reference
            .uri
            .as_deref()
            .ok_or(SignatureVerificationPipelineError::Reference(
                ReferenceProcessingError::MissingUri,
            ))?;
        if !allowed_uri_types.allows_written(uri) {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "verification",
                reason: "reference URI class is not permitted",
            }
            .into());
        }

        if !allowed_transforms.is_unrestricted() {
            for transform in &reference.transforms {
                let transform_uri = transform.algorithm_uri();
                enforce_transform_allowed(allowed_transforms, transform_uri)?;
            }

            // An external resource taken whole has an octet-stream data type
            // independent of whether the caller supplied it; a fragment of it
            // is a node set (XMLDSig 1.1 section 4.4.3.2). Every transform then
            // determines the next type, including implicit binary-to-node-set
            // adapters before XML-level transforms.
            if transform_chain_uses_implicit_c14n(
                super::uri::dereferences_to_octets(uri),
                &reference.transforms,
            ) {
                enforce_transform_allowed(allowed_transforms, DEFAULT_IMPLICIT_C14N_URI)?;
            }
        }
    }
    Ok(())
}

fn enforce_transform_allowed(
    allowed_transforms: crate::policy::TransformAdmission<'_>,
    algorithm: &str,
) -> Result<(), SignatureVerificationPipelineError> {
    if !allowed_transforms.admits(algorithm) {
        return Err(crate::policy::PolicyViolation::Algorithm {
            operation: "verification transform",
            algorithm: algorithm.to_owned(),
        }
        .into());
    }
    Ok(())
}

/// Query-funded form: the attacker-sized URI is copied into `work`'s storage.
fn enforce_current_transform_allowed<W: structured_asn1::memory::Work>(
    allowed_transforms: crate::policy::TransformAdmission<'_>,
    algorithm: &str,
    work: &W,
) -> Result<(), SignatureVerificationPipelineError> {
    use crate::xml::dom::storage::Storage as _;
    if !allowed_transforms.admits(algorithm) {
        return Err(
            match crate::xml::dom::storage::Accounted(work).formatted(format_args!("{algorithm}")) {
                Ok(algorithm) => DsigError::AccountedPolicyAlgorithm {
                    operation: "verification transform",
                    algorithm: algorithm.into_owned(),
                },
                Err(crate::xml::dom::ParseError::SharedExecution(cause)) => cause.into(),
                Err(cause) => cause.into(),
            },
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub(super) struct SignatureChildNodes<'a, 'input> {
    signed_info: Node<'a, 'input>,
    signature_value: Node<'a, 'input>,
    pub(super) key_info: Option<Node<'a, 'input>>,
}

pub(super) fn parse_signature_children<'a, 'input>(
    signature_node: Node<'a, 'input>,
) -> Result<SignatureChildNodes<'a, 'input>, SignatureVerificationPipelineError> {
    let mut signed_info_node: Option<Node<'_, '_>> = None;
    let mut signature_value_node: Option<Node<'_, '_>> = None;
    let mut key_info_node: Option<Node<'_, '_>> = None;
    let mut signed_info_index: Option<usize> = None;
    let mut signature_value_index: Option<usize> = None;
    let mut key_info_index: Option<usize> = None;
    let mut first_unexpected_dsig_index: Option<usize> = None;

    let mut element_index = 0usize;
    for child in signature_node.children() {
        if child.is_text() {
            if child
                .text()
                .is_some_and(|text| !is_xml_whitespace_only(text))
            {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "Signature must not contain non-whitespace mixed content",
                });
            }
            continue;
        }
        if !child.is_element() {
            continue;
        }

        element_index += 1;
        if child.tag_name().namespace() != Some(XMLDSIG_NS) {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "Signature must contain only XMLDSIG element children",
            });
        }
        match child.tag_name().name() {
            "SignedInfo" => {
                if signed_info_node.is_some() {
                    return Err(SignatureVerificationPipelineError::InvalidStructure {
                        reason: "SignedInfo must appear exactly once under Signature",
                    });
                }
                signed_info_node = Some(child);
                signed_info_index = Some(element_index);
            }
            "SignatureValue" => {
                if signature_value_node.is_some() {
                    return Err(SignatureVerificationPipelineError::InvalidStructure {
                        reason: "SignatureValue must appear exactly once under Signature",
                    });
                }
                signature_value_node = Some(child);
                signature_value_index = Some(element_index);
            }
            "KeyInfo" => {
                if key_info_node.is_some() {
                    return Err(SignatureVerificationPipelineError::InvalidStructure {
                        reason: "KeyInfo must appear at most once under Signature",
                    });
                }
                key_info_node = Some(child);
                key_info_index = Some(element_index);
            }
            "Object" => {
                // Valid Object elements are allowed only after SignedInfo, SignatureValue,
                // and optional KeyInfo; this is enforced via first_unexpected_dsig_index.
            }
            _ => {
                if first_unexpected_dsig_index.is_none() {
                    first_unexpected_dsig_index = Some(element_index);
                }
            }
        }
    }

    let signed_info_node =
        signed_info_node.ok_or(SignatureVerificationPipelineError::MissingElement {
            element: "SignedInfo",
        })?;
    let signature_value_node =
        signature_value_node.ok_or(SignatureVerificationPipelineError::MissingElement {
            element: "SignatureValue",
        })?;
    validate_signature_child_order(
        signed_info_index,
        signature_value_index,
        key_info_index,
        first_unexpected_dsig_index,
    )?;

    Ok(SignatureChildNodes {
        signed_info: signed_info_node,
        signature_value: signature_value_node,
        key_info: key_info_node,
    })
}

fn validate_signature_child_order(
    signed_info_index: Option<usize>,
    signature_value_index: Option<usize>,
    key_info_index: Option<usize>,
    first_unexpected_dsig_index: Option<usize>,
) -> Result<(), DsigError> {
    if signed_info_index != Some(1) {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "SignedInfo must be the first element child of Signature",
        });
    }
    if signature_value_index != Some(2) {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "SignatureValue must be the second element child of Signature",
        });
    }
    if let Some(index) = key_info_index
        && index != 3
    {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "KeyInfo must be the third element child of Signature when present",
        });
    }

    let allowed_prefix_end = key_info_index.unwrap_or(2);
    if let Some(unexpected_index) = first_unexpected_dsig_index {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: if unexpected_index > allowed_prefix_end {
                "After SignedInfo, SignatureValue, and optional KeyInfo, Signature may contain only Object elements"
            } else {
                "Signature may contain SignedInfo first, SignatureValue second, optional KeyInfo third, and Object elements thereafter"
            },
        });
    }

    Ok(())
}

fn decode_signature_value(
    signature_value_node: Node<'_, '_>,
    algorithm: SignatureAlgorithm,
    resources: &crate::policy::ResourcePolicy,
) -> Result<Vec<u8>, SignatureVerificationPipelineError> {
    if matches!(algorithm, SignatureAlgorithm::PostQuantum(_)) {
        let (maximum, raw_maximum) = signature_value_limits(algorithm, resources);
        // PQ signatures can be tens of kilobytes: borrow their XML text and
        // stream directly into the decoded allocation, without a second
        // full-size normalized Base64 buffer.
        let payload = super::whitespace::XmlBase64Payload::bounded(
            signature_value_node,
            raw_maximum,
            maximum,
        )
        .map_err(
            |reason| SignatureVerificationPipelineError::InvalidStructure {
                reason: match reason {
                    "unexpected nested element" => {
                        "SignatureValue must not contain element children"
                    }
                    "maximum allowed text length" => {
                        "SignatureValue exceeds maximum allowed text length"
                    }
                    "maximum allowed base64 length" => {
                        "SignatureValue exceeds maximum allowed length"
                    }
                    _ => "SignatureValue contains malformed Base64",
                },
            },
        )?;
        return payload.decode().map_err(|_| {
            SignatureVerificationPipelineError::InvalidStructure {
                reason: "SignatureValue contains malformed Base64",
            }
        });
    }
    for child in signature_value_node.children() {
        if child.is_element() {
            return Err(SignatureVerificationPipelineError::InvalidStructure {
                reason: "SignatureValue must not contain element children",
            });
        }
    }

    // Count bounded borrowed text first: comments may split a
    // signature into many tiny text nodes. Reserving per node would repeatedly
    // copy the accumulated payload; one exact reservation keeps this linear.
    let (maximum, raw_maximum) = signature_value_limits(algorithm, resources);
    let mut text_len = 0usize;
    let mut normalized_len = 0usize;
    for child in signature_value_node.children().filter(Node::is_text) {
        if let Some(text) = child.text() {
            if text.len() > raw_maximum - text_len {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "SignatureValue exceeds maximum allowed text length",
                });
            }
            text_len += text.len();
            for byte in text.bytes() {
                if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                    continue;
                }
                if normalized_len == maximum {
                    return Err(SignatureVerificationPipelineError::InvalidStructure {
                        reason: "SignatureValue exceeds maximum allowed length",
                    });
                }
                normalized_len += 1;
            }
        }
    }
    let located = |error| {
        let texts = signature_value_node
            .children()
            .filter(Node::is_text)
            .filter_map(Node::text)
            .map(str::as_bytes);
        SignatureVerificationPipelineError::SignatureValueBase64(
            super::whitespace::locate_in_xml_text(error, texts),
        )
    };
    let mut normalized = Vec::with_capacity(normalized_len);
    let mut raw_text_len = 0usize;
    for child in signature_value_node.children().filter(Node::is_text) {
        if let Some(text) = child.text() {
            push_normalized_signature_text(
                text,
                &mut raw_text_len,
                &mut normalized,
                algorithm,
                resources,
            )
            .map_err(|error| match error {
                SignatureVerificationPipelineError::SignatureValueBase64(error) => located(error),
                other => other,
            })?;
        }
    }

    structured_base64::STANDARD
        .decode(&normalized)
        .map_err(|error| match error {
            structured_base64::OwnedError::Codec(error) => located(error),
            structured_base64::OwnedError::Reserve(_) => {
                structured_asn1::memory::MemoryError::OutOfMemory.into()
            }
        })
}

fn push_normalized_signature_text(
    text: &str,
    raw_text_len: &mut usize,
    normalized: &mut Vec<u8>,
    algorithm: SignatureAlgorithm,
    resources: &crate::policy::ResourcePolicy,
) -> Result<(), SignatureVerificationPipelineError> {
    let (maximum, raw_maximum) = signature_value_limits(algorithm, resources);
    if text.len() > raw_maximum - *raw_text_len {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "SignatureValue exceeds maximum allowed text length",
        });
    }
    *raw_text_len += text.len();
    let additional = text
        .bytes()
        .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if additional > maximum - normalized.len() {
        return Err(SignatureVerificationPipelineError::InvalidStructure {
            reason: "SignatureValue exceeds maximum allowed length",
        });
    }

    normalize_xml_base64_bytes(text.as_bytes(), normalized, |_| true).map_err(|err| {
        SignatureVerificationPipelineError::SignatureValueBase64(
            structured_base64::Base64Error::InvalidByte(err.normalized_offset, err.invalid_byte),
        )
    })?;

    Ok(())
}

fn signature_value_limits(
    algorithm: SignatureAlgorithm,
    resources: &crate::policy::ResourcePolicy,
) -> (usize, usize) {
    // FIPS 205 table 2 includes signatures up to 49,856 octets. The old
    // RSA-oriented encoded-text ceiling is not their wire contract.
    // https://doi.org/10.6028/NIST.FIPS.205
    // XSD 1.0 section 3.2.16 fixes base64Binary whitespace to collapse:
    // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#base64Binary
    // Raw text is bounded by the operation's XML budget, not the wire width.
    let encoded = match algorithm {
        SignatureAlgorithm::PostQuantum(parameter) => parameter.signature_len().div_ceil(3) * 4,
        _ => MAX_SIGNATURE_VALUE_LEN,
    };
    (encoded, resources.max_xml_document_bytes)
}

/// Verify a method whose key the PEM block's SPKI carries for `modern::verify`.
#[cfg(feature = "rustcrypto")]
fn verify_modern_pem(
    algorithm: SignatureAlgorithm,
    public_key_pem: &str,
    signed_data: &[u8],
    signature_value: &[u8],
) -> Result<bool, SignatureVerificationPipelineError> {
    let pem = super::signature::PemBlock::decode(public_key_pem)
        .filter(|pem| pem.label == "PUBLIC KEY")
        .ok_or(SignatureVerificationError::InvalidKeyPem)?;
    Ok(super::modern::verify(
        algorithm,
        &pem.contents,
        signed_data,
        signature_value,
        &super::pkix::CertificateSession::standalone(),
    )?)
}

#[cfg(feature = "rustcrypto")]
fn verify_with_algorithm(
    algorithm: SignatureAlgorithm,
    public_key_pem: &str,
    signed_data: &[u8],
    signature_value: &[u8],
) -> Result<bool, SignatureVerificationPipelineError> {
    match algorithm {
        #[cfg(feature = "legacy-algorithms")]
        SignatureAlgorithm::RsaMd5 | SignatureAlgorithm::RsaRipemd160 => Ok(
            verify_rsa_signature_pem(algorithm, public_key_pem, signed_data, signature_value)?,
        ),
        #[cfg(feature = "legacy-algorithms")]
        SignatureAlgorithm::EcdsaRipemd160 => Ok(verify_ecdsa_signature_pem(
            algorithm,
            public_key_pem,
            signed_data,
            signature_value,
        )?),
        #[cfg(feature = "legacy-algorithms")]
        SignatureAlgorithm::HmacMd5 | SignatureAlgorithm::HmacRipemd160 => {
            Err(SignatureVerificationError::UnsupportedAlgorithm {
                uri: algorithm.uri().to_owned(),
            }
            .into())
        }
        SignatureAlgorithm::Ed25519
        | SignatureAlgorithm::Ed25519Ctx
        | SignatureAlgorithm::Ed25519Ph
        | SignatureAlgorithm::Ed448
        | SignatureAlgorithm::Ed448Ph
        | SignatureAlgorithm::PostQuantum(_) => {
            verify_modern_pem(algorithm, public_key_pem, signed_data, signature_value)
        }
        #[cfg(feature = "dstu4145")]
        SignatureAlgorithm::Dstu4145Gost34311 | SignatureAlgorithm::Dstu4145Dstu7564_256 => {
            verify_modern_pem(algorithm, public_key_pem, signed_data, signature_value)
        }
        SignatureAlgorithm::DsaSha1 | SignatureAlgorithm::DsaSha256 => {
            let pem = super::signature::PemBlock::decode(public_key_pem)
                .filter(|pem| pem.label == "PUBLIC KEY")
                .ok_or(SignatureVerificationError::InvalidKeyPem)?;
            Ok(verify_dsa_signature_spki(
                algorithm,
                &pem.contents,
                signed_data,
                signature_value,
            )?)
        }
        SignatureAlgorithm::HmacSha1
        | SignatureAlgorithm::HmacSha224
        | SignatureAlgorithm::HmacSha256
        | SignatureAlgorithm::HmacSha384
        | SignatureAlgorithm::HmacSha512 => Err(SignatureVerificationError::UnsupportedAlgorithm {
            uri: algorithm.uri().to_string(),
        }
        .into()),
        SignatureAlgorithm::RsaSha1
        | SignatureAlgorithm::RsaSha224
        | SignatureAlgorithm::RsaSha256
        | SignatureAlgorithm::RsaSha384
        | SignatureAlgorithm::RsaSha512
        | SignatureAlgorithm::RsaPssSha1
        | SignatureAlgorithm::RsaPssSha224
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512
        | SignatureAlgorithm::RsaPssSha3_224
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512
        | SignatureAlgorithm::RsaPss(_) => Ok(verify_rsa_signature_pem(
            algorithm,
            public_key_pem,
            signed_data,
            signature_value,
        )?),
        SignatureAlgorithm::EcdsaSha1
        | SignatureAlgorithm::EcdsaSha224
        | SignatureAlgorithm::EcdsaSha256
        | SignatureAlgorithm::EcdsaSha384
        | SignatureAlgorithm::EcdsaSha512
        | SignatureAlgorithm::EcdsaSha3_224
        | SignatureAlgorithm::EcdsaSha3_256
        | SignatureAlgorithm::EcdsaSha3_384
        | SignatureAlgorithm::EcdsaSha3_512 => {
            // Malformed ECDSA signature bytes are treated as a verification miss
            // (Ok(false)) instead of a pipeline error; only key/algorithm and
            // crypto-operation failures propagate as Err.
            match verify_ecdsa_signature_pem(
                algorithm,
                public_key_pem,
                signed_data,
                signature_value,
            ) {
                Ok(valid) => Ok(valid),
                Err(SignatureVerificationError::InvalidSignatureFormat) => Ok(false),
                Err(error) => Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests use trusted XML fixtures")]
mod tests;
