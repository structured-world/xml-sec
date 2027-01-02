//! The hashes that identify certificates in OCSP responses.

use structured_asn1::digest::{Digest, Resolution};
use structured_asn1::memory::Work;
use structured_pkix::algorithm::digest::{Algorithm, AsnDigest};

use super::DigestAlgorithm;
use super::cms::{CmsProviderError, session_digest_items};
use super::verify::SessionDigest;
use crate::policy::{KeyTrustPolicy, PolicyViolation};
use crate::provider::CryptoProvider;

/// Computes the hashes an OCSP response names certificates by: those of the
/// issuer in a `CertID` (RFC 6960 §4.1.1) and of the responder's key in
/// `byKey` (§4.2.1).
///
/// [`KeyTrustPolicy::ocsp_cert_id_digests`] permits the former and
/// [`KeyTrustPolicy::ocsp_responder_by_key`] the latter. Digests of signed
/// data, CMS attributes and timestamp imprints are not computed here but by
/// [`CmsProvider`](super::cms::CmsProvider).
#[derive(Clone, Copy)]
pub struct OcspIdentificationDigest<'p> {
    provider: &'p dyn CryptoProvider,
    trust: &'p KeyTrustPolicy,
    purpose: Purpose,
}

/// What a hash is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::xmldsig) enum Purpose {
    /// The issuer hashes of a `CertID`.
    CertId,
    /// The key of a responder.
    ResponderKey,
    /// Either, where one digest serves both.
    Either,
}

impl core::fmt::Debug for OcspIdentificationDigest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspIdentificationDigest")
            .field("provider", &self.provider.name())
            .finish_non_exhaustive()
    }
}

impl<'p> OcspIdentificationDigest<'p> {
    pub(in crate::xmldsig) fn new(
        provider: &'p dyn CryptoProvider,
        trust: &'p KeyTrustPolicy,
        purpose: Purpose,
    ) -> Self {
        Self {
            provider,
            trust,
            purpose,
        }
    }

    fn check(&self, algorithm: DigestAlgorithm) -> Result<(), PolicyViolation> {
        match self.purpose {
            Purpose::CertId => self.trust.check_ocsp_cert_id_digest(algorithm),
            Purpose::ResponderKey => self.trust.check_ocsp_responder_by_key(),
            Purpose::Either => {
                // A SHA-1 request may be for the key of a responder.
                if algorithm == DigestAlgorithm::Sha1 {
                    self.trust.check_ocsp_responder_by_key()?;
                }
                self.trust.check_ocsp_cert_id_digest(algorithm)
            }
        }
    }
}

impl<'a> Digest<'a> for OcspIdentificationDigest<'_> {
    session_digest_items!('a);

    fn start<Q: Work>(
        &'a self,
        identity: &DigestAlgorithm,
        execution: &Q,
    ) -> Result<Resolution<SessionDigest<'a>>, CmsProviderError> {
        self.check(*identity)?;
        let state = SessionDigest::begin_permitted(self.provider, *identity, execution)?;
        Ok(Resolution::Supported(state))
    }
}

impl AsnDigest<'_> for OcspIdentificationDigest<'_> {
    // As for CMS, a refused digest keeps its identity and fails as a typed
    // policy violation when it starts, rather than as unsupported.
    fn identity(&self, algorithm: Algorithm) -> Option<DigestAlgorithm> {
        super::pkix::digest_algorithm(algorithm)
    }
}
