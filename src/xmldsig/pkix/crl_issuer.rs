//! The certificate that authenticates one supplied CRL: the issuer in the
//! validated path, or another certificate of the same issuer name.
//!
//! RFC 5280 section 6.3.3(f) validates a certification path for the issuer of
//! the CRL itself. After a CA key rollover, or where a CA signs CRLs with a
//! key of its own, that path does not end in the certificate the target's
//! path uses.
//! <https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3>

use alloc::vec::Vec;

use structured_asn1::memory::{MemoryError, OwnedVec};
use structured_pkix::Certificate;
use structured_pkix::crl::{Authenticated, Authentication, AuthenticationFailure, CertificateList};
use structured_pkix::error::CallbackError;
use structured_pkix::path::{EffectiveKey, Verify};

use super::{
    CertificateSession, KeyIdentifierMatch, ProviderVerifier, RevocationVerifier,
    check_path_revocation, crl_key_identifier_match,
};
use crate::policy::CrlIssuerAnchor;
use crate::xmldsig::parse::{
    X509ChainBuildError, X509PathBounds, build_x509_certificate_paths_to_trusted_prefix_in,
};
use crate::xmldsig::x509::{X509ChainError, X509ChainOptions, validate_crl_issuer_path};

/// The CRLs one validation applies and the certificates that may have issued
/// them.
pub(crate) struct CrlEvidence<'a> {
    pub(super) embedded: &'a [Vec<u8>],
    pub(super) additional: &'a [Vec<u8>],
    /// The trust anchors, then every other certificate supplied: a list may
    /// be signed by any of them that carries its issuer's name.
    certificates: OwnedVec<&'a Certificate<'a>>,
    anchors: usize,
    max_candidate_paths: usize,
}

impl<'a> CrlEvidence<'a> {
    /// Whether `options` leave a supplied CRL to apply.
    pub(crate) fn applies(
        embedded: &[Vec<u8>],
        additional: &[Vec<u8>],
        options: &X509ChainOptions<'_>,
    ) -> bool {
        options.check_crls && !(embedded.is_empty() && additional.is_empty())
    }

    /// The evidence of a validation under `options`. `others` are the supplied
    /// certificates beside `anchors`; one repeating an anchor is left out, so
    /// it cannot continue a path past that anchor. Nothing is collected when
    /// no CRL applies.
    pub(crate) fn new(
        (embedded, additional): (&'a [Vec<u8>], &'a [Vec<u8>]),
        anchors: &'a [Certificate<'a>],
        others: impl Iterator<Item = &'a Certificate<'a>>,
        max_candidate_paths: usize,
        options: &X509ChainOptions<'_>,
        session: &CertificateSession,
    ) -> Result<Self, X509ChainError> {
        let storage = |reason| {
            session.error(structured_pkix::Error::resource(
                reason,
                "certificateList.issuers",
                0,
            ))
        };
        let mut certificates = session.memory().vector();
        let applies = Self::applies(embedded, additional, options);
        if applies {
            certificates
                .try_reserve_exact(anchors.len())
                .map_err(storage)?;
            for anchor in anchors {
                certificates.try_push(anchor).map_err(storage)?;
            }
            for certificate in others {
                let encoded = certificate.as_bytes();
                let mut repeated = false;
                for anchor in anchors {
                    if anchor.as_bytes().len() == encoded.len() {
                        session
                            .memory()
                            .charge_work(encoded.len() as u64)
                            .map_err(storage)?;
                        repeated |= anchor.as_bytes() == encoded;
                    }
                }
                if !repeated {
                    certificates.try_push(certificate).map_err(storage)?;
                }
            }
        }
        Ok(Self {
            embedded,
            additional,
            anchors: if applies { anchors.len() } else { 0 },
            certificates,
            max_candidate_paths,
        })
    }
}

/// What authenticates the CRLs of one certificate path.
#[derive(Clone, Copy)]
pub(super) struct CrlAuthority<'e, 'a> {
    pub(super) evidence: &'e CrlEvidence<'a>,
    /// The supplied lists, read once for the target's path and the paths of
    /// CRL issuers.
    pub(super) crls: &'e [CertificateList<'a>],
    /// The trust anchor of the validated path.
    pub(super) anchor: &'a Certificate<'a>,
    pub(super) options: &'e X509ChainOptions<'e>,
    pub(super) verifier: &'e ProviderVerifier<'e>,
    pub(super) session: &'a CertificateSession,
    /// The CRL issuer whose path this is, `None` for the target's own path.
    pub(super) vouched: Option<VouchedIssuer<'e>>,
}

/// A CRL issuer whose own revocation is being checked, and the one that check
/// was started for. No certificate of their keys is asked for a list meanwhile:
/// it would speak about the key that authenticates it, and the checks would not
/// end.
#[derive(Clone, Copy)]
pub(super) struct VouchedIssuer<'e> {
    /// Its place among [`CrlEvidence::certificates`].
    candidate: usize,
    outer: Option<&'e VouchedIssuer<'e>>,
}

impl VouchedIssuer<'_> {
    fn chain(&self) -> impl Iterator<Item = usize> {
        core::iter::successors(Some(self), |issuer| issuer.outer).map(|issuer| issuer.candidate)
    }
}

/// The answer of the path's own issuer about one CRL.
enum PathIssuerAnswer<'r, 'a> {
    Authenticated(Authenticated<'r, 'a>),
    /// It signs with another key. The refusal holds when no other certificate
    /// of the issuer authenticates the CRL; without one the CRL is no
    /// evidence about this path.
    NotItsOwn(Option<X509ChainError>),
}

impl<'a> CrlAuthority<'_, 'a> {
    /// The proof of the supplied list `crl` at `index`, which names `issuer`,
    /// the certificate at `position` + 1 of the path with its working `key`.
    /// `None` when the list is signed by a key no certificate of that issuer
    /// certifies: its name alone makes it no evidence about this path.
    pub(super) fn authenticate<'r>(
        &self,
        (index, crl): (usize, &'r CertificateList<'a>),
        issuer: &'a Certificate<'a>,
        key: EffectiveKey<'a>,
        position: usize,
    ) -> Result<Option<Authenticated<'r, 'a>>, X509ChainError>
    where
        'a: 'r,
    {
        let refusal = match self.ask_path_issuer((index, crl), issuer, key, position)? {
            PathIssuerAnswer::Authenticated(proof) => return Ok(Some(proof)),
            PathIssuerAnswer::NotItsOwn(refusal) => refusal,
        };
        if let Some(proof) = self.ask_other_issuers((index, crl), issuer)? {
            return Ok(Some(proof));
        }
        refusal.map_or(Ok(None), Err)
    }

    fn ask_path_issuer<'r>(
        &self,
        (index, crl): (usize, &'r CertificateList<'a>),
        issuer: &'a Certificate<'a>,
        key: EffectiveKey<'a>,
        position: usize,
    ) -> Result<PathIssuerAnswer<'r, 'a>, X509ChainError>
    where
        'a: 'r,
    {
        let identified = match crl_key_identifier_match(crl, issuer, self.session)? {
            KeyIdentifierMatch::Mismatch => return Ok(PathIssuerAnswer::NotItsOwn(None)),
            KeyIdentifierMatch::Identified => true,
            KeyIdentifierMatch::Unidentified => false,
        };
        Ok(
            match self.check_signature(crl, issuer, key, self.verifier)? {
                Authentication::Authenticated(proof) => PathIssuerAnswer::Authenticated(proof),
                Authentication::Rejected(AuthenticationFailure::KeyUsage) => {
                    PathIssuerAnswer::NotItsOwn(Some(X509ChainError::InvalidKeyUsage {
                        position: position + 1,
                        required: "cRLSign",
                    }))
                }
                Authentication::Rejected(AuthenticationFailure::Signature) if !identified => {
                    PathIssuerAnswer::NotItsOwn(None)
                }
                Authentication::Rejected(_) | Authentication::Unsupported => {
                    PathIssuerAnswer::NotItsOwn(Some(X509ChainError::InvalidCrl(index)))
                }
            },
        )
    }

    /// The proof of `crl` by a certificate of its issuer's name other than
    /// `path_issuer`. A certificate that cannot have signed the list, or whose
    /// own path does not validate, is passed over: names prove nothing, and a
    /// document supplies any certificate it likes. Only one with a validated
    /// path can refuse the list.
    fn ask_other_issuers<'r>(
        &self,
        (index, crl): (usize, &'r CertificateList<'a>),
        path_issuer: &Certificate<'_>,
    ) -> Result<Option<Authenticated<'r, 'a>>, X509ChainError>
    where
        'a: 'r,
    {
        // The key signs no certificate of its own path, so the operation's
        // key-strength policy is applied to it here.
        let strict = RevocationVerifier {
            signatures: *self.verifier,
            rsa_keys: self.options.rsa_keys,
            dsa_keys: self.options.dsa_keys,
            certificates: self.session.share(),
        };
        let mut refusal = None;
        for (candidate_index, &candidate) in self.evidence.certificates.iter().enumerate() {
            if core::ptr::eq(candidate, path_issuer)
                || !self
                    .session
                    .source_names_equal(crl.tbs().issuer(), candidate.tbs().subject())?
                || self.vouches_for(candidate)?
            {
                continue;
            }
            // The signature is checked before the path: it settles most
            // candidates with one operation. An answer the key alone cannot
            // give is left to the validated path.
            let standing = EffectiveKey::standing(candidate.tbs().public_key());
            let may_have_signed = match crl_key_identifier_match(crl, candidate, self.session) {
                Ok(KeyIdentifierMatch::Mismatch) => false,
                Ok(KeyIdentifierMatch::Identified | KeyIdentifierMatch::Unidentified) => self
                    .check_signature(crl, candidate, standing, self.verifier)
                    .map_or_else(undecided, |answer| {
                        Ok(!matches!(answer, Authentication::Rejected(_)))
                    })?,
                Err(error) => undecided(error)?,
            };
            if !may_have_signed {
                continue;
            }
            let key = match self.validated_key(candidate_index, index) {
                Ok(Some(key)) => key,
                Ok(None) => continue,
                Err(error) if error.is_execution_failure() => return Err(error),
                Err(error) => {
                    refusal.get_or_insert(error);
                    continue;
                }
            };
            match self.check_signature(crl, candidate, key, &strict) {
                Ok(Authentication::Authenticated(proof)) => return Ok(Some(proof)),
                Ok(Authentication::Rejected(_)) => {}
                Ok(Authentication::Unsupported) => {
                    refusal.get_or_insert(X509ChainError::InvalidCrl(index));
                }
                Err(error) if error.is_execution_failure() => return Err(error),
                Err(error) => {
                    refusal.get_or_insert(error);
                }
            }
        }
        refusal.map_or(Ok(None), Err)
    }

    /// Whether this path is checked for the key of `candidate`, directly or
    /// through another CRL issuer. The key signs the list, so any certificate
    /// of it counts: a copy, or one renewed under another serial number.
    fn vouches_for(&self, candidate: &Certificate<'_>) -> Result<bool, X509ChainError> {
        let Some(issuer) = &self.vouched else {
            return Ok(false);
        };
        for vouched in issuer.chain() {
            if self.same_key(self.evidence.certificates[vouched], candidate)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn same_key(
        &self,
        left: &Certificate<'_>,
        right: &Certificate<'_>,
    ) -> Result<bool, X509ChainError> {
        let (left, right) = (
            left.tbs().public_key().as_bytes(),
            right.tbs().public_key().as_bytes(),
        );
        if left.len() != right.len() {
            return Ok(false);
        }
        self.session
            .memory()
            .charge_work(left.len() as u64)
            .map_err(|reason| self.storage(reason))?;
        Ok(left == right)
    }

    /// Whether a CRL issuer's path may end in `anchor`. RFC 5280 section
    /// 6.3.3(f) requires the target's own trust anchor, so that one trusted CA
    /// cannot revoke in the namespace of another. An anchor is a name with a
    /// key (section 6.1.1(d)): unrelated CAs may share the name (section 8).
    /// <https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3>
    fn admits_anchor(&self, anchor: &Certificate<'_>) -> Result<bool, X509ChainError> {
        if self.options.crl_issuer_anchor == CrlIssuerAnchor::AnyTrusted
            || core::ptr::eq(anchor, self.anchor)
        {
            return Ok(true);
        }
        Ok(self.same_key(anchor, self.anchor)?
            && self
                .session
                .source_names_equal(anchor.tbs().subject(), self.anchor.tbs().subject())?)
    }

    fn storage(&self, reason: MemoryError) -> X509ChainError {
        self.session.error(structured_pkix::Error::resource(
            reason,
            "certificateList.issuers",
            0,
        ))
    }

    /// The working key of the supplied certificate at `candidate` when its
    /// path validates to an admitted trust anchor and no supplied CRL revokes
    /// a certificate of that path. An error that is no execution failure says
    /// its standing could not be established.
    fn validated_key(
        &self,
        candidate: usize,
        crl_index: usize,
    ) -> Result<Option<EffectiveKey<'a>>, X509ChainError> {
        let certificates = &self.evidence.certificates;
        let paths = build_x509_certificate_paths_to_trusted_prefix_in(
            certificates,
            candidate,
            self.evidence.anchors,
            X509PathBounds {
                max_depth: self.options.max_chain_depth,
                max_candidate_paths: self.evidence.max_candidate_paths,
            },
            self.verifier.provider,
            self.options.certificate_signature_algorithms,
            self.session,
        );
        let paths = match paths {
            Ok(paths) => paths,
            // The list verifies under this certificate, but the certificate's
            // standing was not established: ignoring the list could hide a
            // revocation.
            Err(X509ChainBuildError::AmbiguousIssuer) => {
                return Err(X509ChainError::InvalidCrl(crl_index));
            }
            Err(error) => {
                let error = match error {
                    X509ChainBuildError::Certificate(error) => error,
                    X509ChainBuildError::Policy(error) => X509ChainError::Policy(error),
                    X509ChainBuildError::Provider(error) => X509ChainError::Provider(error),
                    _ => return Ok(None),
                };
                return if error.is_execution_failure() {
                    Err(error)
                } else {
                    Ok(None)
                };
            }
        };
        let mut unestablished = None;
        for indices in paths {
            let mut path = self.session.memory().vector();
            for &index in &indices {
                path.try_push(certificates[index])
                    .map_err(|reason| self.storage(reason))?;
            }
            let Some(&anchor) = path.last() else {
                continue;
            };
            if !self.admits_anchor(anchor)? {
                continue;
            }
            let key = match validate_crl_issuer_path(
                &path,
                self.options,
                (self.verifier.provider, self.session),
            ) {
                Ok(key) => key,
                Err(error) if error.is_execution_failure() => return Err(error),
                Err(_) => continue,
            };
            match self.check_issuer_revocation(candidate, &path, anchor) {
                Ok(()) => return Ok(Some(key)),
                Err(error) if error.is_execution_failure() => return Err(error),
                Err(X509ChainError::Revoked(_)) => {}
                Err(error @ X509ChainError::MissingUtcFacts) => {
                    unestablished.get_or_insert(error);
                }
                // Positions and indices of other errors are of the CRL
                // issuer's path, not of the target's.
                Err(_) => {
                    unestablished.get_or_insert(X509ChainError::InvalidCrl(crl_index));
                }
            }
        }
        unestablished.map_or(Ok(None), Err)
    }

    /// RFC 5280 section 6.1.3(a)(3) for the `path` of the CRL issuer at
    /// `candidate`: the supplied lists revoke none of its certificates.
    /// <https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3>
    fn check_issuer_revocation(
        &self,
        candidate: usize,
        path: &[&'a Certificate<'a>],
        anchor: &'a Certificate<'a>,
    ) -> Result<(), X509ChainError> {
        let vouched = VouchedIssuer {
            candidate,
            outer: self.vouched.as_ref(),
        };
        // Each check may need the list of a further issuer. The path length
        // the policy admits bounds how many stand behind one another.
        if vouched.chain().count() > self.options.max_chain_depth {
            return Err(X509ChainError::DepthExceeded(self.options.max_chain_depth));
        }
        check_path_revocation(
            path,
            &CrlAuthority {
                anchor,
                vouched: Some(vouched),
                ..*self
            },
        )
    }

    fn check_signature<'r, V>(
        &self,
        crl: &'r CertificateList<'a>,
        issuer: &'a Certificate<'a>,
        key: EffectiveKey<'a>,
        verifier: &V,
    ) -> Result<Authentication<'r, 'a>, X509ChainError>
    where
        V: Verify<structured_asn1::memory::Memory, Error = X509ChainError>,
        'a: 'r,
    {
        crl.authenticate(issuer, key, verifier, self.session.memory())
            .map_err(|error| match error {
                CallbackError::Processing(error)
                | CallbackError::Callback(X509ChainError::Processing(error)) => {
                    self.session.error(error)
                }
                CallbackError::Callback(error) => error,
            })
    }
}

/// A candidate the check of its key alone did not decide may have signed the
/// list; a failure to run the check is the operation's own.
fn undecided(error: X509ChainError) -> Result<bool, X509ChainError> {
    if error.is_execution_failure() {
        Err(error)
    } else {
        Ok(true)
    }
}
