//! The policy of a decision: that of its session with the constraints the
//! ETSI process adds.

use super::material::{Suite, hash_of, post_quantum, suite_of};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use structured_ltv::validation::{
    Constraints, Elements, Family, Hash, HashRule, Requirements, SchemeRule, SuiteRule,
};
use xml_sec::policy::{CertificateSignatureAlgorithms, VerificationPolicy};
use xml_sec::xmldsig::{DigestAlgorithm, PqAlgorithm, RsaPssParameters, SignatureAlgorithm};

/// What ETSI EN 319 102-1 V1.4.1 lets a policy require beyond which
/// algorithms, keys and paths are admitted, which the verification policy
/// says.
///
/// The default adds nothing: the standard states what then applies.
#[derive(Debug, Clone, Copy)]
pub struct ValidationConstraints {
    /// The greatest age of a revocation status at the time it is used for.
    /// `None` takes the period its own issuer states, and a status without
    /// one is not fresh (§5.2.5.4). Zero admits no earlier status.
    pub max_revocation_age_seconds: Option<u64>,
    /// How long after the claimed signing time a signature timestamp may have
    /// been made (§5.5.4 step 5). `None` sets no limit.
    pub max_timestamp_delay: Option<Duration>,
    /// What a signature has to carry beyond what its format and level require.
    pub required_elements: Elements,
}

impl Default for ValidationConstraints {
    fn default() -> Self {
        Self {
            max_revocation_age_seconds: None,
            max_timestamp_delay: None,
            required_elements: Elements::NONE,
        }
    }
}

/// The one policy of a decision. The session is verified under
/// [`Self::verification`], and [`decide`](crate::decide) refuses a session
/// verified under another, so no part of a decision follows other rules.
#[derive(Debug, Clone)]
pub struct ValidationPolicy {
    verification: Arc<VerificationPolicy>,
    constraints: ValidationConstraints,
    /// The policy `algorithms` was read from.
    judging: Arc<VerificationPolicy>,
    algorithms: AlgorithmConstraints,
}

impl ValidationPolicy {
    /// The policy `verification` with the further `constraints`. What it
    /// admits is read once, here.
    #[must_use]
    pub fn new(verification: Arc<VerificationPolicy>, constraints: ValidationConstraints) -> Self {
        Self {
            algorithms: AlgorithmConstraints::from_policy(&verification),
            judging: Arc::clone(&verification),
            verification,
            constraints,
        }
    }

    /// This policy, judging algorithms and key sizes by those `narrower`
    /// admits.
    ///
    /// A signature that the verification policy refuses is not verified, so
    /// all that is known of it is the refusal. To learn whether it is intact
    /// and fails the constraints on algorithms alone (§5.2.8), verify it under
    /// a policy that admits it and judge it by the narrower one.
    ///
    /// That covers every signature a decision rests on: the value, the
    /// certificates of each path, the revocation statuses used and the
    /// timestamp tokens. The methods of all but the value are those of
    /// [`certificate_signature_algorithms`](xml_sec::policy::KeyTrustPolicy::certificate_signature_algorithms)
    /// where `narrower` lists them; without a list their hashes answer to the
    /// same constraints as those of the value and the references. The hash of
    /// a token's imprint always does: no signature method names it.
    #[must_use]
    pub fn judging_algorithms_by(mut self, narrower: Arc<VerificationPolicy>) -> Self {
        self.algorithms = AlgorithmConstraints::from_policy(&narrower);
        self.judging = narrower;
        self
    }

    /// The policy to verify the session under, with
    /// [`VerifyContext::shared_policy`](xml_sec::xmldsig::VerifyContext::shared_policy).
    #[must_use]
    pub fn verification(&self) -> &Arc<VerificationPolicy> {
        &self.verification
    }

    /// The constraints beyond the verification policy.
    #[must_use]
    pub fn constraints(&self) -> ValidationConstraints {
        self.constraints
    }

    /// Run `read` over the rules in the form the process takes.
    pub(super) fn with_rules<R>(&self, read: impl FnOnce(&Rules<'_>) -> R) -> R {
        self.algorithms.with(|crypto| {
            read(&Rules {
                requirements: Requirements {
                    crypto,
                    elements: self.constraints.required_elements,
                    timestamp_delay: self.constraints.max_timestamp_delay,
                },
                judging: &self.judging,
                reference_hashes: self.algorithms.reference_hashes(),
                max_freshness_seconds: self.constraints.max_revocation_age_seconds,
            })
        })
    }
}

/// A [`ValidationPolicy`] in the form the process takes.
pub(super) struct Rules<'a> {
    /// Its hashes and key schemes apply to tokens, certificates and revocation
    /// statuses too, its suites to the signature alone: they name the
    /// algorithms of `XMLDSig` signatures. The methods of the others are
    /// [`Self::certificate_methods`].
    pub(super) requirements: Requirements<'a>,
    judging: &'a VerificationPolicy,
    /// The hashes admitted for a signed reference. `requirements` has one hash
    /// list for every material, so a hash admitted there for a signature
    /// suite is refused in a reference unless it is also listed here.
    pub(super) reference_hashes: &'a [Hash],
    /// None takes each source's own `nextUpdate` (§5.2.5.4).
    pub(super) max_freshness_seconds: Option<u64>,
}

impl<'a> Rules<'a> {
    /// The methods admitted for the signatures of certificates, CRLs, OCSP
    /// responses and timestamp tokens, where they are listed.
    pub(super) fn certificate_methods(&self) -> Option<&'a CertificateSignatureAlgorithms> {
        let trust = &self.judging.key_trust;
        trust.certificate_signature_algorithms.as_ref()
    }

    /// Whether a signature by exactly `method` is admitted. The suites of
    /// `requirements` have no place for the salt length of RSA-PSS nor for
    /// which hash goes with which mask (RFC 9231 §2.3.9).
    pub(super) fn admits_method(&self, method: SignatureAlgorithm) -> bool {
        self.judging.check_signature_algorithm(method).is_ok()
    }
}

/// The cryptographic constraints (ETSI EN 319 102-1 V1.4.1 §5.2.8.4) of what
/// one verification policy admits: key sizes, hashes, and signature methods by
/// their family and hash. They do not tell apart RSA-PSS methods that differ
/// in the salt length or the mask; [`decide`](crate::decide) asks the policy
/// itself about the method. A verification policy names no expiry dates;
/// nothing here has one. A policy that admits Ed448 admits it with a context
/// and without one, as it does for verification.
#[derive(Debug, Clone)]
pub struct AlgorithmConstraints {
    hashes: Vec<HashRule>,
    schemes: Vec<SchemeRule>,
    suites: Vec<(Family, Vec<Hash>)>,
    references: Vec<Hash>,
}

impl AlgorithmConstraints {
    /// Read the algorithms and key sizes `policy` admits.
    #[must_use]
    pub fn from_policy(policy: &VerificationPolicy) -> Self {
        let references: Vec<Hash> = DigestAlgorithm::ALL
            .into_iter()
            .filter(|digest| policy.check_digest_algorithm(*digest).is_ok())
            .map(hash_of)
            .filter(|hash| *hash != Hash::Other)
            .collect();
        let mut hashes = references.clone();
        let mut suites: Vec<(Family, Vec<Hash>)> = Vec::new();
        // RSA-PSS with parameters (RFC 9231 §2.3.9) is one method for each set
        // of them. The lists of a policy name exact sets; its permissions are
        // for hashes with any salt length, so they are asked about one that
        // no signature has and no list needs to name.
        let listed = policy
            .signature_algorithms
            .iter()
            .flatten()
            .chain(&policy.key_trust.allowed_legacy_signature_algorithms)
            .copied();
        let permitted = DigestAlgorithm::ALL.into_iter().flat_map(|digest| {
            DigestAlgorithm::ALL.into_iter().map(move |mgf_digest| {
                SignatureAlgorithm::RsaPss(RsaPssParameters {
                    digest,
                    mgf_digest,
                    salt_len: usize::MAX,
                })
            })
        });
        let admitted = SignatureAlgorithm::ALL
            .into_iter()
            .chain(listed)
            .chain(permitted)
            .filter(|algorithm| policy.check_signature_algorithm(*algorithm).is_ok())
            .flat_map(|algorithm| {
                let suites = [false, true].map(|has_context| suite_of(algorithm, has_context));
                suites.into_iter().flatten()
            });
        for Suite { family, hash, mask } in admitted {
            // The process has one hash list for every material.
            for hash in hash.into_iter().chain(mask) {
                if !hashes.contains(&hash) {
                    hashes.push(hash);
                }
            }
            match suites.iter_mut().find(|(known, _)| *known == family) {
                Some((_, known)) => known.extend(hash.filter(|hash| !known.contains(hash))),
                None => suites.push((family, hash.into_iter().collect())),
            }
        }
        // A minimum beyond `u32` admits no key either way.
        let bits = |minimum: usize| u32::try_from(minimum).unwrap_or(u32::MAX);
        let rsa = bits(policy.key_trust.rsa_keys.minimum_modulus_bits);
        let dsa = bits(policy.key_trust.dsa_keys.minimum_modulus_bits);
        // Every family keeps its minimum, admitted for signatures or not:
        // certificates are restricted by key size alone, and the suites
        // restrict the signature itself. P-256 is the smallest curve the core
        // implements; the EdDSA variants and the post-quantum parameter sets
        // have a fixed size.
        let sized = [
            (Family::RsaPkcs1, rsa),
            (Family::RsaPss, rsa),
            (Family::Dsa, dsa),
            (Family::Ecdsa, 256),
        ];
        let fixed = [
            Family::Ed25519,
            Family::Ed25519Ctx,
            Family::Ed25519Ph,
            Family::Ed448,
            Family::Ed448Ctx,
            Family::Ed448Ph,
        ];
        let fixed = fixed.into_iter().chain(PqAlgorithm::ALL.map(post_quantum));
        let schemes = sized.into_iter().chain(fixed.map(|family| (family, 0)));
        Self {
            hashes: hashes
                .into_iter()
                .map(|hash| HashRule { hash, until: None })
                .collect(),
            schemes: schemes
                .map(|(family, min_bits)| SchemeRule {
                    family,
                    min_bits,
                    // ETSI TS 119 312 Table D.2 sizes the subgroup of the
                    // 1024-bit DSA tier at 160 bits, the smallest it names.
                    min_subgroup_bits: if family == Family::Dsa { 160 } else { 0 },
                    until: None,
                })
                .collect(),
            suites,
            references,
        }
    }

    /// Run `read` over these constraints in the form the process takes.
    pub fn with<R>(&self, read: impl FnOnce(Constraints<'_>) -> R) -> R {
        let suites: Vec<SuiteRule<'_>> = self
            .suites
            .iter()
            .map(|(family, hashes)| SuiteRule {
                family: *family,
                key_bits: None,
                hashes,
            })
            .collect();
        read(Constraints {
            hashes: &self.hashes,
            schemes: &self.schemes,
            suites: &suites,
            rsa_exponent_bits: None,
        })
    }

    /// The hashes admitted for a signed reference.
    #[must_use]
    pub fn reference_hashes(&self) -> &[Hash] {
        &self.references
    }
}
