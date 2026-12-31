//! A verification policy's algorithms as constraints of the ETSI process.

use super::material::{Suite, hash_of, suite_of};
use alloc::vec::Vec;
use structured_ltv::validation::{Constraints, Family, Hash, HashRule, SchemeRule, SuiteRule};
use xml_sec::policy::VerificationPolicy;
use xml_sec::xmldsig::{DigestAlgorithm, RsaPssParameters, SignatureAlgorithm};

/// The cryptographic constraints (ETSI EN 319 102-1 V1.4.1 §5.2.8.4) that
/// admit exactly what one verification policy admits, so the session and the
/// decision follow one policy. A verification policy names no expiry dates;
/// nothing here has one.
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
            .filter_map(suite_of);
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
        // implements; the EdDSA variants have a fixed size.
        let schemes = [
            (Family::RsaPkcs1, rsa),
            (Family::RsaPss, rsa),
            (Family::Dsa, dsa),
            (Family::Ecdsa, 256),
            (Family::Ed25519, 0),
            (Family::Ed448, 0),
        ];
        Self {
            hashes: hashes
                .into_iter()
                .map(|hash| HashRule { hash, until: None })
                .collect(),
            schemes: schemes
                .into_iter()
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

    /// Run `read` over these constraints in the form
    /// [`Conditions::requirements`](crate::Conditions::requirements) takes.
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

    /// The hashes admitted for a signed reference, for
    /// [`Conditions::reference_hashes`](crate::Conditions::reference_hashes).
    #[must_use]
    pub fn reference_hashes(&self) -> &[Hash] {
        &self.references
    }
}
