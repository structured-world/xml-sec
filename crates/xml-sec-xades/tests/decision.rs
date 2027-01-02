//! The ETSI EN 319 102-1 decision over independently produced signatures.
//!
//! The fixtures are those of `levels.rs`: OpenSSL issued every certificate,
//! CRL, OCSP response and token, xmlsec1 the XML signatures.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{
    Anchor, Chain, Element, Elements, Family, Hash, Recognition, SubIndication,
};
#[cfg(feature = "produce")]
use structured_ltv::validation::{Custom, Integrity};
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::XmlDocument;
use xml_sec::error::account_refusal;
use xml_sec::policy::{
    CertificateSignatureAlgorithms, Instant as PolicyInstant, ManifestProcessing,
    OcspResponderByKey, RsaPssPermission, VerificationPolicy, VerificationTrustMode, XadesSyntax,
};
use xml_sec::provider::X509SignatureAlgorithm;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigError, KeyInfo, KeyResolver, KeyResolverConfig,
    RsaPssParameters, SignatureAlgorithm, UriTypeSet, VerificationRequest, VerifyContext,
    VerifyingKey, with_verified_request,
};
#[cfg(feature = "produce")]
use xml_sec::xmldsig::{DsaSigningKey, RsaSigningKey, SignContext, SigningKey};
use xml_sec_xades::{
    AlgorithmConstraints, ChainDecision, ChainRejection, Conditions, ConfiguredResponder,
    SignatureDecision, TimestampRole, TokenDecision, TokenIntegrity, TrustedAnchor, UnreadPart,
    ValidationConstraints, ValidationError, ValidationPolicy, decide,
};

const ROOT: &[u8] = include_bytes!("fixtures/levels/root.der");
const ISSUER: &[u8] = include_bytes!("fixtures/levels/issuer.der");
const OUTSIDER: &[u8] = include_bytes!("fixtures/levels/outsider.der");
const IMPOSTOR: &[u8] = include_bytes!("fixtures/levels/impostor-root.der");
const TS101903_ROOT: &[u8] = include_bytes!("fixtures/ts101903/root.der");
const DETACHED: &[u8] = include_bytes!("fixtures/levels/detached.txt");
const B_T: &str = include_str!("fixtures/levels/b-t.xml");
const B_T_NO_ACCURACY: &str = include_str!("fixtures/levels/b-t-no-accuracy.xml");
const B_T_PARALLEL: &str = include_str!("fixtures/levels/b-t-parallel.xml");
const B_LT: &str = include_str!("fixtures/levels/b-lt.xml");
const B_LT_UNCERTIFIED_TOKEN: &str = include_str!("fixtures/levels/b-lt-uncertified-token.xml");
const B_LT_REVOKED: &str = include_str!("fixtures/levels/b-lt-tsa-revoked.xml");
const B_LT_CONFLICTING: &str = include_str!("fixtures/levels/b-lt-conflicting-status.xml");
const B_LT_COUNTERSIGNED: &str = include_str!("fixtures/levels/b-lt-countersigned.xml");
const B_LT_DETACHED: &str = include_str!("fixtures/levels/b-lt-detached.xml");
const B_LT_MANIFEST: &str = include_str!("fixtures/levels/b-lt-manifest.xml");
const B_LTA: &str = include_str!("fixtures/levels/b-lta.xml");
#[cfg(feature = "produce")]
const CONTENT_ROOT: &[u8] = include_bytes!("fixtures/content/root.der");
#[cfg(feature = "produce")]
const CONTENT_INTERMEDIATE: &[u8] = include_bytes!("fixtures/content/intermediate.der");
#[cfg(feature = "produce")]
const CONTENT_SIGNER: &[u8] = include_bytes!("fixtures/content/signer.der");
#[cfg(feature = "produce")]
const CONTENT_KEY: &str = include_str!("fixtures/content/signer.key");
#[cfg(feature = "produce")]
#[path = "support/issued.rs"]
mod issued;
#[cfg(feature = "produce")]
#[path = "decision/methods.rs"]
mod methods;

/// Unix time `1_800_000_000`, inside every fixture certificate and CRL window.
const AT: i64 = 1_800_000_000;

/// `Memory` capacity and work ceiling of an ordinary validation.
const AMPLE: (usize, usize) = (1 << 25, 1 << 31);

/// The algorithms a decision admits. The session itself verifies under the
/// default ones.
#[derive(Debug, Clone, Copy)]
struct Admitted<'a> {
    digests: &'a [DigestAlgorithm],
    signatures: &'a [SignatureAlgorithm],
    rsa_bits: usize,
    /// The methods of certificates and revocation data, where the policy lists
    /// them.
    certificates: Option<&'a [X509SignatureAlgorithm]>,
}

/// What the fixtures use.
const ADMITTED: Admitted<'static> = Admitted {
    digests: &[DigestAlgorithm::Sha256],
    signatures: &[SignatureAlgorithm::RsaSha256],
    rsa_bits: 2048,
    certificates: None,
};

impl Admitted<'_> {
    fn policy(&self) -> VerificationPolicy {
        let mut policy = VerificationPolicy {
            digest_algorithms: Some(self.digests.iter().copied().collect()),
            signature_algorithms: Some(self.signatures.iter().copied().collect()),
            ..VerificationPolicy::default()
        };
        policy.key_trust.rsa_keys.minimum_modulus_bits = self.rsa_bits;
        policy.key_trust.certificate_signature_algorithms = self.certificates.map(|methods| {
            CertificateSignatureAlgorithms::Allowlist(methods.iter().copied().collect())
        });
        policy
    }
}

fn instant(seconds: i64) -> Instant {
    Instant::new(seconds, 0).expect("a whole second")
}

fn recognized(certificate: &[u8]) -> TrustedAnchor<'_> {
    TrustedAnchor {
        certificate,
        recognition: Anchor {
            current: Recognition::Recognized,
            over_interval: Recognition::Recognized,
        },
        recognized_in_past: true,
        sunset: None,
    }
}

/// Generic over the decision's own lifetime, which the method path is not.
fn decided(found: &SignatureDecision<'_>) -> Decision {
    found.decision()
}

fn signer_status(found: &SignatureDecision<'_>) -> Option<Status> {
    found.signer_status()
}

/// The hashes a session admits for signed data, for a `CertID` of an OCSP
/// response, and for the key of its responder.
#[derive(Debug, Clone, Copy)]
struct Hashes<'a> {
    signed: &'a [DigestAlgorithm],
    cert_id: &'a [DigestAlgorithm],
    by_key: OcspResponderByKey,
}

/// SHA-1 names certificates in OCSP responses and protects nothing.
const SHA1_IN_OCSP_ALONE: Hashes<'_> = Hashes {
    signed: &[DigestAlgorithm::Sha256],
    cert_id: &[DigestAlgorithm::Sha1, DigestAlgorithm::Sha256],
    by_key: OcspResponderByKey::Accepted,
};

/// The reverse of [`SHA1_IN_OCSP_ALONE`].
const SHA1_IN_DATA_ALONE: Hashes<'_> = Hashes {
    signed: &[DigestAlgorithm::Sha1, DigestAlgorithm::Sha256],
    cert_id: &[DigestAlgorithm::Sha256],
    by_key: OcspResponderByKey::Refused,
};

/// What a case varies of the conditions.
#[derive(Clone, Copy)]
struct Case<'a> {
    xml: &'a str,
    anchors: &'a [TrustedAnchor<'a>],
    algorithms: Admitted<'a>,
    constraints: ValidationConstraints,
    /// Whether the session has another policy than the decision, if an equal
    /// one.
    is_verified_apart: bool,
    /// The time the policy names for the session's own paths; the host's
    /// clock where it names none.
    session_time: Option<i64>,
    /// The smallest RSA key the session itself admits.
    session_rsa_bits: usize,
    /// The methods the session itself admits, if not the default ones.
    session_signatures: Option<&'a [SignatureAlgorithm]>,
    /// The hashes the session itself admits, if not the default ones.
    session_hashes: Option<Hashes<'a>>,
    responders: &'a [ConfiguredResponder<'a>],
    now: i64,
    /// The position of the signature in document order.
    signature: usize,
    /// The bytes of `detached.txt`.
    detached: Option<&'a [u8]>,
    budget: (usize, usize),
    syntax: XadesSyntax,
    manifests: ManifestProcessing,
    /// The kinds of URI a reference may have.
    references: UriTypeSet,
    /// The root the session itself validates chains to.
    root: &'a [u8],
    /// Whether the session's resolver makes a key of what `KeyInfo` carries.
    resolves_key: bool,
    /// Certificates, CRLs and OCSP responses the caller holds.
    held: [&'a [&'a [u8]]; 3],
    /// The largest number of paths the policy lets a search find; else the
    /// default one.
    max_paths: Option<usize>,
    /// Whether the session itself validates the chain of the key it finds.
    judges_chains: bool,
}

/// A resolver that finds no key.
struct NoKey;

impl KeyResolver for NoKey {
    fn resolve<'a>(
        &'a self,
        _: Option<&KeyInfo>,
        _: SignatureAlgorithm,
    ) -> Result<Option<Box<dyn VerifyingKey + 'a>>, DsigError> {
        Ok(None)
    }
}

impl<'a> Case<'a> {
    fn new(xml: &'a str, anchors: &'a [TrustedAnchor<'a>]) -> Self {
        Self {
            xml,
            anchors,
            algorithms: ADMITTED,
            constraints: ValidationConstraints::default(),
            is_verified_apart: false,
            session_time: Some(AT),
            session_rsa_bits: 2048,
            session_signatures: None,
            session_hashes: None,
            responders: &[],
            now: AT,
            signature: 0,
            detached: None,
            budget: AMPLE,
            syntax: XadesSyntax::En319132,
            manifests: ManifestProcessing::Ignore,
            references: UriTypeSet::ALL,
            root: ROOT,
            resolves_key: true,
            held: [&[]; 3],
            max_paths: None,
            judges_chains: true,
        }
    }

    fn run<R>(
        &self,
        visitor: impl for<'d> FnOnce(&SignatureDecision<'d>) -> R,
    ) -> Result<R, ValidationError> {
        self.attempt(visitor)
            .expect("the fixture is processed as XMLDSig")
    }

    /// `visitor` over the decision, or what stopped it, or what stopped the
    /// `XMLDSig` processing before it.
    fn attempt<R>(
        &self,
        visitor: impl for<'d> FnOnce(&SignatureDecision<'d>) -> R,
    ) -> Result<Result<R, ValidationError>, DsigError> {
        let resolver = DefaultKeyResolver::new(KeyResolverConfig {
            trusted_certs: vec![self.root.to_vec()],
            ..KeyResolverConfig::default()
        });
        let mut policy = VerificationPolicy::default();
        policy.key_trust.verify_x509_chains = true;
        policy.key_trust.verification_time = self
            .session_time
            .map(|at| PolicyInstant::new(at, 0).expect("a whole second"));
        policy.key_trust.rsa_keys.minimum_modulus_bits = self.session_rsa_bits;
        policy.signature_algorithms = self
            .session_signatures
            .map(|methods| methods.iter().copied().collect());
        if let Some(hashes) = self.session_hashes {
            policy.digest_algorithms = Some(hashes.signed.iter().copied().collect());
            let trust = &mut policy.key_trust;
            trust.ocsp_cert_id_digests = Some(hashes.cert_id.iter().copied().collect());
            trust.ocsp_responder_by_key = hashes.by_key;
        }
        if !self.judges_chains {
            policy.key_trust.verify_x509_chains = false;
            policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        }
        if let Some(paths) = self.max_paths {
            policy.key_trust.max_x509_candidate_paths = paths;
        }
        policy.uris.references = self.references;
        policy.xades_syntax = self.syntax;
        policy.manifest_processing = self.manifests;
        let resources: Option<BTreeMap<String, Vec<u8>>> = self
            .detached
            .map(|bytes| [("detached.txt".to_owned(), bytes.to_vec())].into());
        let request = VerificationRequest {
            external_resources: resources.as_ref(),
            ..VerificationRequest::default()
        };
        let resolver: &dyn KeyResolver = if self.resolves_key { &resolver } else { &NoKey };
        let policy = ValidationPolicy::new(Arc::new(policy), self.constraints)
            .judging_algorithms_by(Arc::new(self.algorithms.policy()));
        let verification = if self.is_verified_apart {
            Arc::new(VerificationPolicy::clone(policy.verification()))
        } else {
            Arc::clone(policy.verification())
        };
        let context = VerifyContext::new()
            .shared_policy(verification)
            .key_resolver(resolver);
        let document = XmlDocument::parse(self.xml).expect("fixture parses");
        let account = Memory::new(Arc::new(MemoryAccount::new(self.budget.0, self.budget.1)));
        let utc = LeapTable::new(-2_208_988_800, 4_102_444_800, &[]).expect("UTC coverage");
        with_verified_request(&document, &context, &request, &account, |session| {
            let signature = session.evidence().signatures()[self.signature].identity();
            let conditions = Conditions {
                now: instant(self.now),
                utc: &utc,
                anchors: self.anchors,
                certificates: self.held[0],
                accuracies: &[],
                responders: self.responders,
                crls: self.held[1],
                responses: self.held[2],
            };
            Ok(decide(&session, signature, &policy, &conditions, visitor))
        })
    }

    fn decision(&self) -> Decision {
        self.run(decided).expect("the decision completes")
    }
}

#[test]
fn complete_long_term_material_passes() {
    // Every member has a fresh status, so nothing but the clock at AT is
    // needed; the best signature time is still what the token proves.
    let anchors = [recognized(ROOT)];
    for xml in [B_LT, B_LTA] {
        let (decision, stage, best, status, signer, truncated, unread) = Case::new(xml, &anchors)
            .run(|found| {
                (
                    found.decision(),
                    found.stage(),
                    found.best_signature_time(),
                    found.signer_status(),
                    found.signer().is_some(),
                    found.is_truncated(),
                    found.unread().is_some(),
                )
            })
            .expect("the decision completes");
        assert_eq!(decision, Decision::Passed);
        assert_eq!(stage, Some(Stage::WithTime));
        assert!(best.is_some_and(|best| best < instant(AT)), "{best:?}");
        assert!(
            matches!(
                status,
                Some(Status::NotRevoked { .. } | Status::NotIssued { .. })
            ),
            "{status:?}"
        );
        assert!(signer);
        assert!(!truncated && !unread);
    }
}

#[test]
fn material_that_went_stale_enters_past_validation() {
    // Ten years on every status is past its nextUpdate, the archive
    // authority's included: the past signature validation runs (§5.6.3 step
    // 5) and no token proves an earlier time.
    let anchors = [recognized(ROOT)];
    let case = Case {
        now: AT + 3650 * 86_400,
        ..Case::new(B_LTA, &anchors)
    };
    let (decision, stage, best, tokens) = case
        .run(|found| {
            (
                found.decision(),
                found.stage(),
                found.best_signature_time(),
                found.tokens().to_vec(),
            )
        })
        .expect("the decision completes");
    let try_later = Decision::Finding(SubIndication::TryLater);
    assert_eq!(decision, try_later);
    assert_eq!(stage, Some(Stage::PastSignature));
    assert_eq!(best, Some(instant(case.now)));
    let roles: Vec<_> = tokens.iter().map(TokenDecision::role).collect();
    assert_eq!(roles, [TimestampRole::Signature, TimestampRole::Archive]);
    for token in &tokens {
        assert_eq!(token.current(), Some(try_later));
        assert_eq!(token.decision(), Some(try_later));
    }
}

#[test]
fn a_signature_without_revocation_data_is_indeterminate() {
    // EN 319 102-1 §5.2.6.4 step 4(e): without any status the chain is not
    // validated, which is no statement about revocation.
    let anchors = [recognized(ROOT)];
    let (decision, status) = Case::new(B_T, &anchors)
        .run(|found| (found.decision(), found.signer_status()))
        .expect("the decision completes");
    let missing = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(decision, Decision::Finding(missing));
    assert_eq!(status, Some(Status::NoEvidence));
}

#[test]
fn the_anchor_the_caller_does_not_supply_is_not_trusted() {
    let decided = |anchors: &[TrustedAnchor<'_>]| Case::new(B_LT, anchors).decision();
    let missing = Decision::Finding(SubIndication::NoCertificateChainFound);
    assert_eq!(decided(&[]), missing);
    assert_eq!(decided(&[recognized(OUTSIDER)]), missing);
}

#[test]
fn an_impostor_anchor_with_the_same_name_does_not_hide_the_real_one() {
    // Both anchors have the issuer's name; only one has its key.
    let anchors = [recognized(IMPOSTOR), recognized(ROOT)];
    let (decision, chains) = Case::new(B_LT, &anchors)
        .run(|found| {
            let chains: Vec<_> = found
                .chains()
                .iter()
                .map(|chain| (chain.anchor(), chain.chain(), chain.rejection()))
                .collect();
            (found.decision(), chains)
        })
        .expect("the decision completes");
    assert_eq!(decision, Decision::Passed);
    assert!(chains.contains(&(1, Chain::Valid, None)), "{chains:?}");
    assert!(
        chains
            .iter()
            .all(|(anchor, chain, _)| *anchor == 1 || *chain != Chain::Valid),
        "{chains:?}"
    );
}

#[test]
fn an_unrecognized_anchor_decides_against_an_intact_chain() {
    // The path holds; the caller's trust scheme does not recognize its anchor.
    let mut anchor = recognized(ROOT);
    anchor.recognition.current = Recognition::NotRecognized;
    let anchors = [anchor];
    let (decision, chain) = Case::new(B_LT, &anchors)
        .run(|found| (found.decision(), found.chains()[0].chain()))
        .expect("the decision completes");
    assert_ne!(decision, Decision::Passed);
    assert_eq!(chain, Chain::Valid);
}

#[test]
fn an_intermediate_anchor_serves_too() {
    let anchors = [recognized(ISSUER)];
    let decision = Case::new(B_LT, &anchors).decision();
    assert_eq!(decision, Decision::Passed);
}

#[test]
fn a_revoked_timestamp_authority_proves_no_time() {
    // The signer's own chain and statuses hold; the token of the revoked
    // authority is a finding and moves no best signature time.
    let anchors = [recognized(ROOT)];
    let (tokens, best) = Case::new(B_LT_REVOKED, &anchors)
        .run(|found| (found.tokens().to_vec(), found.best_signature_time()))
        .expect("the decision completes");
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].role(), TimestampRole::Signature);
    assert_eq!(tokens[0].integrity(), TokenIntegrity::Intact);
    assert!(
        matches!(tokens[0].current(), Some(Decision::Finding(sub))
            if matches!(sub, SubIndication::RevokedNoPoe | SubIndication::Revoked)),
        "{:?}",
        tokens[0]
    );
    assert_eq!(best, Some(instant(AT)));
}

#[test]
fn a_revocation_wins_over_a_good_answer() {
    // OCSP says good, a complete CRL lists the signer.
    let anchors = [recognized(ROOT)];
    let (decision, status) = Case::new(B_LT_CONFLICTING, &anchors)
        .run(|found| (found.decision(), found.signer_status()))
        .expect("the decision completes");
    assert_ne!(decision, Decision::Passed);
    assert!(
        !matches!(
            status,
            Some(Status::NotRevoked { .. } | Status::NotIssued { .. })
        ),
        "{status:?}"
    );
}

/// `xml` with one base64 character of the `ordinal`-th token changed, far
/// enough in to land in signed content.
fn tampered_token(xml: &str, ordinal: usize) -> String {
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = xml.match_indices(open).nth(ordinal).expect("token").0 + open.len();
    let at = start + 400;
    let replacement = if &xml[at..=at] == "A" { "B" } else { "A" };
    format!("{}{replacement}{}", &xml[..at], &xml[at + 1..])
}

#[test]
fn a_changed_token_proves_nothing_and_leaves_the_signature() {
    let anchors = [recognized(ROOT)];
    let xml = tampered_token(B_LT, 0);
    let (decision, best, tokens, unread) = Case::new(&xml, &anchors)
        .run(|found| {
            (
                found.decision(),
                found.best_signature_time(),
                found.tokens().to_vec(),
                found.unread().is_some(),
            )
        })
        .expect("the decision completes");
    assert_eq!(best, Some(instant(AT)));
    // The signature passes on its fresh status without any proof of time.
    assert_eq!(decision, Decision::Passed);
    assert!(!unread);
    assert_eq!(tokens[0].integrity(), TokenIntegrity::Rejected);
    assert_eq!(
        tokens[0].current(),
        Some(Decision::Finding(SubIndication::FormatFailure))
    );
}

#[test]
fn an_unreadable_token_leaves_the_others_in_use() {
    // The signature timestamp is broken; the archive timestamp still proves
    // the time of the signature.
    let anchors = [recognized(ROOT)];
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = B_LTA.find(open).expect("a token") + open.len();
    // No DER, and no Base64.
    for broken in ["AAAA", "****"] {
        let xml = format!("{}{broken}{}", &B_LTA[..start], &B_LTA[start + 4..]);
        let (roles, integrity, unread) = Case::new(&xml, &anchors)
            .run(|found| {
                let tokens = found.tokens();
                (
                    tokens.iter().map(TokenDecision::role).collect::<Vec<_>>(),
                    tokens[0].integrity(),
                    matches!(found.unread(), Some(ValidationError::Tokens(_))),
                )
            })
            .expect("the decision completes");
        assert_eq!(roles, [TimestampRole::Archive], "{broken}");
        // Its imprint covers the signature timestamp as it was.
        assert_eq!(integrity, TokenIntegrity::ImprintMismatch);
        assert!(unread, "the refused reading is reported");
    }
}

#[test]
fn a_token_answers_to_the_constraints_on_its_own_hash() {
    // Every token of the fixture is signed over SHA-256. A constraint on
    // suites is one on the signature, so it says nothing of the tokens.
    let anchors = [recognized(ROOT)];
    let sha384 = Admitted {
        digests: &[DigestAlgorithm::Sha384],
        signatures: &[SignatureAlgorithm::RsaSha384],
        ..ADMITTED
    };
    let no_suite = Admitted {
        signatures: &[],
        ..ADMITTED
    };
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    for (algorithms, expected) in [
        (ADMITTED, Decision::Passed),
        (sha384, refused),
        (no_suite, Decision::Passed),
    ] {
        let case = Case {
            algorithms,
            ..Case::new(B_LT, &anchors)
        };
        let current = case
            .run(|found| found.tokens()[0].current())
            .expect("the decision completes");
        assert_eq!(current, Some(expected), "{algorithms:?}");
    }
}

#[test]
#[cfg(feature = "produce")]
fn a_token_answers_to_the_constraints_on_the_hash_of_its_imprint() {
    // The imprint alone ties a token to what it stamps (RFC 3161 §2.4.2). The
    // session admits SHA-512, and the policy that judges algorithms may not.
    let stamping = issued::der(issued::STAMPING);
    let anchors = [recognized(ROOT), recognized(&stamping)];
    let open = "<xades:EncapsulatedTimeStamp>";
    let (before, rest) = B_LT.split_once(open).expect("a token");
    let after = &rest[rest.find('<').expect("a closed token")..];
    let xml = format!("{before}{open}{}{after}", issued::SHA512_IMPRINT);
    let both = Admitted {
        digests: &[DigestAlgorithm::Sha256, DigestAlgorithm::Sha512],
        ..ADMITTED
    };
    // The token is signed over SHA-256. A list of methods that names its own
    // admits that one, whatever hashes are admitted elsewhere, and says
    // nothing of the imprint.
    let sha512 = Admitted {
        digests: &[DigestAlgorithm::Sha512],
        signatures: &[SignatureAlgorithm::RsaSha512],
        ..ADMITTED
    };
    let listing = |algorithms| Admitted {
        certificates: Some(&[X509SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256)]),
        ..algorithms
    };
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    for (algorithms, expected, is_proven) in [
        (both, Decision::Passed, true),
        (ADMITTED, refused, false),
        (sha512, refused, false),
        (listing(sha512), Decision::Passed, true),
        (listing(ADMITTED), refused, false),
    ] {
        let case = Case {
            algorithms,
            ..Case::new(&xml, &anchors)
        };
        let (integrity, current, best) = case
            .run(|found| {
                let token = found.tokens()[0];
                let best = found.best_signature_time();
                (token.integrity(), token.current(), best)
            })
            .expect("the decision completes");
        assert_eq!(integrity, TokenIntegrity::Intact);
        assert_eq!(current, Some(expected), "{algorithms:?}");
        let before = best.is_some_and(|best| best < instant(AT));
        assert_eq!(before, is_proven, "{algorithms:?}");
    }
}

#[test]
fn certificates_and_revocation_data_answer_to_the_list_of_their_methods() {
    // EN 319 102-1 V1.4.1 §5.2.8.4 judges the algorithms of every certificate
    // and revocation status used. All of the fixture are `sha256WithRSA`,
    // which a policy can refuse there and admit in the signature itself.
    let anchors = [recognized(ROOT)];
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    let [sha256, sha384] =
        [DigestAlgorithm::Sha256, DigestAlgorithm::Sha384].map(X509SignatureAlgorithm::RsaPkcs1v15);
    for (certificates, expected) in [
        (&[sha256][..], Decision::Passed),
        (&[sha384], refused),
        (&[], refused),
    ] {
        let case = Case {
            algorithms: Admitted {
                certificates: Some(certificates),
                ..ADMITTED
            },
            ..Case::new(B_LT, &anchors)
        };
        assert_eq!(case.decision(), expected, "{certificates:?}");
    }
}

#[test]
fn revocation_lists_of_key_info_are_evidence() {
    let anchors = [recognized(ROOT)];
    let open = "<xades:EncapsulatedCRLValue>";
    let mut lists = String::new();
    for rest in B_LT.split(open).skip(1) {
        let end = rest.find('<').expect("a closed value");
        lists.push_str("<ds:X509CRL>");
        lists.push_str(&rest[..end]);
        lists.push_str("</ds:X509CRL>");
    }
    let end = "</ds:X509Data>";
    let carried = B_T.replacen(end, &format!("{lists}{end}"), 1);
    let status = |xml| {
        Case::new(xml, &anchors)
            .run(signer_status)
            .expect("the decision completes")
    };
    assert_eq!(status(B_T), Some(Status::NoEvidence));
    let found = status(&carried);
    assert!(
        matches!(found, Some(Status::NotRevoked { .. })),
        "{found:?}"
    );
    // One that is no CRL states nothing.
    let broken = B_T.replacen(end, &format!("<ds:X509CRL>AAAA</ds:X509CRL>{end}"), 1);
    assert_eq!(status(&broken), Some(Status::NoEvidence));
}

#[test]
fn an_unreadable_token_is_reported_beside_the_decision() {
    // The first token is no longer DER, so no timestamp is used; the values
    // the signature embeds do not depend on it and still decide the signer.
    let anchors = [recognized(ROOT)];
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = B_LT.find(open).expect("a token") + open.len();
    let xml = format!("{}AAAA{}", &B_LT[..start], &B_LT[start + 4..]);
    let (decision, best, tokens, unread) = Case::new(&xml, &anchors)
        .run(|found| {
            (
                found.decision(),
                found.best_signature_time(),
                found.tokens().len(),
                matches!(found.unread(), Some(ValidationError::Tokens(_))),
            )
        })
        .expect("the decision completes");
    assert_eq!(best, Some(instant(AT)));
    assert_eq!(decision, Decision::Passed);
    assert_eq!(tokens, 0);
    assert!(unread, "the refused reading is reported");
}

#[test]
fn an_unreadable_signature_timestamp_is_still_held_to_the_delay() {
    // §5.5.4 step 5 applies to a signature that has a signature timestamp. One
    // that does not read proves no time, and its absence cannot be claimed.
    let anchors = [recognized(ROOT)];
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = B_LT.find(open).expect("a token") + open.len();
    // A token that is no DER, and a property without its fields.
    let undecodable = format!("{}AAAA{}", &B_LT[..start], &B_LT[start + 4..]);
    for xml in [undecodable, with_empty_timestamp(B_LT)] {
        let under = |timestamp_delay| {
            let mut case = Case::new(&xml, &anchors);
            case.constraints.max_timestamp_delay = timestamp_delay;
            case.run(|found| (found.decision(), found.best_signature_time()))
                .expect("the decision completes")
        };
        let late = Decision::Finding(SubIndication::SigConstraintsFailure);
        let now = Some(instant(AT));
        assert_eq!(under(None), (Decision::Passed, now));
        assert_eq!(under(Some(Duration::ZERO)), (late, now));
    }
}

/// `xml` with an empty property in place of its signature timestamp.
fn with_empty_timestamp(xml: &str) -> String {
    let close = "</xades:SignatureTimeStamp>";
    let start = xml.find("<xades:SignatureTimeStamp").expect("a timestamp");
    let end = xml.find(close).expect("its end") + close.len();
    let empty = "<xades:SignatureTimeStamp Id=\"ts\"/>";
    [&xml[..start], empty, &xml[end..]].concat()
}

#[test]
fn a_malformed_property_leaves_the_timestamps_beside_it() {
    let anchors = [recognized(ROOT)];
    let found = |xml: &str| {
        Case::new(xml, &anchors)
            .run(|found| {
                let tokens = found.tokens().iter();
                (
                    tokens
                        .map(|token| (token.role(), token.integrity()))
                        .collect::<Vec<_>>(),
                    found.unread_timestamps().to_vec(),
                    found.unread().is_some(),
                )
            })
            .expect("the decision completes")
    };
    let (signature, archive) = (TimestampRole::Signature, TimestampRole::Archive);
    // The archive timestamp covers the signature timestamp as it was.
    let changed = (archive, TokenIntegrity::ImprintMismatch);
    let one = with_empty_timestamp(B_LTA);
    assert_eq!(found(&one), (vec![changed], vec![signature], true));
    // Several, each with a fault of its own.
    let open = "<xades:UnsignedSignatureProperties>";
    let added = "<xades:SignatureTimeStamp>text</xades:SignatureTimeStamp>\
         <xades:SignatureTimeStamp><xades:Other/></xades:SignatureTimeStamp>";
    let several = one.replacen(open, &format!("{open}{added}"), 1);
    assert_eq!(found(&several), (vec![changed], vec![signature; 3], true));
    // Neither is a timestamp lost to a property that is none.
    let open = "<xades:CertificateValues>";
    let values = B_LT.replacen(open, &format!("{open}<xades:Other/>"), 1);
    let intact = (signature, TokenIntegrity::Intact);
    assert_eq!(found(&values), (vec![intact], vec![], true));
}

#[test]
fn timestamps_that_cannot_be_told_apart_are_still_there() {
    // Two groups of unsigned properties: which one holds is not known, so no
    // timestamp is read, and the signature is not one without any.
    let anchors = [recognized(ROOT)];
    let close = "</xades:UnsignedSignatureProperties>";
    let group = "<xades:UnsignedSignatureProperties><xades:SignatureTimeStamp/>\
         </xades:UnsignedSignatureProperties>";
    let xml = B_LT.replacen(close, &format!("{close}{group}"), 1);
    let (tokens, unread) = Case::new(&xml, &anchors)
        .run(|found| (found.tokens().len(), found.unread_timestamps().to_vec()))
        .expect("the decision completes");
    assert_eq!(tokens, 0);
    assert_eq!(unread, [TimestampRole::Signature; 2]);
}

#[test]
fn an_embedded_value_that_does_not_read_costs_only_itself() {
    // One CRL or OCSP answer is no longer DER: the others keep their places,
    // and what the lost one alone answered is open.
    let anchors = [recognized(ROOT)];
    for open in [
        "<xades:EncapsulatedX509Certificate>",
        "<xades:EncapsulatedCRLValue>",
        "<xades:EncapsulatedOCSPValue>",
    ] {
        let start = B_LT.find(open).expect("a value") + open.len();
        let xml = format!("{}AAAA{}", &B_LT[..start], &B_LT[start + 4..]);
        let (tokens, signer, unread) = Case::new(&xml, &anchors)
            .run(|found| {
                (
                    found.tokens().len(),
                    found.signer().is_some(),
                    matches!(found.unread(), Some(ValidationError::Material(_))),
                )
            })
            .expect("the decision completes");
        assert_eq!(tokens, 1, "{open}");
        assert!(signer && unread, "{open}");
    }
}

/// One DER value with its length octets.
fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len().to_be_bytes();
    let first = length.iter().position(|byte| *byte != 0).unwrap_or(7);
    let mut value = vec![tag];
    if contents.len() >= 128 {
        value.push(0x80 | u8::try_from(length.len() - first).expect("a short length"));
    }
    value.extend_from_slice(&length[first..]);
    value.extend_from_slice(contents);
    value
}

/// A CRL with `entries` revoked serial numbers and a signature of no key.
fn long_crl(entries: u32) -> Vec<u8> {
    // sha256WithRSAEncryption with its NULL parameters.
    let algorithm = der(
        0x30,
        b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00",
    );
    let name = der(0x06, b"\x55\x04\x03");
    let attribute = der(0x30, &[name, der(0x0c, b"Long CRL")].concat());
    let revoked: Vec<u8> = (0..entries)
        .flat_map(|serial| {
            let serial = der(0x02, &(0x0100_0000 + serial).to_be_bytes());
            der(0x30, &[serial, der(0x17, b"260101000000Z")].concat())
        })
        .collect();
    let list = [
        der(0x02, &[1]),
        algorithm.clone(),
        der(0x30, &der(0x31, &attribute)),
        der(0x17, b"260101000000Z"),
        der(0x17, b"280101000000Z"),
        der(0x30, &revoked),
    ]
    .concat();
    der(
        0x30,
        &[der(0x30, &list), algorithm, der(0x03, &[0, 0])].concat(),
    )
}

#[test]
fn an_embedded_crl_is_read_up_to_the_policy_ceiling() {
    // National CAs publish CRLs of a hundred thousand entries and signatures
    // embed them. Reading one is bounded by the certificate work the policy
    // admits, not by a lower limit of the decoder.
    let anchors = [recognized(ROOT)];
    let open = "<xades:EncapsulatedCRLValue>";
    let at = B_LT.find(open).expect("a CRL");
    let value = structured_base64::STANDARD
        .encode(&long_crl(150_000))
        .expect("the CRL encodes");
    let close = "</xades:EncapsulatedCRLValue>";
    let xml = [&B_LT[..at], open, &value, close, &B_LT[at..]].concat();
    let (decision, unread) = Case::new(&xml, &anchors)
        .run(|found| (found.decision(), found.unread().is_some()))
        .expect("the decision completes");
    assert_eq!(decision, Decision::Passed);
    assert!(!unread);
}

/// Every `XAdES` value of `xml` in an element `name`, decoded.
fn embedded(xml: &str, name: &str) -> Vec<Vec<u8>> {
    let (open, close) = (format!("<xades:{name}>"), format!("</xades:{name}>"));
    xml.split(&open)
        .skip(1)
        .map(|rest| {
            let value: String = rest
                .split(&close)
                .next()
                .expect("a closed element")
                .split_ascii_whitespace()
                .collect();
            structured_base64::STANDARD
                .decode(value.as_bytes())
                .expect("a base64 value")
        })
        .collect()
}

fn slices(values: &[Vec<u8>]) -> Vec<&[u8]> {
    values.iter().map(Vec::as_slice).collect()
}

#[test]
fn signed_properties_that_are_not_read_never_leave_a_pass() {
    // Target and QualifyingProperties itself are outside the signature, so
    // anyone can change them. The signed certificate reference is then out of
    // reach, and KeyInfo, which nothing signs either, must not replace it.
    // The caller holds every status, so nothing else keeps the decision open.
    let anchors = [recognized(ROOT)];
    let held = [
        "EncapsulatedX509Certificate",
        "EncapsulatedCRLValue",
        "EncapsulatedOCSPValue",
    ]
    .map(|name| embedded(B_LT, name));
    let held = held.each_ref().map(|values| slices(values));
    let held = held.each_ref().map(Vec::as_slice);
    for (from, to) in [
        ("Target=\"#sig\"", "Target=\"#other\""),
        ("xades:QualifyingProperties", "xades:Unqualified"),
    ] {
        let xml = B_LT.replace(from, to);
        assert_ne!(xml, B_LT);
        let case = Case {
            held,
            ..Case::new(&xml, &anchors)
        };
        assert_eq!(
            case.decision(),
            Decision::Finding(SubIndication::NoSigningCertificateFound),
            "{to}"
        );
    }
}

#[test]
fn a_signature_whose_key_is_not_found_has_no_signer() {
    // EN 319 102-1 §5.2.3: a certificate no key was taken from verified
    // nothing, so it is not known to be the signer's.
    let anchors = [recognized(ROOT)];
    let case = Case {
        resolves_key: false,
        ..Case::new(B_LT, &anchors)
    };
    let (decision, signer) = case
        .run(|found| (found.decision(), found.signer().is_some()))
        .expect("the decision completes");
    assert_eq!(
        decision,
        Decision::Finding(SubIndication::NoSigningCertificateFound)
    );
    assert!(!signer);
}

#[test]
fn a_timestamp_whose_input_cannot_be_formed_is_rejected() {
    // An empty CanonicalizationMethod names no algorithm, so the imprint of
    // this one token cannot be checked. The signature is decided without it.
    let anchors = [recognized(ROOT)];
    let property = B_T.find("<xades:SignatureTimeStamp").expect("a timestamp");
    let method = "Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"";
    let xml = [
        &B_T[..property],
        &B_T[property..].replacen(method, "Algorithm=\"\"", 1),
    ]
    .concat();
    assert_ne!(xml, B_T);
    let (tokens, best, faults) = Case::new(&xml, &anchors)
        .run(|found| {
            let faults: Vec<_> = found
                .token_faults()
                .iter()
                .map(|fault| (fault.token(), format!("{:?}", fault.cause())))
                .collect();
            (found.tokens().to_vec(), found.best_signature_time(), faults)
        })
        .expect("the decision completes");
    assert_eq!(tokens[0].integrity(), TokenIntegrity::Rejected);
    assert_eq!(best, Some(instant(AT)));
    assert_eq!(faults.len(), 1);
    assert_eq!(faults[0].0, 0);
    assert!(
        faults[0].1.contains("UnsupportedAlgorithm { uri: \"\" }"),
        "{faults:?}"
    );
}

/// `B_T` with its own token repeated in a timestamp named `name` over the
/// signature and its references, which stamps more than that token does.
fn extended_with(names: &[&str]) -> String {
    let (open, close) = ("<xades:SignatureTimeStamp", "</xades:SignatureTimeStamp>");
    let start = B_T.find(open).expect("a timestamp");
    let end = B_T.find(close).expect("its end") + close.len();
    let property = &B_T[start..end];
    let added: String = names
        .iter()
        .map(|name| {
            property
                .replace("xades:SignatureTimeStamp Id=\"ts\"", name)
                .replace(
                    "/xades:SignatureTimeStamp",
                    &format!("/{}", name.split(' ').next().expect("a name")),
                )
        })
        .collect();
    [&B_T[..end], &added, &B_T[end..]].concat()
}

#[test]
fn an_unreadable_timestamp_still_says_which_names_are_read() {
    // The signature uses both kinds of names whether the V2 property reads or
    // not, so the original one stays unsupported when the V2 token is no DER.
    let xml = extended_with(&[
        "xades:SigAndRefsTimeStamp",
        "v141:SigAndRefsTimeStampV2 xmlns:v141=\"http://uri.etsi.org/01903/v1.4.1#\"",
    ]);
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = xml.rfind(open).expect("the V2 token") + open.len();
    let xml = format!("{}AAAA{}", &xml[..start], &xml[start + 4..]);
    let anchors = [recognized(ROOT)];
    let found = |syntax| {
        Case {
            syntax,
            ..Case::new(&xml, &anchors)
        }
        .run(|found| {
            let tokens = found.tokens().iter().map(TokenDecision::role);
            (
                tokens.collect::<Vec<_>>(),
                found.unread_timestamps().to_vec(),
                found.unsupported_timestamps().len(),
            )
        })
        .expect("the decision completes")
    };
    let (signature, references) = (
        TimestampRole::Signature,
        TimestampRole::SignatureAndReferences,
    );
    for syntax in [
        XadesSyntax::WithHistoricalVocabularies,
        XadesSyntax::En319132,
    ] {
        assert_eq!(found(syntax), (vec![signature], vec![references], 1));
    }
}

#[test]
fn timestamps_unreadable_in_both_vocabularies_leave_the_readable_one() {
    // Beside a V2 property the original name is not read, so that one is
    // unsupported whatever its own fault, and the V2 one is unread.
    const ORIGINAL: &str = "xades:SigAndRefsTimeStamp";
    const V2: &str = "v141:SigAndRefsTimeStampV2 xmlns:v141=\"http://uri.etsi.org/01903/v1.4.1#\"";
    let damaged = |xml: &str, name: &str, fault| {
        let property = format!("<{name}>");
        let start = xml.find(&property).expect("the property") + property.len();
        if fault == "malformed" {
            return format!("{}<xades:Other/>{}", &xml[..start], &xml[start..]);
        }
        let open = "<xades:EncapsulatedTimeStamp>";
        let token = xml[start..].find(open).expect("its token") + start + open.len();
        format!("{}AAAA{}", &xml[..token], &xml[token + 4..])
    };
    let faults = ["undecodable", "malformed"];
    let anchors = [recognized(ROOT)];
    let (signature, references) = (
        TimestampRole::Signature,
        TimestampRole::SignatureAndReferences,
    );
    for original in faults {
        for current in faults {
            let xml = damaged(&extended_with(&[ORIGINAL, V2]), ORIGINAL, original);
            let xml = damaged(&xml, V2, current);
            let found = Case {
                syntax: XadesSyntax::WithHistoricalVocabularies,
                ..Case::new(&xml, &anchors)
            }
            .run(|found| {
                let tokens = found.tokens().iter();
                (
                    tokens
                        .map(|token| (token.role(), token.integrity()))
                        .collect::<Vec<_>>(),
                    found.unread_timestamps().to_vec(),
                    found.unsupported_timestamps().len(),
                )
            });
            let found = found.map_err(|error| error.to_string());
            assert_eq!(
                found,
                Ok((
                    vec![(signature, TokenIntegrity::Intact)],
                    vec![references],
                    1
                )),
                "{original} original, {current} V2"
            );
        }
    }
}

#[test]
fn a_timestamp_over_references_is_checked_or_named_never_dropped() {
    // An EN 319 132-1 signature extended with the names of TS 101 903 V1.4.2
    // §7.5. The signature has no references to stamp, so a timestamp that is
    // read is rejected for the one its own vocabulary requires; where the
    // policy does not admit the older names, or both kinds occur, the
    // decision names the timestamp instead.
    const ORIGINAL: &str = "xades:SigAndRefsTimeStamp";
    const CURRENT: &str =
        "v141:SigAndRefsTimeStampV2 xmlns:v141=\"http://uri.etsi.org/01903/v1.4.1#\"";
    let anchors = [recognized(ROOT)];
    let found = |names: &[&str], syntax| {
        Case {
            syntax,
            ..Case::new(&extended_with(names), &anchors)
        }
        .run(|found| {
            let tokens: Vec<_> = found
                .tokens()
                .iter()
                .map(|token| (token.role(), token.integrity()))
                .collect();
            let causes: Vec<_> = found
                .token_faults()
                .iter()
                .map(|fault| (fault.token(), format!("{:?}", fault.cause())))
                .collect();
            (tokens, causes, found.unsupported_timestamps().len())
        })
        .expect("the decision completes")
    };
    let signature = (TimestampRole::Signature, TokenIntegrity::Intact);
    let references = (
        TimestampRole::SignatureAndReferences,
        TokenIntegrity::Rejected,
    );
    let (strict, wide) = (
        XadesSyntax::En319132,
        XadesSyntax::WithHistoricalVocabularies,
    );
    let (older, newer) = (
        "local: \"CompleteCertificateRefs\"",
        "local: \"CompleteCertificateRefsV2\"",
    );
    for (names, syntax, required, unsupported) in [
        (&[ORIGINAL][..], strict, None, 1),
        (&[ORIGINAL], wide, Some(older), 0),
        (&[CURRENT], strict, Some(newer), 0),
        (&[CURRENT], wide, Some(newer), 0),
        (&[ORIGINAL, CURRENT], wide, Some(newer), 1),
    ] {
        let (tokens, causes, named) = found(names, syntax);
        let case = format!("{names:?} {syntax:?}: {causes:?}");
        assert_eq!(named, unsupported, "{case}");
        let Some(required) = required else {
            assert_eq!(tokens, [signature], "{case}");
            continue;
        };
        assert_eq!(tokens, [signature, references], "{case}");
        assert_eq!(causes.len(), 1, "{case}");
        assert_eq!(causes[0].0, 1, "{case}");
        assert!(causes[0].1.contains(required), "{case}");
    }
}

#[test]
fn a_historical_vocabulary_is_read_only_where_the_policy_admits_it() {
    // ETSI TS 101 903 V1.2.2. One fixture's signed SigningCertificate names
    // the signer, the other's names the root: read, the second identifies no
    // signer (EN 319 102-1 §5.2.3); a policy that does not read the
    // vocabulary sees the KeyInfo certificate alone.
    let anchors = [recognized(TS101903_ROOT)];
    let found = |xml, syntax| {
        Case {
            syntax,
            root: TS101903_ROOT,
            ..Case::new(xml, &anchors)
        }
        .run(|found| (found.signer().is_some(), found.claimed_time().is_some()))
        .expect("the decision completes")
    };
    let named = include_str!("fixtures/ts101903/signing-certificate.xml");
    let other = include_str!("fixtures/ts101903/other-certificate.xml");
    let protected = include_str!("fixtures/ts101903/key-info.xml");
    for syntax in [
        XadesSyntax::WithTs101903V122,
        XadesSyntax::WithHistoricalVocabularies,
    ] {
        assert_eq!(found(named, syntax), (true, true));
        assert_eq!(found(other, syntax), (false, true));
        assert!(found(protected, syntax).0);
    }
    for xml in [named, other, protected] {
        assert_eq!(found(xml, XadesSyntax::En319132), (true, false));
    }
}

/// An enveloped signature whose signed properties claim `time`.
#[cfg(feature = "produce")]
fn claiming(time: &str) -> String {
    let [signer, issuer] = [CONTENT_SIGNER, CONTENT_INTERMEDIATE].map(|der| {
        let text = structured_base64::STANDARD.encode(der);
        text.expect("a short certificate")
    });
    let template = format!(
        "<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Signature Id=\"sig\">\
         <ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         {RSA_SHA256}<ds:Reference URI=\"\"><ds:Transforms><ds:Transform \
         Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue/></ds:Reference><ds:Reference URI=\"#signed\" \
         Type=\"http://uri.etsi.org/01903#SignedProperties\"><ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>\
         <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{signer}</ds:X509Certificate>\
         <ds:X509Certificate>{issuer}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
         <ds:Object><xades:QualifyingProperties \
         xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\" Target=\"#sig\">\
         <xades:SignedProperties Id=\"signed\"><xades:SignedSignatureProperties>\
         <xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert>\
         <xades:CertDigest><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue>MjAKJI2xvz9+Im/QHwtBQMfRr7NvXdI2UanV9ElJF/Q=</ds:DigestValue>\
         </xades:CertDigest></xades:Cert></xades:SigningCertificateV2>\
         </xades:SignedSignatureProperties>\
         </xades:SignedProperties></xades:QualifyingProperties></ds:Object>\
         </ds:Signature></doc>",
    );
    let key = RsaSigningKey::from_pkcs8_pem(CONTENT_KEY).expect("the fixture key");
    let output = SignContext::new(&key).sign_template(&template);
    output.expect("the template signs").output
}

#[test]
#[cfg(feature = "produce")]
fn a_claimed_signing_time_keeps_its_calendar_label() {
    // XML Schema 1.0 Part 2 §3.2.7 and appendix D.1: an hour of 24 ends the
    // day, a second of 60 is its own label and not the next minute, a year has
    // four digits or more, and a time without a timezone names no instant.
    let anchors = [recognized(CONTENT_ROOT)];
    let inserted = Instant::leap_after(1_798_761_599, 500_000_000);
    for (written, expected) in [
        ("2026-10-18T22:00:00Z", Some(instant(1_792_360_800))),
        ("2026-10-18T24:00:00+02:00", Some(instant(1_792_360_800))),
        (
            "1969-12-31T23:59:59.1234567899Z",
            Instant::new(-1, 123_456_789),
        ),
        ("2026-12-31T23:59:60.5Z", inserted),
        ("2027-01-01T01:59:60.5+02:00", inserted),
        ("2026-10-18T22:00:60Z", None),
        ("2026-10-18T22:00:00", None),
        ("10000-01-01T00:00:00Z", Some(instant(253_402_300_800))),
        // The first and the last second an instant can name, and the next one.
        ("-292277022658-01-27T08:29:52Z", Some(instant(i64::MIN))),
        ("292277026596-12-04T15:30:07Z", Some(instant(i64::MAX))),
        ("292277026596-12-04T15:30:08Z", None),
        ("9223372036854775807-01-01T00:00:00Z", None),
    ] {
        let claimed = Case {
            root: CONTENT_ROOT,
            ..Case::new(&claiming(written), &anchors)
        }
        .run(|found| (found.signer().is_some(), found.claimed_time()));
        let claimed = claimed.expect("the decision completes");
        assert_eq!(claimed, (true, expected), "{written}");
    }
}

#[test]
fn a_changed_signed_object_fails_its_hash() {
    // XMLDSig core §3.2: the value still verifies, a reference does not.
    let anchors = [recognized(ROOT)];
    let xml = B_LT.replacen("<xades:SigningTime>2026", "<xades:SigningTime>2025", 1);
    assert_ne!(xml, B_LT);
    let decision = Case::new(&xml, &anchors).decision();
    assert_eq!(decision, Decision::Finding(SubIndication::HashFailure));
}

#[test]
fn a_changed_signature_value_is_a_crypto_failure() {
    // The key verifies nothing, so no token is judged and the signer is known
    // from the signed references alone.
    let anchors = [recognized(ROOT)];
    let open = B_LT.find("<ds:SignatureValue").expect("a value");
    let at = open + B_LT[open..].find('>').expect("its start tag") + 60;
    let replacement = if &B_LT[at..=at] == "A" { "B" } else { "A" };
    let xml = format!("{}{replacement}{}", &B_LT[..at], &B_LT[at + 1..]);
    let (decision, signer) = Case::new(&xml, &anchors)
        .run(|found| (found.decision(), found.signer().is_some()))
        .expect("the decision completes");
    assert_eq!(decision, Decision::Finding(SubIndication::SigCryptoFailure));
    assert!(signer);
}

#[test]
fn a_detached_object_that_is_not_supplied_is_missing_not_changed() {
    let anchors = [recognized(ROOT)];
    let decided = |detached| {
        Case {
            detached,
            ..Case::new(B_LT_DETACHED, &anchors)
        }
        .decision()
    };
    let missing = Decision::Finding(SubIndication::SignedDataNotFound);
    let changed = Decision::Finding(SubIndication::HashFailure);
    assert_eq!(decided(None), missing);
    assert_eq!(decided(Some(b"another text")), changed);
    assert_eq!(decided(Some(DETACHED)), Decision::Passed);
}

#[test]
fn an_object_of_a_processed_manifest_is_a_signed_object() {
    // EN 319 132-1 V1.3.1 §5.2.8.2 counts what a signed Manifest refers to
    // among the signed data objects, and EN 319 102-1 V1.4.1 §5.2.7.4 has each
    // of them obtained and compared.
    let anchors = [recognized(ROOT)];
    let decided = |detached, manifests, references| {
        Case {
            detached,
            manifests,
            references,
            ..Case::new(B_LT_MANIFEST, &anchors)
        }
        .decision()
    };
    let processed = |detached| decided(detached, ManifestProcessing::Process, UriTypeSet::ALL);
    let finding = Decision::Finding;
    assert_eq!(processed(Some(DETACHED)), Decision::Passed);
    assert_eq!(
        processed(Some(b"another text")),
        finding(SubIndication::HashFailure)
    );
    assert_eq!(processed(None), finding(SubIndication::SignedDataNotFound));
    // The policy refuses how the Manifest names the object.
    assert_eq!(
        decided(
            Some(DETACHED),
            ManifestProcessing::Process,
            UriTypeSet::SAME_DOCUMENT
        ),
        finding(SubIndication::SigConstraintsFailure)
    );
    // A policy that leaves Manifests alone decides on `SignedInfo` alone.
    assert_eq!(
        decided(
            Some(b"another text"),
            ManifestProcessing::Ignore,
            UriTypeSet::ALL
        ),
        Decision::Passed
    );
}

/// `rsa-sha256` as a `SignatureMethod`.
#[cfg(feature = "produce")]
const RSA_SHA256: &str =
    "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>";

/// A signature by `method` over a `Manifest` that names `detached.txt` by its
/// SHA-512 digest. Its own reference uses SHA-256.
#[cfg(feature = "produce")]
fn over_a_sha512_manifest(method: &str) -> String {
    over_a_manifest_by(method, [CONTENT_SIGNER, CONTENT_INTERMEDIATE])
}

/// The same with these certificates, where the first one is of the same key.
#[cfg(feature = "produce")]
fn over_a_manifest_by(method: &str, certificates: [&[u8]; 2]) -> String {
    let key = RsaSigningKey::from_pkcs8_pem(CONTENT_KEY).expect("the fixture key");
    over_a_manifest_with(&key, method, certificates)
}

/// The same with a key of its own.
#[cfg(feature = "produce")]
fn over_a_manifest_with(key: &dyn SigningKey, method: &str, certificates: [&[u8]; 2]) -> String {
    over_a_manifest_in(&SignContext::new(key), method, certificates)
}

/// The same under the policy of `signing`.
#[cfg(feature = "produce")]
fn over_a_manifest_in(signing: &SignContext<'_>, method: &str, certificates: [&[u8]; 2]) -> String {
    let certificate = |der: &[u8]| {
        let text = structured_base64::STANDARD.encode(der);
        let text = text.expect("a short certificate");
        format!("<ds:X509Certificate>{text}</ds:X509Certificate>")
    };
    let template = format!(
        "<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Signature><ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         {method}<ds:Reference URI=\"#manifest\" Type=\"http://www.w3.org/2000/09/xmldsig#Manifest\">\
         <ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         </ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>\
         <ds:KeyInfo><ds:X509Data>{}{}</ds:X509Data></ds:KeyInfo>\
         <ds:Object><ds:Manifest Id=\"manifest\"><ds:Reference URI=\"detached.txt\">\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/>\
         <ds:DigestValue>ihMagMmK8hAzA+28fMYKxTyNDPKqnQINKF39EuClVKR+BQQOTRF5SQ9KKu4wml22\
         Lttwu29G4hYY2bMA/B3Cdw==</ds:DigestValue></ds:Reference></ds:Manifest></ds:Object>\
         </ds:Signature></doc>",
        certificate(certificates[0]),
        certificate(certificates[1]),
    );
    let signed = signing.sign_template(&template);
    signed.expect("the template signs").output
}

/// The DER of each block of a PEM file, in order.
#[cfg(feature = "produce")]
fn pem_blocks(file: &str) -> Vec<Vec<u8>> {
    let blocks = file.split("-----BEGIN ").skip(1);
    let bodies = blocks.map(|block| block.split_once('\n').expect("a body").1);
    bodies.map(issued::der).collect()
}

/// A document signed by the key of [`issued::DSA_SIGNER`], with that
/// certificate and the one of its authority.
#[cfg(feature = "produce")]
fn signed_with_inherited_parameters(signer: &[u8], authority: &[u8]) -> String {
    let key = DsaSigningKey::from_pkcs8_encrypted_pem(issued::DSA_KEY, "secret123");
    let key = key.expect("the test key");
    let method = "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2009/xmldsig11#dsa-sha256\"/>";
    over_a_manifest_with(&key, method, [signer, authority])
}

#[cfg(feature = "produce")]
#[test]
fn a_bound_on_the_search_for_inherited_key_parameters_is_reported() {
    // The parameters of the signer's key are those of its issuer, and three
    // anchors have the issuer's name: three prospective chains. Where the
    // policy lets the search find fewer, the signer is not recognized, its
    // authority with the same key is taken for it, and that is not final. The
    // session itself has the one anchor.
    use issued::{DSA_AUTHORITY, DSA_NAMESAKE, DSA_NAMESAKE_TOO};
    let signer = issued::der(issued::DSA_SIGNER);
    let named = [DSA_AUTHORITY, DSA_NAMESAKE, DSA_NAMESAKE_TOO].map(issued::der);
    let xml = signed_with_inherited_parameters(&signer, &named[0]);
    let anchors = [0, 1, 2].map(|at| recognized(&named[at]));
    for (paths, found) in [(2, (true, false)), (3, (false, true))] {
        let searched = Case {
            root: &named[0],
            max_paths: Some(paths),
            ..Case::new(&xml, &anchors)
        }
        .run(|found| {
            let is_the_signer = found.signer() == Some(signer.as_slice());
            (found.is_truncated(), is_the_signer)
        });
        assert_eq!(searched.expect("the decision completes"), found, "{paths}");
    }
}

#[cfg(feature = "produce")]
#[test]
fn a_signer_that_inherits_its_key_parameters_is_the_signer() {
    // RFC 3279 §2.3.2 and RFC 5280 §6.1.4(e): the certificate of a DSA key may
    // leave out its parameters, which are then those of its issuer. The key
    // that verified the signature has them, and the constraints judge them. The
    // authority here has the same key, and is not the signer.
    use issued::{DSA_AUTHORITY, DSA_LIST, DSA_SIGNER};
    let [authority, signer, list] = [DSA_AUTHORITY, DSA_SIGNER, DSA_LIST].map(issued::der);
    let xml = signed_with_inherited_parameters(&signer, &authority);
    let found = Case {
        root: &authority,
        held: [&[], &[&list], &[]],
        algorithms: Admitted {
            signatures: &[SignatureAlgorithm::DsaSha256],
            certificates: Some(&[X509SignatureAlgorithm::Dsa(DigestAlgorithm::Sha1)]),
            ..ADMITTED
        },
        ..Case::new(&xml, &[recognized(&authority)])
    }
    .run(|found| (found.decision(), found.signer() == Some(signer.as_slice())));
    let found = found.expect("the decision completes");
    assert_eq!(found, (Decision::Passed, true));
}

/// What is decided of a signer under [`issued::ROLLOVER_OLD`] with the CRL of
/// the root, these of the authority and these further certificates of it.
#[cfg(feature = "produce")]
fn rolled_over(lists: &[&str], further: &[&str]) -> Decision {
    use issued::{ROLLOVER_OLD, ROLLOVER_ROOT, ROLLOVER_ROOT_LIST, ROLLOVER_SIGNER};
    let [root, authority, signer] = [ROLLOVER_ROOT, ROLLOVER_OLD, ROLLOVER_SIGNER].map(issued::der);
    let xml = over_a_manifest_by(RSA_SHA256, [&signer, &authority]);
    let lists = [ROLLOVER_ROOT_LIST].iter().chain(lists);
    let lists: Vec<_> = lists.map(|list| issued::der(list)).collect();
    let further: Vec<_> = further.iter().map(|one| issued::der(one)).collect();
    let lists: Vec<&[u8]> = lists.iter().map(Vec::as_slice).collect();
    let further: Vec<&[u8]> = further.iter().map(Vec::as_slice).collect();
    Case {
        root: &root,
        held: [&further, &lists, &[]],
        ..Case::new(&xml, &[recognized(&root)])
    }
    .decision()
}

#[cfg(feature = "produce")]
#[test]
fn an_authority_valid_for_longer_than_its_anchor_signs_lists() {
    // The anchor is an input of path validation and no member of the path
    // (RFC 5280 §6.1.1(d)), so its validity does not bound the authority's.
    let found = rolled_over(&[issued::ROLLOVER_OLD_LIST], &[]);
    assert_eq!(found, Decision::Passed);
}

#[cfg(feature = "produce")]
#[test]
fn a_list_by_the_next_key_of_the_authority_needs_no_ocsp_response() {
    // RFC 5280 §6.3.3(f): the certificate of the key that signed the CRL has a
    // path of its own to the same anchor. Only CRLs are there.
    use issued::{ROLLOVER_NEW, ROLLOVER_NEW_LIST};
    let found = rolled_over(&[ROLLOVER_NEW_LIST], &[ROLLOVER_NEW]);
    assert_eq!(found, Decision::Passed);
    // Without the certificate the CRL is no evidence.
    let unknown = rolled_over(&[ROLLOVER_NEW_LIST], &[]);
    let missing = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(unknown, Decision::Finding(missing));
}

#[cfg(feature = "produce")]
#[test]
fn a_superseded_list_does_not_hold_the_decision_to_its_issuer() {
    // EN 319 102-1 V1.4.1 §5.2.6.4 step 8 is about the revocation data used:
    // the latest list decides, and the certificate of the key that signed the
    // one before it has ended.
    use issued::{ROLLOVER_ENDED, ROLLOVER_ENDED_LIST, ROLLOVER_OLD_LIST};
    let both = rolled_over(&[ROLLOVER_ENDED_LIST, ROLLOVER_OLD_LIST], &[ROLLOVER_ENDED]);
    assert_eq!(both, Decision::Passed);
    let alone = rolled_over(&[ROLLOVER_ENDED_LIST], &[ROLLOVER_ENDED]);
    let ended = SubIndication::RevocationOutOfBoundsNoPoe;
    assert_eq!(alone, Decision::Finding(ended));
}

#[cfg(feature = "produce")]
#[test]
fn the_complete_list_of_a_delta_holds_the_decision_to_its_own_issuer() {
    // RFC 5280 §5.2.4 has one key sign both lists. An authority that renewed
    // its certificate with that key signed the complete list under the former
    // certificate and the delta under the next one. EN 319 102-1 V1.4.1
    // §5.2.6.4 step 8 is about the issuer of each of the data used.
    let blocks = pem_blocks(include_str!("fixtures/renewal.pem"));
    let [root, ended, next, lasting, signer, of_root, complete, delta] =
        [0, 1, 2, 3, 4, 5, 6, 7].map(|at| blocks[at].as_slice());
    let xml = over_a_manifest_by(RSA_SHA256, [signer, next]);
    let decided = |former, lists: &[&[u8]]| {
        Case {
            root,
            held: [&[former], lists, &[]],
            ..Case::new(&xml, &[recognized(root)])
        }
        .decision()
    };
    let both = [of_root, complete, delta];
    // The former certificate ended before the decision, or has not.
    assert_eq!(decided(lasting, &both), Decision::Passed);
    let out_of_bounds = Decision::Finding(SubIndication::RevocationOutOfBoundsNoPoe);
    assert_eq!(decided(ended, &both), out_of_bounds);
    // A delta says nothing without its complete list (RFC 5280 §5.2.4).
    let missing = Decision::Finding(SubIndication::CertificateChainGeneralFailure);
    assert_eq!(decided(lasting, &[of_root, delta]), missing);
}

#[cfg(feature = "produce")]
#[test]
fn the_policy_bounds_the_paths_a_decision_searches() {
    // The signer names an authority with two certificates, so two prospective
    // chains lead to the root before any signature is checked.
    use issued::{ROLLOVER_NEW, ROLLOVER_OLD, ROLLOVER_ROOT, ROLLOVER_SIGNER};
    let [root, old, new, signer] =
        [ROLLOVER_ROOT, ROLLOVER_OLD, ROLLOVER_NEW, ROLLOVER_SIGNER].map(issued::der);
    let xml = over_a_manifest_by(RSA_SHA256, [&signer, &old]);
    for (paths, found) in [(1, (true, 0)), (2, (false, 2))] {
        let searched = Case {
            root: &root,
            held: [&[&new], &[], &[]],
            max_paths: Some(paths),
            judges_chains: false,
            ..Case::new(&xml, &[recognized(&root)])
        }
        .run(|found| (found.is_truncated(), found.chains().len()));
        assert_eq!(searched.expect("the decision completes"), found, "{paths}");
    }
}

#[cfg(feature = "produce")]
#[test]
fn every_list_that_clears_the_signer_answers_to_the_constraints() {
    // RFC 5280 §6.3.3: each of the two lists is for some of the revocation
    // reasons, and only together do they clear the signer. The decision rests
    // on both (EN 319 102-1 V1.4.1 §5.5.4 step 10), and the second one is
    // signed with SHA-384.
    use issued::{AUTHORITY, FIRST_LIST, SECOND_LIST, SIGNER};
    let [authority, signer, first, second] =
        [AUTHORITY, SIGNER, FIRST_LIST, SECOND_LIST].map(issued::der);
    let xml = over_a_manifest_by(RSA_SHA256, [&signer, &authority]);
    let anchors = [recognized(&authority)];
    let judged = |lists: &[&[u8]], signatures: &[_]| {
        Case {
            root: &authority,
            held: [&[], lists, &[]],
            algorithms: Admitted {
                signatures,
                ..ADMITTED
            },
            ..Case::new(&xml, &anchors)
        }
        .decision()
    };
    let (sha256, sha384) = (SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha384);
    for lists in [[&first[..], &second[..]], [&second[..], &first[..]]] {
        assert_eq!(judged(&lists, &[sha256, sha384]), Decision::Passed);
        let refused = SubIndication::CryptoConstraintsFailureNoPoe;
        assert_eq!(judged(&lists, &[sha256]), Decision::Finding(refused));
    }
    for alone in [&first, &second] {
        let found = judged(&[alone], &[sha256, sha384]);
        let uncovered = SubIndication::Custom(Custom::RevocationReasonsUncovered);
        assert_eq!(found, Decision::Finding(uncovered));
    }
}

/// The decision where the only status of the signer is `answer`, by a responder
/// without `id-pkix-ocsp-nocheck`, and `list` is all there is about that.
#[cfg(feature = "produce")]
fn answered_by_a_delegate(
    answer: &str,
    list: Option<&str>,
    signatures: &[SignatureAlgorithm],
) -> Decision {
    use issued::{RESPONDER_AUTHORITY, RESPONDER_SIGNER};
    let [authority, signer, answer] =
        [RESPONDER_AUTHORITY, RESPONDER_SIGNER, answer].map(issued::der);
    let list = list.map(issued::der);
    let xml = over_a_manifest_by(RSA_SHA256, [&signer, &authority]);
    Case {
        root: &authority,
        held: [&[], list.as_deref().as_slice(), &[&answer]],
        algorithms: Admitted {
            signatures,
            ..ADMITTED
        },
        ..Case::new(&xml, &[recognized(&authority)])
    }
    .decision()
}

#[cfg(feature = "produce")]
#[test]
fn a_list_that_clears_a_delegated_responder_makes_its_answer_usable() {
    // RFC 6960 §4.2.2.2.1: the authority may have the status of its responder
    // checked instead of exempting it. What counts is when the response was
    // produced: the list has ended by the validation time. The decision rests
    // on that list too, which is signed with SHA-384 (EN 319 102-1 V1.4.1
    // §5.5.4 step 10).
    use SignatureAlgorithm::{EcdsaSha256, EcdsaSha384, RsaSha256};
    use issued::{RESPONDER_ANSWER, RESPONDER_CLEAR, RESPONDER_REVOKED, RESPONDER_REVOKED_LATER};
    let every = [RsaSha256, EcdsaSha256, EcdsaSha384];
    let judged =
        |list, signatures: &[_]| answered_by_a_delegate(RESPONDER_ANSWER, list, signatures);
    assert_eq!(judged(Some(RESPONDER_CLEAR), &every), Decision::Passed);
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    assert_eq!(judged(Some(RESPONDER_CLEAR), &every[..2]), refused);
    // Nothing is known of it, it was revoked before, or it has been since and
    // whoever has its key may have dated the response back.
    let unknown = Decision::Finding(SubIndication::CertificateChainGeneralFailure);
    for list in [None, Some(RESPONDER_REVOKED), Some(RESPONDER_REVOKED_LATER)] {
        assert_eq!(judged(list, &every), unknown);
    }
}

#[cfg(feature = "produce")]
#[test]
fn a_delegated_responder_does_not_clear_itself() {
    // Its certificate names it as the issuer of the list with its status.
    use SignatureAlgorithm::{EcdsaSha256, RsaSha256};
    use issued::{SELF_ANSWER, SELF_CLEAR};
    let found = answered_by_a_delegate(SELF_ANSWER, Some(SELF_CLEAR), &[RsaSha256, EcdsaSha256]);
    let unknown = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(found, Decision::Finding(unknown));
}

/// The positions in `fixtures/ocsp-identification.pem`, after the authority
/// and its certificate, of the answers of the authority itself. Each names the
/// issuer by one hash and the responder by its name or by its key.
#[cfg(feature = "produce")]
mod identified {
    pub(super) const GOOD_SHA256_BY_NAME: usize = 2;
    pub(super) const GOOD_SHA1_BY_NAME: usize = 3;
    pub(super) const GOOD_SHA256_BY_KEY: usize = 4;
    pub(super) const GOOD_SHA1_BY_KEY: usize = 5;
    pub(super) const REVOKED_SHA1_BY_NAME: usize = 6;
    pub(super) const REVOKED_SHA256_BY_KEY: usize = 7;
    /// About the same serial number of an authority with the same name and
    /// another key.
    pub(super) const OTHER_ISSUER_SHA1_BY_KEY: usize = 8;
    /// Two entries about the signer, one for each hash, in both orders.
    pub(super) const GOOD_IN_TWO_HASHES: [usize; 2] = [9, 10];
}

/// `visitor` over the decision where `answers`, the objects of
/// `fixtures/ocsp-identification.pem`, are all there is about the signer, and
/// the session admits `hashes`.
#[cfg(feature = "produce")]
fn identified_by<R>(
    answers: &[&[u8]],
    hashes: Hashes<'_>,
    budget: (usize, usize),
    visitor: impl for<'d> FnOnce(&SignatureDecision<'d>) -> R,
) -> Result<Result<R, ValidationError>, DsigError> {
    let blocks = pem_blocks(include_str!("fixtures/ocsp-identification.pem"));
    let (authority, signer) = (&blocks[0], &blocks[1]);
    let xml = over_a_manifest_by(RSA_SHA256, [signer, authority]);
    Case {
        root: authority,
        held: [&[], &[], answers],
        algorithms: Admitted {
            signatures: &[
                SignatureAlgorithm::RsaSha256,
                SignatureAlgorithm::EcdsaSha256,
            ],
            ..ADMITTED
        },
        session_hashes: Some(hashes),
        budget,
        ..Case::new(&xml, &[recognized(authority)])
    }
    .attempt(visitor)
}

#[cfg(feature = "produce")]
#[test]
fn the_key_trust_policy_admits_the_hashes_that_identify_a_status() {
    // RFC 6960 §4.1.1 lets a CertID name any hash, §4.2.1 fixes SHA-1 for a
    // responder named by its key. Neither protects content, so the digests of
    // signed data decide about neither, in both directions.
    use identified::*;
    let blocks = pem_blocks(include_str!("fixtures/ocsp-identification.pem"));
    let attempted = |answer: usize, hashes| {
        let found = identified_by(&[&blocks[answer]], hashes, AMPLE, |found| {
            (found.decision(), found.signer_status())
        });
        found.expect("the fixture is processed as XMLDSig")
    };
    let judged = |answer, hashes| attempted(answer, hashes).expect("the decision completes");
    // The caller obtained these answers, and one it cannot use may be what
    // revokes: the decision ends with the refusal and not with a status.
    let refused_for = |answer, hashes, operation: &str| {
        let refusal = attempted(answer, hashes).expect_err("the policy refuses the hash");
        let named = format!("Policy(Algorithm {{ operation: \"{operation}");
        assert!(
            format!("{refusal:?}").contains(&named),
            "{answer}: {refusal:?}"
        );
        assert_eq!(refusal.account_refusal(), None);
    };
    let ends_with_refusal = |answer, hashes| refused_for(answer, hashes, "OCSP ");
    let (admitted, refused) = (SHA1_IN_OCSP_ALONE, SHA1_IN_DATA_ALONE);
    let missing = Decision::Finding(SubIndication::CertificateChainGeneralFailure);
    for answer in [GOOD_SHA1_BY_NAME, GOOD_SHA256_BY_KEY, GOOD_SHA1_BY_KEY] {
        let (decision, status) = judged(answer, admitted);
        assert_eq!(decision, Decision::Passed, "{answer}");
        assert!(
            matches!(status, Some(Status::NotRevoked { .. })),
            "{status:?}"
        );
        ends_with_refusal(answer, refused);
    }
    for answer in [REVOKED_SHA1_BY_NAME, REVOKED_SHA256_BY_KEY] {
        let (_, status) = judged(answer, admitted);
        assert!(matches!(status, Some(Status::Revoked { .. })), "{status:?}");
        ends_with_refusal(answer, refused);
    }
    // Without SHA-1 in question both policies find the same.
    for hashes in [admitted, refused] {
        let found = judged(GOOD_SHA256_BY_NAME, hashes);
        assert_eq!(found.0, Decision::Passed);
    }
    // Each permission serves its own hash: SHA-1 for the key of a responder
    // does not admit it in a CertID, nor the other way round.
    let (cert_id, key) = ("OCSP CertID", "OCSP responder key hash");
    let key_alone = Hashes {
        cert_id: refused.cert_id,
        ..admitted
    };
    assert_eq!(judged(GOOD_SHA256_BY_KEY, key_alone).0, Decision::Passed);
    refused_for(GOOD_SHA1_BY_NAME, key_alone, cert_id);
    refused_for(GOOD_SHA1_BY_KEY, key_alone, cert_id);
    let cert_id_alone = Hashes {
        by_key: refused.by_key,
        ..admitted
    };
    assert_eq!(judged(GOOD_SHA1_BY_NAME, cert_id_alone).0, Decision::Passed);
    refused_for(GOOD_SHA256_BY_KEY, cert_id_alone, key);
    refused_for(GOOD_SHA1_BY_KEY, cert_id_alone, key);
    // No hash is admitted, so no response identifies anything.
    let none = Hashes {
        cert_id: &[],
        ..admitted
    };
    refused_for(GOOD_SHA256_BY_NAME, none, cert_id);
    // An answer about the certificate of another authority says nothing, the
    // hash of its issuer being admitted.
    assert_eq!(judged(OTHER_ISSUER_SHA1_BY_KEY, admitted).0, missing);
    // RFC 9919 §3.2.1 lets a response answer once for each hash and ranks
    // neither entry. Two that match are ambiguous, in either order, and one
    // the policy refuses is not passed over in favor of the other.
    for answer in GOOD_IN_TWO_HASHES {
        let (decision, status) = judged(answer, admitted);
        assert_eq!(decision, missing, "{answer}");
        assert!(
            !matches!(status, Some(Status::NotRevoked { .. })),
            "{status:?}"
        );
        ends_with_refusal(answer, refused);
    }
}

#[test]
fn a_status_of_the_document_that_the_policy_cannot_identify_is_missing() {
    // The responder is named by its key, for which RFC 6960 §4.2.1 has only
    // SHA-1. What the document carries and the policy refuses is no evidence,
    // as if the document had left it out.
    let by_key = include_str!("fixtures/levels/b-lt-responder-by-key.xml");
    let anchors = [recognized(ROOT)];
    // The validation data of the timestamp has a CRL that answers for the
    // signer too, and then only the response is lost.
    let (before, rest) = by_key
        .split_once("<xadesv141:TimeStampValidationData")
        .expect("timestamp validation data");
    let (_, after) = rest
        .split_once("</xadesv141:TimeStampValidationData>")
        .expect("its end");
    let alone = format!("{before}{after}");
    let judged = |xml: &str, hashes| {
        let case = Case {
            session_hashes: Some(hashes),
            ..Case::new(xml, &anchors)
        };
        case.run(|found| (found.decision(), found.signer_status()))
            .expect("the decision completes")
    };
    let (decision, status) = judged(&alone, SHA1_IN_OCSP_ALONE);
    assert_eq!(decision, Decision::Passed);
    assert!(matches!(status, Some(Status::NotRevoked { .. })));
    let (decision, _) = judged(by_key, SHA1_IN_DATA_ALONE);
    assert_eq!(decision, Decision::Passed);
    let (decision, status) = judged(&alone, SHA1_IN_DATA_ALONE);
    let missing = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(decision, Decision::Finding(missing));
    assert!(
        !matches!(status, Some(Status::NotRevoked { .. })),
        "{status:?}"
    );
}

#[cfg(feature = "produce")]
#[test]
fn an_admitted_hash_does_not_stand_for_the_signature_of_a_status() {
    let blocks = pem_blocks(include_str!("fixtures/ocsp-identification.pem"));
    let mut forged = blocks[identified::GOOD_SHA1_BY_KEY].clone();
    // The signature is the last value of a response without certificates.
    *forged.last_mut().expect("a response") ^= 1;
    let found = identified_by(&[&forged], SHA1_IN_OCSP_ALONE, AMPLE, decided);
    let found = found.expect("the fixture is processed as XMLDSig");
    let missing = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(
        found.expect("the decision completes"),
        Decision::Finding(missing)
    );
}

#[cfg(feature = "produce")]
#[test]
fn a_shortage_while_a_status_is_identified_is_not_a_missing_status() {
    // Wherever the work ceiling ends the decision, the hashes of the response
    // included, the outcome is the refusal of the account and never a finding.
    let blocks = pem_blocks(include_str!("fixtures/ocsp-identification.pem"));
    let answer = &blocks[identified::GOOD_SHA1_BY_KEY][..];
    let hashes = SHA1_IN_OCSP_ALONE;
    let outcome = |work| identified_by(&[answer], hashes, (AMPLE.0, work), decided);
    let mut enough = 1;
    while !matches!(outcome(enough), Ok(Ok(_))) {
        enough *= 2;
    }
    let (steps, mut stopped) = (128, 0);
    for step in 0..=steps {
        let work = enough * step / steps;
        let refusal = match outcome(work) {
            Ok(Ok(found)) => {
                assert_eq!(found, Decision::Passed, "{work}");
                continue;
            }
            Ok(Err(error)) => {
                stopped += 1;
                error.account_refusal()
            }
            Err(error) => account_refusal(&error),
        };
        assert_eq!(refusal, Some(MemoryError::WorkExceeded), "{work}");
    }
    assert_ne!(stopped, 0);
}

#[cfg(feature = "produce")]
#[test]
fn the_digest_of_a_manifest_object_answers_to_the_constraints() {
    let xml = over_a_sha512_manifest(RSA_SHA256);
    let anchors = [recognized(CONTENT_ROOT)];
    let unmet = |digests: &[_], signatures: &[_]| {
        let axes = Case {
            detached: Some(DETACHED),
            manifests: ManifestProcessing::Process,
            root: CONTENT_ROOT,
            algorithms: Admitted {
                digests,
                signatures,
                ..ADMITTED
            },
            ..Case::new(&xml, &anchors)
        }
        .run(|found| found.current().map(|outcome| outcome.axes));
        let axes = axes.expect("the decision completes").expect("it began");
        assert_eq!(axes.integrity, Integrity::Intact);
        axes.crypto.is_some()
    };
    let (sha256, sha512) = (DigestAlgorithm::Sha256, DigestAlgorithm::Sha512);
    let (rsa256, rsa512) = (SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512);
    assert!(!unmet(&[sha256, sha512], &[rsa256]));
    assert!(unmet(&[sha256], &[rsa256]));
    // A hash admitted in a signature method is not admitted in a reference.
    assert!(unmet(&[sha256], &[rsa256, rsa512]));
}

#[cfg(feature = "produce")]
#[test]
fn a_parameterized_pss_signature_answers_to_the_constraints() {
    // RFC 9231 §2.3.9 names the method once for every set of parameters, and
    // a policy lists exact ones: each is judged by all of them, whatever it
    // shares with one that is listed.
    let method = |parameters: &str| {
        format!(
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2007/05/xmldsig-more#rsa-pss\">\
             {parameters}</ds:SignatureMethod>"
        )
    };
    let mixed = "<p:RSAPSSParams xmlns:p=\"http://www.w3.org/2007/05/xmldsig-more#\">\
         <p:MaskGenerationFunction><ds:DigestMethod \
         Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#sha384\"/>\
         </p:MaskGenerationFunction><p:SaltLength>20</p:SaltLength></p:RSAPSSParams>";
    let anchors = [recognized(CONTENT_ROOT)];
    let pss = |mgf_digest, salt_len| {
        SignatureAlgorithm::RsaPss(RsaPssParameters {
            digest: DigestAlgorithm::Sha256,
            mgf_digest,
            salt_len,
        })
    };
    let plain = pss(DigestAlgorithm::Sha256, 32);
    let masked = pss(DigestAlgorithm::Sha384, 20);
    let unmet = |parameters: &str, admitted: SignatureAlgorithm| {
        let axes = Case {
            root: CONTENT_ROOT,
            algorithms: Admitted {
                signatures: &[admitted],
                ..ADMITTED
            },
            ..Case::new(&over_a_sha512_manifest(&method(parameters)), &anchors)
        }
        .run(|found| found.current().map(|outcome| outcome.axes));
        let axes = axes.expect("the decision completes").expect("it began");
        assert_eq!(axes.integrity, Integrity::Intact);
        axes.crypto.is_some()
    };
    assert!(!unmet("", plain));
    assert!(!unmet(mixed, masked));
    // The same hashes with another salt length, and another mask.
    assert!(unmet("", pss(DigestAlgorithm::Sha256, 20)));
    assert!(unmet("", masked));
    // The hash of the mask is part of what the value rests on.
    assert!(unmet(mixed, plain));
}

/// The DER elements `der` consists of.
fn elements(mut der: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    while !der.is_empty() {
        let (element, rest) = der.split_at(der.len() - after(der).len());
        found.push(element);
        der = rest;
    }
    found
}

/// The offset of the contents of the first element, and their length.
fn header(der: &[u8]) -> (usize, usize) {
    let short = usize::from(der[1]);
    if short < 128 {
        return (2, short);
    }
    let head = 2 + (short - 128);
    let length = der[2..head]
        .iter()
        .fold(0, |length, octet| length << 8 | usize::from(*octet));
    (head, length)
}

fn after(der: &[u8]) -> &[u8] {
    let (head, length) = header(der);
    &der[head + length..]
}

fn contents(der: &[u8]) -> &[u8] {
    let (head, length) = header(der);
    &der[head..head + length]
}

/// `xml` with `choices` as the `SignedData.crls` of its first token. The field
/// is outside every signed attribute (RFC 5652 §5.1), so the token's own
/// signature still holds.
fn with_token_revocations(xml: &str, choices: &[&[u8]]) -> String {
    let open = "<xades:EncapsulatedTimeStamp>";
    let start = xml.find(open).expect("a token") + open.len();
    let end = start + xml[start..].find('<').expect("a closed token");
    let token = structured_base64::STANDARD
        .decode(&xml.as_bytes()[start..end])
        .expect("base64");
    let info = elements(contents(&token));
    let fields = elements(contents(contents(info[1])));
    assert!(fields.iter().all(|field| field[0] != 0xa1));
    let (signers, others) = fields.split_last().expect("signerInfos");
    // Version 5 goes with a revocation format other than a CRL (§5.1).
    let is_other = choices.iter().any(|choice| choice[0] == 0xa1);
    let version = der(0x02, &[if is_other { 5 } else { 3 }]);
    // DER orders the members of a SET OF (X.690 §11.6).
    let mut choices = choices.to_vec();
    choices.sort_unstable();
    let revocations = der(0xa1, &choices.concat());
    let signed = [&version, &others[1..].concat(), &revocations, *signers].concat();
    let wrapped = der(0xa0, &der(0x30, &signed));
    let carrying = der(0x30, &[info[0], &wrapped].concat());
    let encoded = structured_base64::STANDARD
        .encode(&carrying)
        .expect("base64");
    format!("{}{encoded}{}", &xml[..start], &xml[end..])
}

/// `response` with `certificates` as those its responder sends along, which are
/// outside what it signs (RFC 6960 §4.2.1).
fn with_response_certificates(response: &[u8], certificates: &[&[u8]]) -> Vec<u8> {
    let fields = elements(contents(response));
    let kind_and_basic = elements(contents(contents(fields[1])));
    let basic = elements(contents(contents(kind_and_basic[1])));
    let along = der(0xa0, &der(0x30, &certificates.concat()));
    let basic = der(0x30, &[&basic[..3].concat(), &*along].concat());
    let wrapped = der(0x30, &[kind_and_basic[0], &*der(0x04, &basic)].concat());
    der(0x30, &[fields[0], &*der(0xa0, &wrapped)].concat())
}

#[test]
fn a_timestamp_signer_is_found_wherever_the_evidence_carries_it() {
    // RFC 5652 §5.1 lets a token omit its signer's certificate. With the
    // document's own copies removed, another token or an OCSP response may
    // still bring it.
    let anchors = [recognized(ROOT)];
    let (_, data) = B_LT_UNCERTIFIED_TOKEN
        .split_once("<xadesv141:TimeStampValidationData>")
        .expect("timestamp validation data");
    let authorities = embedded(data, "EncapsulatedX509Certificate");
    let mut bare = B_LT_UNCERTIFIED_TOKEN.to_owned();
    for name in [
        "xadesv141:TimeStampValidationData",
        "xades:CertificateValues",
    ] {
        let close = format!("</{name}>");
        while let Some(start) = bare.find(&format!("<{name}>")) {
            let end = bare[start..].find(&close).expect("closed") + start + close.len();
            bare.replace_range(start..end, "");
        }
    }
    let close = "</xades:SignatureTimeStamp>";
    let stamp = B_LT.find("<xades:SignatureTimeStamp").expect("a timestamp")
        ..B_LT.find(close).expect("a closed timestamp") + close.len();
    let beside = B_LT[stamp].replace("Id=\"ts\"", "Id=\"other\"");
    let two = bare.replacen(close, &format!("{close}{beside}"), 1);
    let response = with_response_certificates(
        &embedded(B_LT, "EncapsulatedOCSPValue")[0],
        &slices(&authorities),
    );
    let first = |xml: &str, responses: &[&[u8]]| {
        let case = Case {
            held: [&[ISSUER], &[], responses],
            ..Case::new(xml, &anchors)
        };
        case.run(|found| found.tokens()[0].integrity())
            .expect("the decision completes")
    };
    assert_eq!(first(&bare, &[]), TokenIntegrity::MissingSigner);
    assert_eq!(first(&two, &[]), TokenIntegrity::Intact);
    assert_eq!(first(&bare, &[&response]), TokenIntegrity::Intact);
}

#[test]
fn a_status_in_a_token_that_does_not_read_costs_only_itself() {
    // What a token carries for revocation is not signed, so anyone can add to
    // it. A CRL or an OCSP response that is none takes neither the token nor
    // the CRLs after it, which are the only status of the signer here.
    /// `1.3.6.1.5.5.7.16.2`, id-ri-ocsp-response (RFC 5940 §2.2).
    const OCSP: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];
    let anchors = [recognized(ROOT)];
    let no_status = der(0x30, &der(0x02, &[1]));
    let no_response = der(0xa1, &[OCSP, &no_status].concat());
    let open = "<xades:EncapsulatedCRLValue>";
    let lists: Vec<Vec<u8>> = B_LT
        .split(open)
        .skip(1)
        .map(|rest| {
            let end = rest.find('<').expect("a closed value");
            structured_base64::STANDARD
                .decode(&rest.as_bytes()[..end])
                .expect("base64")
        })
        .collect();
    for broken in [&no_status, &no_response] {
        let mut choices: Vec<&[u8]> = vec![broken];
        choices.extend(lists.iter().map(Vec::as_slice));
        let xml = with_token_revocations(B_T, &choices);
        let (integrity, status, unread, stamps) = Case::new(&xml, &anchors)
            .run(|found| {
                (
                    found.tokens().first().map(TokenDecision::integrity),
                    found.signer_status(),
                    matches!(found.unread(), Some(ValidationError::Carried(_))),
                    found.unread_timestamps().len(),
                )
            })
            .expect("the decision completes");
        assert_eq!(integrity, Some(TokenIntegrity::Intact));
        assert!(
            matches!(status, Some(Status::NotRevoked { .. })),
            "{status:?}"
        );
        assert!(unread, "the refused reading is reported");
        assert_eq!(stamps, 0, "the timestamp itself reads");
    }
}

#[test]
fn a_status_in_a_token_after_an_unreadable_one_is_used() {
    // The only status of the signer is in the second token. The first does not
    // read, so a token is found again by its place among all of them.
    const OCSP: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];
    let anchors = [recognized(ROOT)];
    let lists = embedded(B_LT, "EncapsulatedCRLValue");
    let responses: Vec<Vec<u8>> = embedded(B_LT, "EncapsulatedOCSPValue")
        .iter()
        .map(|response| der(0xa1, &[OCSP, response].concat()))
        .collect();
    let property = "<xades:SignatureTimeStamp";
    let broken = "<xades:SignatureTimeStamp Id=\"broken\">\
         <xades:EncapsulatedTimeStamp>AAAA</xades:EncapsulatedTimeStamp>\
         </xades:SignatureTimeStamp>";
    let mut found = 0;
    for evidence in [&lists, &responses] {
        if evidence.is_empty() {
            continue;
        }
        let carried = with_token_revocations(B_T, &slices(evidence));
        let beside = carried.replacen(property, &format!("{broken}{property}"), 1);
        let decide = |xml: &str| {
            Case::new(xml, &anchors)
                .run(|found| {
                    let tokens = found.tokens().iter();
                    (
                        tokens.map(TokenDecision::integrity).collect::<Vec<_>>(),
                        found.signer_status(),
                        found.unread_timestamps().len(),
                    )
                })
                .expect("the decision completes")
        };
        let alone = decide(&carried);
        assert_eq!(alone.0, [TokenIntegrity::Intact]);
        assert!(matches!(alone.1, Some(Status::NotRevoked { .. })));
        assert_eq!(decide(&beside), (alone.0, alone.1, 1));
        found += 1;
    }
    assert_eq!(found, 2, "a CRL and an OCSP response");
}

#[test]
fn every_part_that_does_not_read_has_its_place_and_cause() {
    // An embedded value, two tokens of one role and two of the values a third
    // token carries do not read, each in its own way. No one hides another, the
    // positions are those in the document, and the CRLs that the third token
    // carries beside its broken values still give the status of the signer.
    use structured_xades::material::PipelineError;
    use structured_xades::timestamp::{CarriedCause, TokenPipelineError};
    let lists = embedded(B_LT, "EncapsulatedCRLValue");
    // In the order DER gives them: an empty list, one of an INTEGER, the CRLs.
    let mut choices: Vec<&[u8]> = vec![&[0x30, 0], &[0x30, 3, 2, 1, 5]];
    choices.extend(slices(&lists));
    let carried = with_token_revocations(B_T, &choices);
    // Base64 of no DER, then of an INTEGER, which is no CMS.
    let broken = ["AAAA", "AgEF"].map(|token| {
        format!(
            "<xades:SignatureTimeStamp><ds:CanonicalizationMethod \
             Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
             <xades:EncapsulatedTimeStamp>{token}\
             </xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>"
        )
    });
    let values = "<xades:CertificateValues><xades:EncapsulatedX509Certificate>AgEF\
         </xades:EncapsulatedX509Certificate></xades:CertificateValues>";
    let open = "<xades:UnsignedSignatureProperties>";
    let xml = carried.replacen(open, &format!("{open}{values}{}", broken.concat()), 1);
    assert_ne!(xml, carried);
    let anchors = [recognized(ROOT)];
    Case::new(&xml, &anchors)
        .run(|found| {
            let parts = found.unread_parts();
            let tokens: Vec<_> = parts.iter().map(UnreadPart::token).collect();
            assert_eq!(tokens, [None, Some(0), Some(1), Some(2), Some(2)]);
            let [value, first, second, third, fourth] = parts else {
                unreachable!("five parts")
            };
            assert!(matches!(
                value.cause(),
                ValidationError::Material(error) if matches!(**error, PipelineError::Parse(_))
            ));
            let refusal = |part: &UnreadPart| match part.cause() {
                ValidationError::Tokens(error) => match &**error {
                    TokenPipelineError::Token { location, cause } => {
                        assert_eq!(location.node, part.node());
                        format!("{cause:?}")
                    }
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            };
            assert_ne!(refusal(first), refusal(second));
            for (part, choice) in [(third, 0), (fourth, 1)] {
                let ValidationError::Carried(error) = part.cause() else {
                    panic!("{:?}", part.cause());
                };
                assert_eq!((error.origin.token, error.origin.choice), (2, choice));
                assert_eq!(error.location.node, part.node());
                assert!(matches!(error.cause, CarriedCause::Pkix(_)));
            }
            // The two carried values are in one token; the rest are apart.
            assert_eq!(third.node(), fourth.node());
            let nodes = [value, first, second, third].map(UnreadPart::node);
            for (index, node) in nodes.iter().enumerate() {
                assert!(!nodes[..index].contains(node));
            }
            let first_cause = found.unread().expect("the first cause");
            assert!(std::ptr::eq(first_cause, value.cause()));
            assert_eq!(found.unread_timestamps(), [TimestampRole::Signature; 2]);
            let intact: Vec<_> = found
                .tokens()
                .iter()
                .map(TokenDecision::integrity)
                .collect();
            assert_eq!(intact, [TokenIntegrity::Intact]);
            let status = found.signer_status();
            assert!(matches!(status, Some(Status::NotRevoked { .. })));
        })
        .expect("the decision completes");
}

#[test]
fn text_among_the_unsigned_properties_is_no_failure_of_the_signature() {
    // Nothing signs the unsigned properties, so anyone can add to them. The
    // embedded values are still evidence; of the timestamps, whose order and
    // place matter, only the names are known.
    let anchors = [recognized(ROOT)];
    let open = "<xades:UnsignedSignatureProperties>";
    let xml = B_LT.replacen(open, &format!("{open}text"), 1);
    assert_ne!(xml, B_LT);
    let found = |xml: &str| {
        Case::new(xml, &anchors)
            .run(|found| {
                let (tokens, unread) = (found.tokens().len(), found.unread_timestamps().len());
                (found.decision(), tokens, unread, found.unread().is_some())
            })
            .expect("the decision completes")
    };
    assert_eq!(found(B_LT), (Decision::Passed, 1, 0, false));
    assert_eq!(found(&xml), (Decision::Passed, 0, 1, true));
}

#[test]
fn text_in_a_container_of_values_leaves_the_values() {
    // The certificates and status of the timestamp authority are in
    // `TimeStampValidationData`. Nothing signs it, so text put before them
    // must not hide them; each piece of text is a part at its own node.
    use structured_xades::prepare::Error as Prepare;
    use structured_xades::properties::Error as Property;
    use structured_xades::xml::ChildError;
    let anchors = [recognized(ROOT)];
    let name = "TimeStampValidationData";
    let start = B_LT.find(name).expect("the container");
    let start = start + B_LT[start..].find('>').expect("its tag") + 1;
    let end = B_LT.rfind(name).expect("its end");
    let end = B_LT[..end].rfind("</").expect("its end tag");
    let xml = [
        &B_LT[..start],
        "one",
        &B_LT[start..end],
        "two",
        &B_LT[end..],
    ]
    .concat();
    let found = |xml: &str| {
        Case::new(xml, &anchors)
            .run(|found| {
                for part in found.unread_parts() {
                    let ValidationError::Prepare(error) = part.cause() else {
                        panic!("{:?}", part.cause());
                    };
                    let Prepare::Property(Property::Child(ChildError::Text { node })) = **error
                    else {
                        panic!("{error:?}");
                    };
                    assert_eq!((part.node(), part.token()), (node, None));
                }
                let mut nodes: Vec<_> = found.unread_parts().iter().map(UnreadPart::node).collect();
                nodes.dedup();
                let tokens: Vec<_> = found.tokens().iter().map(TokenDecision::current).collect();
                (found.decision(), tokens, nodes.len())
            })
            .expect("the decision completes")
    };
    let passed = vec![Some(Decision::Passed)];
    assert_eq!(found(B_LT), (Decision::Passed, passed.clone(), 0));
    assert_eq!(found(&xml), (Decision::Passed, passed, 2));
}

#[test]
fn an_xml_timestamp_is_one_that_does_not_read() {
    // ETSI TS 101 903 V1.4.2 §7.1.4 leaves the format of an XML token open.
    let anchors = [recognized(ROOT)];
    let token = "<xades:EncapsulatedTimeStamp>";
    let close = "</xades:EncapsulatedTimeStamp>";
    let start = B_LT.find(token).expect("a token");
    let end = B_LT.find(close).expect("its end") + close.len();
    let xml = [
        &B_LT[..start],
        "<xades:XMLTimeStamp><Token/></xades:XMLTimeStamp>",
        &B_LT[end..],
    ]
    .concat();
    let found = Case::new(&xml, &anchors)
        .run(|found| {
            (
                found.decision(),
                found.tokens().len(),
                found.unread_timestamps().to_vec(),
                found.unread().is_some(),
            )
        })
        .expect("the decision completes");
    let unread = vec![TimestampRole::Signature];
    assert_eq!(found, (Decision::Passed, 0, unread, true));
}

#[test]
fn every_parallel_signature_has_its_own_decision() {
    let anchors = [recognized(ROOT)];
    let signer = |signature| {
        Case {
            signature,
            ..Case::new(B_T_PARALLEL, &anchors)
        }
        .run(|found| (found.signer().map(<[u8]>::to_vec), found.tokens().len()))
        .expect("the decision completes")
    };
    let (first, second) = (signer(0), signer(1));
    assert!(first.0.is_some() && second.0.is_some());
    assert_eq!((first.1, second.1), (1, 1));
}

#[test]
fn a_countersignature_names_what_it_signs() {
    let anchors = [recognized(ROOT)];
    let countersigns = |signature| {
        Case {
            signature,
            ..Case::new(B_LT_COUNTERSIGNED, &anchors)
        }
        .run(|found| (found.countersigns(), found.signer().is_some()))
        .expect("the decision completes")
    };
    let found = [countersigns(0), countersigns(1)];
    assert!(
        found.contains(&(None, true)) && found.contains(&(Some(true), true)),
        "{found:?}"
    );
}

#[test]
fn a_countersignature_uses_the_validation_data_of_what_it_signs() {
    // EN 319 132-1 V1.3.1 §5.4.3 item 5: the revocation values of a
    // countersignature may be among those of the signature it signs. This one
    // carries none of its own.
    let anchors = [recognized(ROOT)];
    let decide = |xml: &str, signature| {
        Case {
            signature,
            ..Case::new(xml, &anchors)
        }
        .run(|found| (found.countersigns(), found.decision()))
        .expect("the decision completes")
    };
    let position = (0..2)
        .find(|position| decide(B_LT_COUNTERSIGNED, *position).0 == Some(true))
        .expect("a countersignature");
    assert_eq!(decide(B_LT_COUNTERSIGNED, position).1, Decision::Passed);
    let emptied = B_LT_COUNTERSIGNED.replace("RevocationValues>", "OtherValues>");
    assert_eq!(
        decide(&emptied, position).1,
        Decision::Finding(SubIndication::CertificateChainGeneralFailure)
    );
}

#[test]
fn a_token_without_a_stated_accuracy_is_not_placed_in_time() {
    // RFC 3161 §2.4.2: without the field the accuracy may be stated
    // elsewhere; nobody states it here.
    let anchors = [recognized(ROOT)];
    let (tokens, best) = Case::new(B_T_NO_ACCURACY, &anchors)
        .run(|found| (found.tokens().to_vec(), found.best_signature_time()))
        .expect("the decision completes");
    assert_eq!(tokens[0].integrity(), TokenIntegrity::Rejected);
    assert_eq!(tokens[0].generated(), None);
    assert_eq!(
        tokens[0].current(),
        Some(Decision::Finding(SubIndication::FormatFailure))
    );
    assert_eq!(best, Some(instant(AT)));
}

#[test]
fn a_token_from_the_future_proves_nothing_yet() {
    // Validated as of a day the signer was valid and the token did not exist.
    let anchors = [recognized(ROOT)];
    let generated = Case::new(B_T, &anchors)
        .run(|found| found.tokens()[0].generated().expect("an accurate token"))
        .expect("the decision completes");
    let case = Case {
        now: generated.earliest.seconds() - 86_400,
        ..Case::new(B_T, &anchors)
    };
    let (current, best) = case
        .run(|found| (found.tokens()[0].current(), found.best_signature_time()))
        .expect("the decision completes");
    assert_eq!(current, None);
    assert_eq!(best, Some(instant(case.now)));
}

#[test]
fn each_constraint_is_the_callers() {
    // The same signature under one changed constraint at a time.
    let anchors = [recognized(ROOT)];
    let base = Case::new(B_LT, &anchors);
    let crypto = Decision::Finding(SubIndication::CryptoConstraintsFailure);
    let crypto_unproven = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    let refused = |case: &Case<'_>| {
        let decision = case.decision();
        assert!(
            decision == crypto || decision == crypto_unproven,
            "{decision:?}"
        );
    };
    let mut short = base;
    short.algorithms.rsa_bits = 3072;
    refused(&short);
    let mut unlisted_reference = base;
    unlisted_reference.algorithms.digests = &[];
    refused(&unlisted_reference);
    let mut unlisted_suite = base;
    unlisted_suite.algorithms.signatures = &[];
    refused(&unlisted_suite);
    let mut policy = base;
    policy.constraints.required_elements = Elements::NONE.with(Element::SignaturePolicy);
    assert_eq!(
        policy.decision(),
        Decision::Finding(SubIndication::SigConstraintsFailure)
    );
    let mut present = base;
    present.constraints.required_elements = Elements::NONE
        .with(Element::ClaimedSigningTime)
        .with(Element::SigningCertificate);
    assert_eq!(present.decision(), Decision::Passed);
}

#[test]
fn an_expressed_freshness_of_zero_is_not_an_absent_one() {
    // §5.2.5.4: absent, the source's nextUpdate bounds it; zero seconds admit
    // no status issued before the time it is used for.
    let anchors = [recognized(ROOT)];
    let mut strict = Case::new(B_LT, &anchors);
    strict.constraints.max_revocation_age_seconds = Some(0);
    assert_eq!(
        strict.decision(),
        Decision::Finding(SubIndication::TryLater)
    );
    assert_eq!(Case::new(B_LT, &anchors).decision(), Decision::Passed);
}

#[test]
fn an_exhausted_budget_is_an_error_not_a_finding() {
    // Wherever between the XMLDSig processing and the complete decision the
    // ceiling falls, the outcome is the refusal and never a weaker decision
    // on the part that was read.
    let anchors = [recognized(ROOT)];
    let decided = |work| {
        Case {
            budget: (AMPLE.0, work),
            ..Case::new(B_LTA, &anchors)
        }
        .attempt(decided)
    };
    let mut enough = 1;
    while !matches!(decided(enough), Ok(Ok(_))) {
        enough *= 2;
    }
    // Hash maps make the work of equal runs differ slightly, so the sweep
    // states what holds at every ceiling and not where one stage ends.
    let steps = 256;
    let mut stopped = 0;
    for step in 0..=steps {
        let work = enough * step / steps;
        match decided(work) {
            Err(error) => assert_eq!(
                account_refusal(&error),
                Some(MemoryError::WorkExceeded),
                "{work}: {error:?}"
            ),
            Ok(Err(error)) => {
                stopped += 1;
                assert_eq!(
                    error.account_refusal(),
                    Some(MemoryError::WorkExceeded),
                    "{work}: {error:?}"
                );
            }
            Ok(Ok(decision)) => assert_eq!(decision, Decision::Passed, "{work}"),
        }
    }
    assert_ne!(stopped, 0);
}

#[test]
fn an_account_too_small_is_an_error_not_an_unread_token() {
    // What the account cannot hold is no fault of the document: a token it
    // refuses stops the decision instead of being left out of it, under the
    // profile that reads a token once and the one that retries it as BER.
    let anchors = [recognized(ROOT)];
    let held = |capacity| {
        Case {
            budget: (capacity, AMPLE.1),
            ..Case::new(B_LTA, &anchors)
        }
        .attempt(|found| (found.decision(), found.unread().is_some()))
    };
    let mut enough = 1;
    while !matches!(held(enough), Ok(Ok(_))) {
        enough *= 2;
    }
    let steps = 128;
    let mut stopped = 0;
    for step in 0..=steps {
        let capacity = enough * step / steps;
        match held(capacity) {
            Err(error) => assert_eq!(
                account_refusal(&error),
                Some(MemoryError::LimitExceeded),
                "{capacity}: {error:?}"
            ),
            Ok(Err(error)) => {
                stopped += 1;
                let refusal = error.account_refusal();
                let limit = Some(MemoryError::LimitExceeded);
                assert_eq!(refusal, limit, "{capacity}: {error:?}");
            }
            Ok(Ok(found)) => assert_eq!(found, (Decision::Passed, false), "{capacity}"),
        }
    }
    assert_ne!(stopped, 0);
}

#[test]
fn an_account_spent_within_a_series_of_unread_parts_is_the_error() {
    // Embedded values, tokens and values of a token, eight of each, do not
    // read. Where the account ends among or after them, its refusal is the
    // answer: never a shorter list of parts, nor the cause of one of them.
    const SERIES: usize = 8;
    let lists = embedded(B_LT, "EncapsulatedCRLValue");
    let mut choices: Vec<&[u8]> = vec![&[0x30, 3, 2, 1, 5]; SERIES];
    choices.extend(slices(&lists));
    let carried = with_token_revocations(B_T, &choices);
    let value = "<xades:EncapsulatedX509Certificate>AgEF</xades:EncapsulatedX509Certificate>";
    let token = "<xades:SignatureTimeStamp><ds:CanonicalizationMethod \
         Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         <xades:EncapsulatedTimeStamp>AgEF</xades:EncapsulatedTimeStamp>\
         </xades:SignatureTimeStamp>";
    let open = "<xades:UnsignedSignatureProperties>";
    let series = format!(
        "{open}<xades:CertificateValues>{}</xades:CertificateValues>{}",
        value.repeat(SERIES),
        token.repeat(SERIES)
    );
    let xml = carried.replacen(open, &series, 1);
    let anchors = [recognized(ROOT)];
    let parts = |budget| {
        Case {
            budget,
            ..Case::new(&xml, &anchors)
        }
        .attempt(|found| found.unread_parts().len())
    };
    for (budget, refusal) in [
        (
            (|limit| (limit, AMPLE.1)) as fn(usize) -> (usize, usize),
            MemoryError::LimitExceeded,
        ),
        (|limit| (AMPLE.0, limit), MemoryError::WorkExceeded),
    ] {
        let mut enough = 1;
        while !matches!(parts(budget(enough)), Ok(Ok(_))) {
            enough *= 2;
        }
        let steps = 96;
        let mut stopped = 0;
        for step in 0..=steps {
            let limit = enough * step / steps;
            match parts(budget(limit)) {
                Err(error) => assert_eq!(account_refusal(&error), Some(refusal), "{limit}"),
                Ok(Err(error)) => {
                    stopped += 1;
                    assert_eq!(error.account_refusal(), Some(refusal), "{limit}: {error:?}");
                }
                Ok(Ok(found)) => assert_eq!(found, 3 * SERIES, "{limit}"),
            }
        }
        assert_ne!(stopped, 0, "{refusal:?}");
    }
}

#[test]
fn a_failure_with_budget_left_names_no_spent_account() {
    // The caller's anchor does not read: a larger account would not help.
    let anchors = [recognized(b"not a certificate")];
    let error = Case::new(B_LT, &anchors)
        .attempt(decided)
        .expect("the session completes")
        .expect_err("the anchor is refused");
    assert_eq!(error.account_refusal(), None, "{error:?}");
}

#[test]
fn a_chain_that_never_held_is_told_from_a_missing_one() {
    let anchors = [recognized(IMPOSTOR)];
    let rejections = Case::new(B_LT, &anchors)
        .run(|found| {
            found
                .chains()
                .iter()
                .map(ChainDecision::rejection)
                .collect::<Vec<_>>()
        })
        .expect("the decision completes");
    assert_ne!(rejections, []);
    assert!(
        rejections
            .iter()
            .all(|rejection| matches!(rejection, Some(ChainRejection::Path(_)))),
        "{rejections:?}"
    );
}

#[test]
fn the_constraints_of_a_policy_admit_what_the_policy_admits() {
    // One policy governs the session and the decision: an algorithm it does
    // not admit appears in no list, and its key sizes are the minimums.
    let mut policy = VerificationPolicy::default();
    policy.key_trust.rsa_keys.minimum_modulus_bits = 3072;
    policy.digest_algorithms = Some([DigestAlgorithm::Sha256].into());
    policy.signature_algorithms = Some(
        [
            SignatureAlgorithm::RsaSha256,
            SignatureAlgorithm::RsaSha512,
            SignatureAlgorithm::EcdsaSha512,
            SignatureAlgorithm::Ed25519,
            // Only a further permission admits SHA-1.
            SignatureAlgorithm::RsaSha1,
        ]
        .into(),
    );
    let rules = AlgorithmConstraints::from_policy(&policy);
    assert_eq!(rules.reference_hashes(), [Hash::Sha256]);
    rules.with(|crypto| {
        // A suite's hash joins the one list the process has, once.
        let mut hashes: Vec<String> = crypto
            .hashes
            .iter()
            .map(|rule| format!("{:?}", rule.hash))
            .collect();
        hashes.sort();
        assert_eq!(hashes, ["Sha256", "Sha512"]);
        let mut suites: Vec<String> = crypto
            .suites
            .iter()
            .map(|rule| format!("{:?} {:?}", rule.family, rule.hashes))
            .collect();
        suites.sort();
        assert_eq!(
            suites,
            ["Ecdsa [Sha512]", "Ed25519 []", "RsaPkcs1 [Sha256, Sha512]"]
        );
        let bits = |family| {
            let rule = crypto.schemes.iter().find(|rule| rule.family == family);
            rule.expect("every family is sized").min_bits
        };
        assert_eq!(bits(Family::RsaPkcs1), 3072);
        assert_eq!(bits(Family::RsaPss), 3072);
        assert_eq!(bits(Family::Ecdsa), 256);
    });
}

#[test]
fn the_constraints_admit_the_pss_parameters_a_policy_admits() {
    // A policy admits parameters by listing the exact ones or by a permission
    // for a class of them, whatever their salt length is.
    let pss = |digest, mgf_digest| {
        SignatureAlgorithm::RsaPss(RsaPssParameters {
            digest,
            mgf_digest,
            salt_len: 20,
        })
    };
    let admitted = |policy: &VerificationPolicy| {
        AlgorithmConstraints::from_policy(policy).with(|crypto| {
            let suites = crypto.suites.iter();
            let pss: Vec<Hash> = suites
                .filter(|rule| rule.family == Family::RsaPss)
                .flat_map(|rule| rule.hashes.iter().copied())
                .collect();
            let hashes: Vec<Hash> = crypto.hashes.iter().map(|rule| rule.hash).collect();
            (pss, hashes)
        })
    };
    let mut policy = VerificationPolicy {
        digest_algorithms: Some([DigestAlgorithm::Sha256].into()),
        signature_algorithms: Some([pss(DigestAlgorithm::Sha384, DigestAlgorithm::Sha512)].into()),
        ..VerificationPolicy::default()
    };
    assert_eq!(
        admitted(&policy),
        (
            vec![Hash::Sha384],
            vec![Hash::Sha256, Hash::Sha384, Hash::Sha512]
        )
    );
    // A hash without a name in the constraints stands for no other. Only a
    // build of the core with the older algorithms has such a one.
    let md5 = "http://www.w3.org/2001/04/xmldsig-more#md5";
    if let Some(md5) = DigestAlgorithm::from_uri(md5) {
        let methods = [
            pss(md5, DigestAlgorithm::Sha256),
            pss(DigestAlgorithm::Sha256, md5),
        ];
        policy.signature_algorithms = Some(methods.into());
        assert_eq!(admitted(&policy), (vec![], vec![Hash::Sha256]));
    }
    policy.signature_algorithms = Some([].into());
    policy.parameterized_rsa_pss = RsaPssPermission::SecureSupported;
    let (secure, hashes) = admitted(&policy);
    assert!(secure.contains(&Hash::Sha512) && secure.contains(&Hash::Sha3_256));
    assert!(!hashes.contains(&Hash::Sha1) && !hashes.contains(&Hash::Other));
    policy.parameterized_rsa_pss = RsaPssPermission::Sha1Supported;
    policy.key_trust.parameterized_rsa_pss = RsaPssPermission::Sha1Supported;
    assert!(admitted(&policy).0.contains(&Hash::Sha1));
}

#[test]
fn a_policy_with_a_larger_minimum_key_refuses_the_signature() {
    // The fixture's RSA keys have 2048 bits. The constraints of the default
    // policy pass them; those of a policy asking for 4096 do not, although
    // the value itself verified.
    let anchors = [recognized(ROOT)];
    let under = |rsa_bits| {
        let mut case = Case::new(B_LT, &anchors);
        case.algorithms.rsa_bits = rsa_bits;
        case.decision()
    };
    assert_eq!(under(2048), Decision::Passed);
    assert_eq!(
        under(4096),
        Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe)
    );
}

/// A self-signed certificate with a 1024-bit RSA key, issued by OpenSSL.
const SHORT_RESPONDER: &str = "MIIB9zCCAWCgAwIBAgIURZ4upGbDFub4cGZNOcJtYXtrFBowDQYJKoZIhvcNAQEL\
BQAwHjEcMBoGA1UEAwwTU2hvcnQgS2V5IFJlc3BvbmRlcjAeFw0yNzAxMDEwMDE5\
MDVaFw00NjAzMDIwMDE5MDVaMB4xHDAaBgNVBAMME1Nob3J0IEtleSBSZXNwb25k\
ZXIwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMWas9PMl7++nBMD5AiUZlOA\
UAhKEVBzcyPk+0Uwvht2QYWTVCFDj/TlOQ8Joz1wAy72qIzlBHs4VAwygd1qRdPp\
56ad957Y/DR62/CdVDmwFsJWXaIDfU4cMKA3ydgf/2YEodNFuDdV1cnAdPNAOgMY\
IWnS+iHnA1rmOa7xH+g/AgMBAAGjMjAwMB0GA1UdDgQWBBRVemZJGGeVMjz+motr\
DaAoLi2ccDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4GBAHRt9GGs\
w7MLUe3iiReTUDnz470B7Wftx1f7Q6s0qz97upVlsDKxaevUtZtwroakDGIBJw/v\
JFgLHdkbDlRFOlSHtmw2ihcDiEhQNx1u88CgMRP01JgGI10U8UsAUedSJPsn4SzK\
s56pDmdmWSg7So2khWuL90hue4Nr4TPIVJr6";

/// Its OCSP response, made by OpenSSL on 2027-01-01, that the signer of the
/// fixtures is good.
const SHORT_RESPONSE: &str = "MIIBYAoBAKCCAVkwggFVBgkrBgEFBQcwAQEEggFGMIIBQjCBrKEgMB4xHDAaBgNV\
BAMME1Nob3J0IEtleSBSZXNwb25kZXIYDzIwMjcwMTAxMDAxOTE1WjB3MHUwTTAJ\
BgUrDgMCGgUABBQjeGI1Ol/Q4MePzp9M91VsEf1W5AQUCehXdoUWpObP9poV++7W\
aWJUvrMCFAvdOzHZimdDQkXS1BJDpTG711S3gAAYDzIwMjcwMTAxMDAxOTE1WqAR\
GA8yMDQ1MTEyMjAwMTkxNVowDQYJKoZIhvcNAQELBQADgYEAonkQqs++FPjnrdZh\
c5DdtYRr6yJIuNvRdalWeSOmx5RYWtALIS4LNiGsWkCzkXGpJWxJ073JQktFGyBr\
Y09nXrpgIC1TQZIHYT5PMS/lg/3w12JMuC0KY0L+q/E8uglJ6kmzQQGhGZD/qfvA\
mmOBuW2LvVLQsobYE6bhRPUi+oA=";

#[test]
fn the_key_of_a_status_answers_to_the_constraints() {
    // EN 319 102-1 V1.4.1 §5.5.4 step 10 applies them to the revocation
    // status information used, as to the certificates. The session admits the
    // responder's 1024 bits, and its answer is the latest about the signer.
    let decode = |text: &str| {
        let der = structured_base64::STANDARD.decode(text.as_bytes());
        der.expect("a base64 value")
    };
    let (responder, response) = (decode(SHORT_RESPONDER), decode(SHORT_RESPONSE));
    let responders = [ConfiguredResponder {
        responder: &responder,
        issuer: ISSUER,
    }];
    let anchors = [recognized(ROOT)];
    for xml in [B_LT, B_LTA] {
        let judged = |rsa_bits, responders| {
            let mut case = Case {
                session_rsa_bits: 1024,
                responders,
                held: [&[], &[], &[&response]],
                ..Case::new(xml, &anchors)
            };
            case.algorithms.rsa_bits = rsa_bits;
            case.run(|found| (found.decision(), found.signer_status()))
                .expect("the decision completes")
        };
        let (decision, status) = judged(1024, &responders);
        assert_eq!(decision, Decision::Passed);
        assert!(matches!(status, Some(Status::NotRevoked { .. })));
        // No time at which the key was long enough can be proven.
        let refused = SubIndication::CryptoConstraintsFailureNoPoe;
        assert_eq!(judged(2048, &responders).0, Decision::Finding(refused));
        // The response of a responder that is not authorized is not used.
        assert_eq!(judged(2048, &[]).0, Decision::Passed);
    }
}

#[test]
fn a_session_at_the_time_of_the_host_is_decided() {
    // A policy without a validation time has verification read the host's
    // clock. It is the same policy, and the decision has its own time. The
    // fixtures are valid until 2045.
    let anchors = [recognized(ROOT)];
    let case = Case {
        session_time: None,
        ..Case::new(B_LT, &anchors)
    };
    assert_eq!(case.decision(), Decision::Passed);
    let apart = Case {
        is_verified_apart: true,
        ..case
    };
    let refused = apart.run(decided);
    assert!(
        matches!(refused, Err(ValidationError::OtherPolicy)),
        "{refused:?}"
    );
}

#[test]
fn a_session_verified_under_another_policy_is_not_decided() {
    // The session applies the rules on keys, paths and vocabularies, so a
    // decision under a policy it does not know would follow two at once.
    let anchors = [recognized(ROOT)];
    let mut case = Case::new(B_LT, &anchors);
    case.is_verified_apart = true;
    let refused = case.run(decided);
    assert!(
        matches!(refused, Err(ValidationError::OtherPolicy)),
        "{refused:?}"
    );
}
