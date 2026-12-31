//! The ETSI EN 319 102-1 decision over independently produced signatures.
//!
//! The fixtures are those of `levels.rs`: OpenSSL issued every certificate,
//! CRL, OCSP response and token, xmlsec1 the XML signatures.

use std::collections::BTreeMap;
use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{
    Anchor, Bits, Chain, Constraints, Element, Elements, Family, Hash, HashRule, Recognition,
    Requirements, SchemeRule, SubIndication, SuiteRule,
};
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::XmlDocument;
use xml_sec::policy::{Instant as PolicyInstant, VerificationPolicy};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigError, KeyResolverConfig, SignatureAlgorithm,
    UriTypeSet, VerificationRequest, VerifyContext, with_verified_request,
};
use xml_sec_xades::{
    ChainDecision, ChainRejection, Conditions, SignatureDecision, TimestampRole, TokenDecision,
    TokenIntegrity, TrustedAnchor, ValidationError, decide, hash_of, suite_of,
};

const ROOT: &[u8] = include_bytes!("fixtures/levels/root.der");
const ISSUER: &[u8] = include_bytes!("fixtures/levels/issuer.der");
const OUTSIDER: &[u8] = include_bytes!("fixtures/levels/outsider.der");
const IMPOSTOR: &[u8] = include_bytes!("fixtures/levels/impostor-root.der");
const DETACHED: &[u8] = include_bytes!("fixtures/levels/detached.txt");
const B_T: &str = include_str!("fixtures/levels/b-t.xml");
const B_T_NO_ACCURACY: &str = include_str!("fixtures/levels/b-t-no-accuracy.xml");
const B_T_PARALLEL: &str = include_str!("fixtures/levels/b-t-parallel.xml");
const B_LT: &str = include_str!("fixtures/levels/b-lt.xml");
const B_LT_REVOKED: &str = include_str!("fixtures/levels/b-lt-tsa-revoked.xml");
const B_LT_CONFLICTING: &str = include_str!("fixtures/levels/b-lt-conflicting-status.xml");
const B_LT_COUNTERSIGNED: &str = include_str!("fixtures/levels/b-lt-countersigned.xml");
const B_LT_DETACHED: &str = include_str!("fixtures/levels/b-lt-detached.xml");
const B_LTA: &str = include_str!("fixtures/levels/b-lta.xml");

/// Unix time `1_800_000_000`, inside every fixture certificate and CRL window.
const AT: i64 = 1_800_000_000;

/// `Memory` capacity and work ceiling of an ordinary validation.
const AMPLE: (usize, usize) = (1 << 25, 1 << 31);

const HASHES: &[HashRule] = &[HashRule {
    hash: Hash::Sha256,
    until: None,
}];
const RSA: &[SchemeRule] = &[SchemeRule {
    family: Family::RsaPkcs1,
    min_bits: 2048,
    min_subgroup_bits: 0,
    until: None,
}];
const SUITES: &[SuiteRule<'static>] = &[SuiteRule {
    family: Family::RsaPkcs1,
    key_bits: None,
    hashes: &[Hash::Sha256],
}];
const REQUIREMENTS: Requirements<'static> = Requirements {
    crypto: Constraints {
        hashes: HASHES,
        schemes: RSA,
        suites: SUITES,
        rsa_exponent_bits: Some(Bits { min: 17, max: 256 }),
    },
    elements: Elements::NONE,
    timestamp_delay: None,
};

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

/// What a case varies of the conditions.
#[derive(Clone, Copy)]
struct Case<'a> {
    xml: &'a str,
    anchors: &'a [TrustedAnchor<'a>],
    requirements: Requirements<'a>,
    reference_hashes: &'a [Hash],
    max_freshness_seconds: Option<u64>,
    now: i64,
    /// The position of the signature in document order.
    signature: usize,
    /// The bytes of `detached.txt`.
    detached: Option<&'a [u8]>,
    budget: (usize, usize),
}

impl<'a> Case<'a> {
    fn new(xml: &'a str, anchors: &'a [TrustedAnchor<'a>]) -> Self {
        Self {
            xml,
            anchors,
            requirements: REQUIREMENTS,
            reference_hashes: &[Hash::Sha256],
            max_freshness_seconds: None,
            now: AT,
            signature: 0,
            detached: None,
            budget: AMPLE,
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
            trusted_certs: vec![ROOT.to_vec()],
            ..KeyResolverConfig::default()
        });
        let mut policy = VerificationPolicy::default();
        policy.key_trust.verify_x509_chains = true;
        policy.key_trust.verification_time = PolicyInstant::new(AT, 0);
        policy.uris.references = UriTypeSet::ALL;
        let resources: Option<BTreeMap<String, Vec<u8>>> = self
            .detached
            .map(|bytes| [("detached.txt".to_owned(), bytes.to_vec())].into());
        let request = VerificationRequest {
            external_resources: resources.as_ref(),
            ..VerificationRequest::default()
        };
        let context = VerifyContext::new().policy(policy).key_resolver(&resolver);
        let document = XmlDocument::parse(self.xml).expect("fixture parses");
        let account = Memory::new(Arc::new(MemoryAccount::new(self.budget.0, self.budget.1)));
        let utc = LeapTable::new(-2_208_988_800, 4_102_444_800, &[]).expect("UTC coverage");
        with_verified_request(&document, &context, &request, &account, |session| {
            let signature = session.evidence().signatures()[self.signature].identity();
            let conditions = Conditions {
                requirements: self.requirements,
                reference_hashes: self.reference_hashes,
                max_freshness_seconds: self.max_freshness_seconds,
                now: instant(self.now),
                utc: &utc,
                anchors: self.anchors,
                certificates: &[],
                accuracies: &[],
                responders: &[],
                crls: &[],
                responses: &[],
            };
            Ok(decide(&session, signature, &conditions, visitor))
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
fn an_unreadable_token_is_reported_beside_the_decision() {
    // The first token is no longer DER, so nothing of the timestamps or the
    // validation data is used; the signature itself is still decided.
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
    let missing = SubIndication::CertificateChainGeneralFailure;
    assert_eq!(decision, Decision::Finding(missing));
    assert_eq!(tokens, 0);
    assert!(unread, "the refused reading is reported");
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
    let schemes = [SchemeRule {
        min_bits: 3072,
        ..RSA[0]
    }];
    let mut short = base;
    short.requirements.crypto.schemes = &schemes;
    refused(&short);
    let mut unlisted_reference = base;
    unlisted_reference.reference_hashes = &[];
    refused(&unlisted_reference);
    let mut unlisted_suite = base;
    unlisted_suite.requirements.crypto.suites = &[];
    refused(&unlisted_suite);
    let mut policy = base;
    policy.requirements.elements = Elements::NONE.with(Element::SignaturePolicy);
    assert_eq!(
        policy.decision(),
        Decision::Finding(SubIndication::SigConstraintsFailure)
    );
    let mut present = base;
    present.requirements.elements = Elements::NONE
        .with(Element::ClaimedSigningTime)
        .with(Element::SigningCertificate);
    assert_eq!(present.decision(), Decision::Passed);
}

#[test]
fn an_expressed_freshness_of_zero_is_not_an_absent_one() {
    // §5.2.5.4: absent, the source's nextUpdate bounds it; zero seconds admit
    // no status issued before the time it is used for.
    let anchors = [recognized(ROOT)];
    let strict = Case {
        max_freshness_seconds: Some(0),
        ..Case::new(B_LT, &anchors)
    };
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
            Err(_) => {}
            Ok(Err(_)) => stopped += 1,
            Ok(Ok(decision)) => assert_eq!(decision, Decision::Passed, "{work}"),
        }
    }
    assert_ne!(stopped, 0);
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
fn algorithms_are_named_in_the_constraints_vocabulary() {
    assert_eq!(hash_of(DigestAlgorithm::Sha256), Hash::Sha256);
    assert_eq!(
        suite_of(SignatureAlgorithm::RsaSha256),
        Some((Family::RsaPkcs1, Some(Hash::Sha256)))
    );
    assert_eq!(
        suite_of(SignatureAlgorithm::Ed25519),
        Some((Family::Ed25519, None))
    );
    assert_eq!(suite_of(SignatureAlgorithm::HmacSha256), None);
}
