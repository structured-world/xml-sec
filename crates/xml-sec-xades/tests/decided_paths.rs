//! Baseline levels over the certificate paths the EN 319 102-1 decision
//! accepted, in a session that judges no chain itself.

use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_ltv::validation::{Anchor, Elements, Recognition, Requirements as Needs};
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::XmlDocument;
use xml_sec::document::NodeIdentity;
use xml_sec::policy::{VerificationPolicy, VerificationTrustMode};
use xml_sec::xmldsig::{
    DefaultKeyResolver, KeyResolverConfig, VerificationRequest, VerifiedSession, VerifyContext,
    with_verified_request,
};
use xml_sec_xades::{
    AlgorithmConstraints, Conditions, DecidedPath, Inputs, Level, Outcome, PathFailure,
    Requirements, SignatureDecision, TrustedAnchor, decide, validate, validate_on_decided_paths,
};

const ROOT: &[u8] = include_bytes!("fixtures/levels/root.der");
const ISSUER: &[u8] = include_bytes!("fixtures/levels/issuer.der");
const OUTSIDER: &[u8] = include_bytes!("fixtures/levels/outsider.der");
const B_T: &str = include_str!("fixtures/levels/b-t.xml");
const B_LT_COUNTERSIGNED: &str = include_str!("fixtures/levels/b-lt-countersigned.xml");
const B_LTA: &str = include_str!("fixtures/levels/b-lta.xml");

/// Unix time `1_800_000_000`, inside every fixture certificate and CRL window.
const AT: i64 = 1_800_000_000;

type Session<'s, 'a, 'b, 'c> = VerifiedSession<'a, 'b, 'c, Memory>;

/// One signature's accepted path, copied out of its decision.
struct Accepted {
    signature: NodeIdentity,
    certificates: Vec<Vec<u8>>,
    checked_at: Instant,
}

fn utc() -> LeapTable<'static> {
    LeapTable::new(-2_208_988_800, 4_102_444_800, &[]).expect("UTC coverage")
}

/// `then` over the session of `xml` under a policy that judges no chain.
fn in_session<R>(xml: &str, then: impl FnOnce(&Session<'_, '_, '_, '_>) -> R) -> R {
    let resolver = DefaultKeyResolver::new(KeyResolverConfig::default());
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    let context = VerifyContext::new().policy(policy).key_resolver(&resolver);
    let document = XmlDocument::parse(xml).expect("fixture parses");
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 25, 1 << 31)));
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account,
        |session| Ok(then(&session)),
    )
    .expect("the fixture is processed as XMLDSig")
}

fn accepted(signature: NodeIdentity, found: &SignatureDecision<'_>) -> Option<Accepted> {
    found.chains().iter().find_map(|chain| {
        (chain.rejection().is_none()).then(|| Accepted {
            signature,
            certificates: chain.certificates().iter().map(|c| c.to_vec()).collect(),
            checked_at: chain.checked_at().expect("an accepted chain has its time"),
        })
    })
}

/// The path the decision accepts for each signature, in document order.
fn decided(session: &Session<'_, '_, '_, '_>) -> Vec<Accepted> {
    let anchors = [TrustedAnchor {
        certificate: ROOT,
        recognition: Anchor {
            current: Recognition::Recognized,
            over_interval: Recognition::Recognized,
        },
        recognized_in_past: true,
        sunset: None,
    }];
    let rules = AlgorithmConstraints::from_policy(&VerificationPolicy::default());
    let utc = utc();
    rules.with(|crypto| {
        let conditions = Conditions {
            requirements: Needs {
                crypto,
                elements: Elements::NONE,
                timestamp_delay: None,
            },
            reference_hashes: rules.reference_hashes(),
            max_freshness_seconds: None,
            now: Instant::new(AT, 0).expect("a whole second"),
            utc: &utc,
            anchors: &anchors,
            certificates: &[],
            accuracies: &[],
            responders: &[],
            crls: &[],
            responses: &[],
        };
        let signatures = session.evidence().signatures().iter();
        signatures
            .map(|entry| {
                let signature = entry.identity();
                decide(session, signature, &conditions, |found| {
                    accepted(signature, found)
                })
                .expect("the decision completes")
                .expect("the fixture's chain is accepted")
            })
            .collect()
    })
}

fn all_met(level: &Level<'_>) -> bool {
    level.all_requirements_met()
}

/// The level of the first signature on `paths` with `anchors`.
fn level(
    session: &Session<'_, '_, '_, '_>,
    requirements: Requirements,
    anchors: &[&[u8]],
    paths: &[Accepted],
) -> Outcome<bool> {
    let borrowed: Vec<Vec<&[u8]>> = paths
        .iter()
        .map(|path| path.certificates.iter().map(Vec::as_slice).collect())
        .collect();
    let paths: Vec<DecidedPath<'_>> = paths
        .iter()
        .zip(&borrowed)
        .map(|(path, certificates)| DecidedPath {
            signature: path.signature,
            certificates,
            checked_at: path.checked_at,
        })
        .collect();
    let utc = utc();
    let inputs = Inputs {
        requirements,
        anchors,
        certificates: &[],
        utc: &utc,
        accuracies: &[],
        responders: &[],
        crls: &[],
        responses: &[],
    };
    let signature = session.evidence().signatures()[0].identity();
    if paths.is_empty() {
        validate(session, signature, &inputs, all_met)
    } else {
        validate_on_decided_paths(session, signature, &inputs, &paths, all_met)
    }
    .expect("the level completes")
}

fn assert_path(outcome: &Outcome<bool>, expected: PathFailure, of: NodeIdentity) {
    assert!(
        matches!(
            outcome,
            Outcome::Path { signature, failure } if *failure == expected && *signature == of
        ),
        "{outcome:?}"
    );
}

#[test]
fn the_decided_path_carries_every_level() {
    // The session itself trusts no path, so the plain validation has none.
    for (xml, requirements) in [
        (B_T, Requirements::Timestamped),
        (B_LT_COUNTERSIGNED, Requirements::LongTerm),
        (B_LTA, Requirements::Archival),
    ] {
        in_session(xml, |session| {
            let paths = decided(session);
            let root = paths[0].signature;
            let met = level(session, requirements, &[ROOT], &paths);
            assert!(matches!(met, Outcome::Assessed(true)), "{met:?}");
            let without = level(session, requirements, &[ROOT], &[]);
            assert_path(&without, PathFailure::NotValidated, root);
        });
    }
}

#[test]
fn a_countersignature_needs_its_own_decided_path() {
    in_session(B_LT_COUNTERSIGNED, |session| {
        let mut paths = decided(session);
        assert_eq!(paths.len(), 2);
        let counter = paths.pop().expect("the countersignature's path");
        let outcome = level(session, Requirements::LongTerm, &[ROOT], &paths);
        assert_path(&outcome, PathFailure::NotValidated, counter.signature);
    });
}

#[test]
fn a_supplied_path_proves_nothing_by_itself() {
    // Each is refused as no validated path of this signature: one that ends
    // at no anchor of this validation, one whose first certificate has
    // another key than the one that verified the signature, and an empty one.
    // One that lacks a member does not chain.
    in_session(B_T, |session| {
        let path = decided(session).remove(0);
        let signature = path.signature;
        let checked_at = path.checked_at;
        let with = |certificates: Vec<Vec<u8>>, anchors: &[&[u8]]| {
            let path = Accepted {
                signature,
                certificates,
                checked_at,
            };
            level(session, Requirements::Timestamped, anchors, &[path])
        };
        let own = path.certificates;
        assert_eq!(own.last().map(Vec::as_slice), Some(ROOT));
        for (certificates, anchors, failure) in [
            (own.clone(), &[OUTSIDER], PathFailure::NotValidated),
            (
                vec![ISSUER.to_vec(), ROOT.to_vec()],
                &[ROOT],
                PathFailure::NotValidated,
            ),
            (Vec::new(), &[ROOT], PathFailure::NotValidated),
            (
                vec![own[0].clone(), ROOT.to_vec()],
                &[ROOT],
                PathFailure::Rejected,
            ),
        ] {
            assert_path(&with(certificates, anchors), failure, signature);
        }
    });
}
