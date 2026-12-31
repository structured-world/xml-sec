//! The ETSI EN 319 102-1 decision over the timestamped historical signatures.

use super::content::{CRLS, Fixture, INTERMEDIATE, ROOT, account};
use super::{ExtendedKind, LTA_PRE_EN, Profile, RESPONSES, stamp, timestamped, values_of};
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{Anchor, Elements, Recognition, Requirements, SubIndication};
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::XmlDocument;
use xml_sec::xmldsig::with_verified_request;
use xml_sec_xades::{
    AlgorithmConstraints, Conditions, SignatureDecision, TimestampRole, TokenIntegrity,
    TrustedAnchor, decide,
};

const AT: i64 = 1_800_000_000;

/// What one decision says, detached from its session.
#[derive(Debug, PartialEq)]
struct Found {
    decision: Decision,
    stage: Option<Stage>,
    best: Option<i64>,
    tokens: Vec<(TimestampRole, TokenIntegrity, Option<Decision>)>,
    faults: usize,
    unread: bool,
}

fn found(decision: &SignatureDecision<'_>) -> Found {
    Found {
        decision: decision.decision(),
        stage: decision.stage(),
        best: decision.best_signature_time().map(Instant::seconds),
        tokens: decision
            .tokens()
            .iter()
            .map(|token| (token.role(), token.integrity(), token.current()))
            .collect(),
        faults: decision.token_faults().len(),
        unread: decision.unread().is_some(),
    }
}

/// The decision on the signature `sig` of `document` with `crls`.
fn decided(fixture: &Fixture, document: &XmlDocument, crls: &[&[u8]]) -> Found {
    let anchors = [TrustedAnchor {
        certificate: ROOT,
        recognition: Anchor {
            current: Recognition::Recognized,
            over_interval: Recognition::Recognized,
        },
        recognized_in_past: true,
        sunset: None,
    }];
    let utc = LeapTable::new(-2_208_988_800, 4_102_444_800, &[]).expect("UTC coverage");
    let rules = AlgorithmConstraints::from_policy(&xml_sec::policy::VerificationPolicy::default());
    fixture.with_assessment(|assessment| {
        with_verified_request(
            document,
            assessment.context,
            assessment.request,
            &account(),
            |session| {
                let signature = session.evidence().signatures()[0].identity();
                Ok(rules.with(|crypto| {
                    let conditions = Conditions {
                        requirements: Requirements {
                            crypto,
                            elements: Elements::NONE,
                            timestamp_delay: None,
                        },
                        reference_hashes: rules.reference_hashes(),
                        max_freshness_seconds: None,
                        now: Instant::new(AT, 0).expect("a whole second"),
                        utc: &utc,
                        anchors: &anchors,
                        certificates: &[INTERMEDIATE],
                        accuracies: &[],
                        responders: &[],
                        crls,
                        responses: &[],
                    };
                    decide(&session, signature, &conditions, found)
                }))
            },
        )
        .expect("the signature is processed")
        .expect("the decision completes")
    })
}

#[test]
fn a_timestamped_historical_signature_is_decided_in_its_own_vocabulary() {
    // Its token proves a time before AT whichever vocabulary names it; the
    // statuses come from the caller, then from the signature's own values.
    let fixture = Fixture::historical();
    for (profile, response) in RESPONSES {
        let mut document = timestamped(&fixture, profile, response);
        let without = decided(&fixture, &document, &[]);
        assert_eq!(
            without.decision,
            Decision::Finding(SubIndication::CertificateChainGeneralFailure),
            "{profile:?}"
        );
        let supplied = decided(&fixture, &document, &CRLS);
        values_of(&fixture, &mut document, profile).expect("the values are added");
        for found in [supplied, decided(&fixture, &document, &[])] {
            assert_eq!(found.decision, Decision::Passed, "{profile:?}: {found:?}");
            assert_eq!(found.stage, Some(Stage::WithTime), "{profile:?}");
            assert!(found.best.is_some_and(|best| best < AT), "{found:?}");
            assert_eq!(
                found.tokens,
                [(
                    TimestampRole::Signature,
                    TokenIntegrity::Intact,
                    Some(Decision::Passed)
                )],
                "{profile:?}"
            );
            assert_eq!((found.faults, found.unread), (0, false), "{profile:?}");
        }
    }
}

#[test]
fn an_archived_historical_signature_has_both_tokens_judged() {
    let fixture = Fixture::historical();
    let (profile, response) = RESPONSES[0];
    let mut document = timestamped(&fixture, profile, response);
    values_of(&fixture, &mut document, profile).expect("the values are added");
    stamp(
        &fixture,
        &mut document,
        ExtendedKind::Archive141,
        LTA_PRE_EN,
    );
    let found = decided(&fixture, &document, &[]);
    assert_eq!(found.decision, Decision::Passed);
    let passed = |role| (role, TokenIntegrity::Intact, Some(Decision::Passed));
    assert_eq!(
        found.tokens,
        [
            passed(TimestampRole::Signature),
            passed(TimestampRole::Archive)
        ]
    );
}

#[test]
fn a_timestamp_over_an_unreadable_one_is_left_out_with_it() {
    // An archive timestamp takes in the signature timestamps before it. Once
    // one of them does not read, its own input is not known, so its imprint
    // is no evidence of a change; a timestamp beside it still counts.
    let fixture = Fixture::historical();
    for (profile, response) in &RESPONSES[1..] {
        let mut document = timestamped(&fixture, *profile, response);
        values_of(&fixture, &mut document, *profile).expect("the values are added");
        let xml = document.as_xml();
        let name = "SignatureTimeStamp";
        let start = xml.find(name).expect("a timestamp");
        let start = xml[..start].rfind('<').expect("its tag");
        let end = xml.rfind(name).expect("a closed timestamp") + name.len() + 1;
        let stamp = &xml[start..end];
        let token = stamp.find("EncapsulatedTimeStamp").expect("a token");
        let value = token + stamp[token..].find('>').expect("its value") + 1;
        let broken = [&stamp[..value], "AAAA", &stamp[value + 4..]].concat();
        let archive = stamp.replace("SignatureTimeStamp", "ArchiveTimeStamp");
        let last = xml
            .find("</xades:UnsignedSignatureProperties>")
            .expect("unsigned properties");
        let read = |first: &str| {
            let xml = [
                &xml[..start],
                first,
                &xml[start..last],
                &archive,
                &xml[last..],
            ]
            .concat();
            let document = XmlDocument::parse(&xml).expect("the document parses");
            decided(&fixture, &document, &[])
        };

        // The token is of the signature value, not of the archived elements.
        let whole = read("");
        let archived = whole.tokens.last().expect("the archive timestamp");
        assert_eq!(archived.0, TimestampRole::Archive, "{profile:?}");
        assert_ne!(archived.1, TokenIntegrity::Intact, "{profile:?}");

        // Neither its token, nor any field of the property.
        let tag = &stamp[..=stamp.find('>').expect("its tag ends")];
        let close = &stamp[stamp.rfind("</").expect("its end tag")..];
        let empty = [tag, close].concat();
        for unreadable in [broken, empty] {
            let found = read(&unreadable);
            assert!(found.unread, "{profile:?}");
            assert_eq!(found.decision, Decision::Passed, "{profile:?}: {found:?}");
            assert_eq!(
                found.tokens,
                [(
                    TimestampRole::Signature,
                    TokenIntegrity::Intact,
                    Some(Decision::Passed)
                )],
                "{profile:?}"
            );
        }
    }
}

#[test]
fn a_timestamp_that_names_no_canonicalization_uses_the_default_one() {
    // ETSI TS 101 903 V1.4.2 §7.1.4.2: Canonical XML 1.0 without comments.
    // The fixture's SignatureValue has the same form in it as in the
    // exclusive one its timestamp names, since the only namespace in its
    // scope is the one it uses; one more namespace there tells them apart.
    let fixture = Fixture::historical();
    let (profile, response) = RESPONSES[0];
    assert_eq!(profile, Profile::PreEn);
    let document = timestamped(&fixture, profile, response);
    let named = document.as_xml();
    let property = named
        .find("<xades:SignatureTimeStamp")
        .expect("a timestamp");
    let method = "<ds:CanonicalizationMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>";
    let implicit = [
        &named[..property],
        &named[property..].replacen(method, "", 1),
    ]
    .concat();
    assert_ne!(implicit, named);
    let read = |xml: &str| {
        let document = XmlDocument::parse(xml).expect("the document parses");
        decided(&fixture, &document, &CRLS)
    };
    assert_eq!(read(&implicit), read(named));

    let scoped = implicit.replacen("<Document>", "<Document xmlns:more=\"urn:more\">", 1);
    assert_ne!(scoped, implicit);
    let (integrity, best) = {
        let found = read(&scoped);
        (found.tokens[0].1, found.best)
    };
    assert_eq!(integrity, TokenIntegrity::ImprintMismatch);
    assert_eq!(best, Some(AT));
}
