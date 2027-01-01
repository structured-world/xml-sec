//! The ETSI EN 319 102-1 decision over the timestamped historical signatures.

use std::sync::Arc;

use super::content::{CRLS, Fixture, INTERMEDIATE, ROOT, account};
use super::{ExtendedKind, LTA_PRE_EN, Profile, RESPONSES, stamp, timestamped, values_of};
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{Anchor, Recognition, SubIndication};
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::XmlDocument;
use xml_sec::policy::{Instant as PolicyInstant, VerificationPolicy, XadesSyntax};
use xml_sec::xmldsig::{
    DefaultKeyResolver, KeyResolverConfig, VerificationRequest, VerifyContext,
    with_verified_request,
};
use xml_sec_xades::{
    Conditions, SignatureDecision, TimestampRole, TokenIntegrity, TrustedAnchor,
    ValidationConstraints, ValidationPolicy, decide,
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
    lost: Vec<TimestampRole>,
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
        lost: decision.unread_timestamps().to_vec(),
        unread: decision.unread().is_some(),
    }
}

/// The decision on the signature `sig` of `document` with `crls`.
fn decided(document: &XmlDocument, crls: &[&[u8]]) -> Found {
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
    let resolver = DefaultKeyResolver::new(KeyResolverConfig {
        trusted_certs: vec![ROOT.to_vec()],
        ..KeyResolverConfig::default()
    });
    let mut policy = VerificationPolicy::default();
    policy.key_trust.verify_x509_chains = true;
    policy.key_trust.verification_time = PolicyInstant::new(AT, 0);
    policy.xades_syntax = XadesSyntax::WithHistoricalVocabularies;
    let policy = ValidationPolicy::new(Arc::new(policy), ValidationConstraints::default());
    let context = VerifyContext::new()
        .shared_policy(Arc::clone(policy.verification()))
        .key_resolver(&resolver);
    let request = VerificationRequest::default();
    with_verified_request(document, &context, &request, &account(), |session| {
        let signature = session.evidence().signatures()[0].identity();
        let conditions = Conditions {
            now: Instant::new(AT, 0).expect("a whole second"),
            utc: &utc,
            anchors: &anchors,
            certificates: &[INTERMEDIATE],
            accuracies: &[],
            responders: &[],
            crls,
            responses: &[],
        };
        Ok(decide(&session, signature, &policy, &conditions, found))
    })
    .expect("the signature is processed")
    .expect("the decision completes")
}

#[test]
fn a_timestamped_historical_signature_is_decided_in_its_own_vocabulary() {
    // Its token proves a time before AT whichever vocabulary names it; the
    // statuses come from the caller, then from the signature's own values.
    let fixture = Fixture::historical();
    for (profile, response) in RESPONSES {
        let mut document = timestamped(&fixture, profile, response);
        let without = decided(&document, &[]);
        assert_eq!(
            without.decision,
            Decision::Finding(SubIndication::CertificateChainGeneralFailure),
            "{profile:?}"
        );
        let supplied = decided(&document, &CRLS);
        values_of(&fixture, &mut document, profile).expect("the values are added");
        for found in [supplied, decided(&document, &[])] {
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
    let found = decided(&document, &[]);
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
fn a_timestamp_over_an_unreadable_one_is_still_judged() {
    // An archive timestamp takes in the signature timestamps before it as the
    // document has them, whether their tokens or their fields read or not.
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
            decided(&document, &[])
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
            let roles_and_integrity: Vec<_> = found
                .tokens
                .iter()
                .map(|token| (token.0, token.1))
                .collect();
            assert_eq!(
                roles_and_integrity,
                [
                    (TimestampRole::Signature, TokenIntegrity::Intact),
                    (archived.0, archived.1)
                ],
                "{profile:?}"
            );
        }
    }
}

/// The answers of another TSA, whose certificate its tokens carry, to requests
/// for the signature, its two signature timestamps and its references, the
/// token of the first timestamp being `AAAA`.
const OVER_UNREADABLE: [(Profile, &[u8]); 2] = [
    (
        Profile::V111,
        include_bytes!("../fixtures/content/x-unreadable-v111.tsr"),
    ),
    (
        Profile::V122,
        include_bytes!("../fixtures/content/x-unreadable-v122.tsr"),
    ),
];

/// The signature of `profile` with an unreadable signature timestamp before
/// its own one, empty reference properties and a timestamp over them all that
/// has the token of `response` and names `targets`.
fn over_unreadable(profile: Profile, response: &[u8], targets: [&str; 5]) -> XmlDocument {
    let (_, own) = RESPONSES
        .into_iter()
        .find(|(own, _)| *own == profile)
        .expect("a fixture of the vocabulary");
    let document = timestamped(&Fixture::historical(), profile, own);
    let xml = document.as_xml();
    let open = "<ns1:SignatureTimeStamp ";
    let close = "</ns1:SignatureTimeStamp>";
    let start = xml.find(open).expect("a timestamp");
    let end = xml.find(close).expect("its end") + close.len();
    let named = |id: &str| xml[start..end].replacen(open, &format!("{open}Id=\"{id}\" "), 1);
    let with_token = |stamp: &str, token: &str| {
        let value = stamp.find("TimeStamp>").expect("a token") + "TimeStamp>".len();
        let rest = stamp[value..].find('<').expect("its end tag");
        [&stamp[..value], token, &stamp[value + rest..]].concat()
    };
    let broken = with_token(&named("broken"), "AAAA");
    let references = ["CompleteCertificateRefs", "CompleteRevocationRefs"].map(|name| {
        let namespace = profile.namespace();
        format!("<x:{name} xmlns:x=\"{namespace}\" Id=\"{name}\"></x:{name}>")
    });
    // The input names one element: V1.1.1 in a HashDataInfo with transforms of
    // its own, V1.2.2 in an Include.
    let input = match profile {
        Profile::V111 => "HashDataInfo",
        _ => "Include",
    };
    let stamp = named("outer").replace("SignatureTimeStamp", "SigAndRefsTimeStamp");
    let first = stamp.find(&format!("<ns1:{input}")).expect("its input");
    let last = match profile {
        Profile::V111 => stamp.find("<ns1:EncapsulatedTimeStamp"),
        _ => stamp.find("<ds:CanonicalizationMethod"),
    }
    .expect("the end of its input");
    let inputs = targets.map(|id| stamp[first..last].replacen("#sig-value", &format!("#{id}"), 1));
    // RFC 3161 §2.4.2: the token follows the status in the response.
    let token = response
        .windows(2)
        .skip(1)
        .position(|pair| pair == [0x30, 0x82])
        .expect("a token")
        + 1;
    let token = structured_base64::STANDARD
        .encode(&response[token..])
        .expect("the token is encoded");
    let outer = [&stamp[..first], &inputs.concat(), &stamp[last..]].concat();
    let added = [
        broken,
        named("own"),
        references.concat(),
        with_token(&outer, &token),
    ]
    .concat();
    XmlDocument::parse([&xml[..start], &added, &xml[end..]].concat()).expect("the document parses")
}

/// What a timestamp over the signature and its references names, in the order
/// of ETSI TS 101 903 V1.1.1 §7.6.1 and V1.2.2 §7.6.1.
const TARGETS: [&str; 5] = [
    "sig-value",
    "broken",
    "own",
    "CompleteCertificateRefs",
    "CompleteRevocationRefs",
];

#[test]
fn a_token_over_an_unreadable_one_is_intact() {
    // The input is the octets of the elements. A CMS token that does not read
    // is among them like any other text, so nothing of the input is lost.
    for (profile, response) in OVER_UNREADABLE {
        let found = decided(&over_unreadable(profile, response, TARGETS), &CRLS);
        let tokens: Vec<_> = found
            .tokens
            .iter()
            .map(|token| (token.0, token.1))
            .collect();
        assert_eq!(
            tokens,
            [
                (TimestampRole::Signature, TokenIntegrity::Intact),
                (
                    TimestampRole::SignatureAndReferences,
                    TokenIntegrity::Intact
                )
            ],
            "{profile:?}"
        );
        assert_eq!(found.decision, Decision::Passed, "{profile:?}: {found:?}");
        assert_eq!((found.faults, found.unread), (0, true), "{profile:?}");
    }
}

#[test]
fn an_xml_timestamp_is_there_and_does_not_read() {
    // The original grammars have the element, so the property itself reads. It
    // is a signature timestamp all the same, which a delay is measured to.
    for (profile, response) in RESPONSES {
        let document = timestamped(&Fixture::historical(), profile, response);
        let xml = document.as_xml();
        let name = "EncapsulatedTimeStamp>";
        let tag = xml.find(name).expect("a token");
        let start = xml[..tag].rfind('<').expect("its tag");
        let end = xml.rfind(name).expect("its end tag") + name.len();
        let prefix = &xml[start + 1..tag];
        let token = format!("<{prefix}XMLTimeStamp><Token/></{prefix}XMLTimeStamp>");
        let xml = [&xml[..start], &token, &xml[end..]].concat();
        let document = XmlDocument::parse(&xml).expect("the document parses");
        let found = decided(&document, &CRLS);
        assert!(found.tokens.is_empty() && found.unread, "{profile:?}");
        assert_eq!(found.lost, [TimestampRole::Signature], "{profile:?}");
        assert_eq!(found.best, Some(AT), "{profile:?}");
    }
}

#[test]
fn an_input_that_is_lost_is_no_mismatch_and_proves_nothing() {
    // The same token in a property that names an element the document does not
    // have: what it stamps is not known, so there is a cause and no imprint
    // compared.
    for (profile, response) in OVER_UNREADABLE {
        let mut targets = TARGETS;
        targets[1] = "absent";
        let found = decided(&over_unreadable(profile, response, targets), &CRLS);
        let outer = found.tokens.last().expect("the outer token");
        assert_eq!(outer.0, TimestampRole::SignatureAndReferences);
        assert_eq!(outer.1, TokenIntegrity::Rejected, "{profile:?}");
        assert_ne!(outer.2, Some(Decision::Passed), "{profile:?}");
        assert_eq!(found.faults, 1, "{profile:?}");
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
        decided(&document, &CRLS)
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
