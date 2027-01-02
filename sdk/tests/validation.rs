//! One call over independently produced signatures.
//!
//! The fixtures are those of `xml-sec-xades`: OpenSSL issued every
//! certificate, CRL, OCSP response and token, xmlsec1 the XML signatures.
#![expect(clippy::expect_used, reason = "a fixture that fails is a test failure")]

use std::cell::Cell;
use std::sync::Arc;

use structured_signature::xades::{ValidationConstraints, Xades, XadesPolicy};
use structured_signature::{
    AnchorRecognition, Baseline, Cancellation, Coverage, Decision, Detached, Diagnostic, Error,
    Evidence, Indication, Integrity, Level, Memory, MemoryAccount, MemoryError, Missing, Object,
    ObjectState, PolicyProfile, Qualification, Report, RustCryptoProvider, SignatureReport,
    Stamped, SubIndication, TimestampState, Trust, TrustAnchor, TrustRecognition, Utc, Validator,
};

use xml_sec::policy::{SigningPolicy, XadesSyntax};
use xml_sec::xmldsig::uri::HeldResource;
use xml_sec::xmldsig::{RsaSigningKey, SignContext, UriTypeSet};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../crates/xml-sec-xades/tests/fixtures/", $name))
    };
}

const ROOT: &[u8] = fixture!("levels/root.der");
const OUTSIDER: &[u8] = fixture!("levels/outsider.der");
const B_T: &[u8] = fixture!("levels/b-t.xml");
const B_T_PARALLEL: &[u8] = fixture!("levels/b-t-parallel.xml");
const B_LT: &[u8] = fixture!("levels/b-lt.xml");
const B_LT_COUNTERSIGNED: &[u8] = fixture!("levels/b-lt-countersigned.xml");
const B_LT_DETACHED: &[u8] = fixture!("levels/b-lt-detached.xml");
const B_LTA: &[u8] = fixture!("levels/b-lta.xml");
const DETACHED: &[u8] = fixture!("levels/detached.txt");
const CONTENT_ROOT: &[u8] = fixture!("content/root.der");
const CONTENT_INTERMEDIATE: &[u8] = fixture!("content/intermediate.der");
const CONTENT_SIGNER: &[u8] = fixture!("content/signer.der");
const CONTENT_KEY: &str =
    include_str!("../../crates/xml-sec-xades/tests/fixtures/content/signer.key");

/// Inside every fixture certificate and CRL window.
const AT: i64 = 1_800_000_000;

fn trust(anchor: &[u8]) -> Trust {
    let utc = Utc::new(-2_208_988_800, 4_102_444_800, Vec::new()).expect("a period");
    Trust::new(vec![TrustAnchor::always(anchor.to_vec())], utc)
}

fn validator() -> Validator {
    Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust(ROOT)).expect("the profile")
}

fn account(memory: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(memory, work)))
}

fn ample() -> Memory {
    account(1 << 26, usize::MAX)
}

fn report(document: &[u8]) -> Report {
    let report = validator().validate(document).at(AT).execute(&ample());
    report.expect("the validation completes")
}

fn only(report: &Report) -> &SignatureReport {
    let [signature] = report.signatures() else {
        panic!("one signature: {report:?}");
    };
    signature
}

/// `document` with its first `from` replaced by `to`.
fn changed(document: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = str::from_utf8(document).expect("the fixtures are UTF-8");
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1).into_bytes()
}

#[test]
fn every_level_is_named_with_its_facts() {
    for (document, level) in [(B_T, Level::T), (B_LT, Level::Lt), (B_LTA, Level::Lta)] {
        let report = report(document);
        let signature = only(&report);
        assert_eq!(signature.baseline(), Baseline::Achieved(level));
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
        assert_eq!(signature.qualification(), Qualification::NotEvaluated);
        assert!(signature.signer().is_some());
        assert_eq!(signature.countersigns(), None);
        let [chain] = signature.chains() else {
            panic!("one path: {signature:?}");
        };
        assert!(chain.accepted);
        assert_eq!(chain.anchor, 0);
        assert_eq!(chain.certificates.last().map(|last| &**last), Some(ROOT));
        let stamp = &signature.timestamps()[0];
        assert_eq!(stamp.stamped, Stamped::Signature);
        assert_eq!(stamp.state, TimestampState::Intact);
        assert!(stamp.made.is_some());
        assert_eq!(
            signature.archive_intact(),
            (level == Level::Lta).then_some(true)
        );
    }
}

#[test]
fn a_complete_signature_passes_and_misses_nothing() {
    for document in [B_LT, B_LTA] {
        let report = report(document);
        let signature = only(&report);
        assert_eq!(signature.decision(), Decision::Passed);
        assert_eq!(signature.indication(), Indication::TotalPassed);
        assert_eq!(signature.missing().count(), 0);
        let proven = signature.proven_at().expect("a time stamp proves a time");
        assert!(proven.seconds() < AT);
    }
}

#[test]
fn a_status_that_is_missing_is_named_and_can_be_supplied() {
    let bare = report(B_T);
    let signature = only(&bare);
    assert_eq!(signature.indication(), Indication::Indeterminate);
    assert!(
        signature
            .missing()
            .any(|missing| missing == Missing::SignerStatus)
    );
    // The CRLs a B-LT signature of the same certificates embeds.
    let text = str::from_utf8(B_LT).expect("the fixtures are UTF-8");
    let crls: Vec<Vec<u8>> = embedded(text, "EncapsulatedCRLValue");
    let responses: Vec<Vec<u8>> = embedded(text, "EncapsulatedOCSPValue");
    let certificates: Vec<Vec<u8>> = embedded(text, "EncapsulatedX509Certificate");
    let [crls, responses, certificates] =
        [&crls, &responses, &certificates].map(|each| borrowed(each));
    let supplied = validator()
        .validate(B_T)
        .at(AT)
        .with_evidence(Evidence {
            certificates: &certificates,
            crls: &crls,
            ocsp_responses: &responses,
        })
        .execute(&ample())
        .expect("the validation completes");
    let signature = only(&supplied);
    assert_eq!(signature.decision(), Decision::Passed);
    assert_eq!(signature.missing().count(), 0);
    // What the caller holds is not in the document, so its level stays.
    assert_eq!(signature.baseline(), Baseline::Achieved(Level::T));
}

/// The DER values of every element `name`.
fn embedded(xml: &str, name: &str) -> Vec<Vec<u8>> {
    let (open, close) = (format!("<xades:{name}>"), format!("</xades:{name}>"));
    xml.split(&open)
        .skip(1)
        .map(|rest| {
            let end = rest.find(&close).expect("the element ends");
            decoded(&rest[..end])
        })
        .collect()
}

fn borrowed(values: &[Vec<u8>]) -> Vec<&[u8]> {
    values.iter().map(Vec::as_slice).collect()
}

fn decoded(text: &str) -> Vec<u8> {
    let text: String = text.split_ascii_whitespace().collect();
    structured_base64::STANDARD
        .decode(text.as_bytes())
        .expect("the fixture is base64")
}

#[test]
fn a_missing_object_is_not_a_changed_one() {
    let state = |objects: &[Detached<'_>]| {
        let report = validator()
            .validate(B_LT_DETACHED)
            .at(AT)
            .with_detached(objects)
            .execute(&ample())
            .expect("the validation completes");
        let signature = only(&report);
        let [covered] = signature.covered() else {
            panic!("one object: {signature:?}");
        };
        assert!(matches!(&covered.object, Object::Detached(name) if &**name == "detached.txt"));
        let named = signature
            .missing()
            .any(|missing| missing == Missing::Object("detached.txt"));
        (covered.state, named, signature.decision())
    };
    let object = |name, bytes| Detached { name, bytes };
    let absent = Decision::Finding(SubIndication::SignedDataNotFound);
    assert_eq!(state(&[]), (ObjectState::Missing, true, absent));
    // An object the signature does not name helps nothing.
    assert_eq!(
        state(&[object("other.txt", DETACHED)]),
        (ObjectState::Missing, true, absent)
    );
    assert_eq!(
        state(&[object("detached.txt", b"another text")]),
        (
            ObjectState::Changed,
            false,
            Decision::Finding(SubIndication::HashFailure)
        )
    );
    assert_eq!(
        state(&[object("detached.txt", DETACHED)]),
        (ObjectState::Intact, false, Decision::Passed)
    );
}

#[test]
fn each_of_several_signatures_has_its_own_answer() {
    let parallel = report(B_T_PARALLEL);
    assert_eq!(parallel.signatures().len(), 2);
    for signature in parallel.signatures() {
        assert_eq!(signature.countersigns(), None);
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
    }
    let nested = report(B_LT_COUNTERSIGNED);
    let [outer, counter] = nested.signatures() else {
        panic!("a countersigned signature: {nested:?}");
    };
    assert_eq!(outer.countersigns(), None);
    assert_eq!(counter.countersigns(), Some(true));
    assert_eq!(outer.decision(), Decision::Passed);
    assert_eq!(outer.baseline(), Baseline::Achieved(Level::Lt));
}

#[test]
fn one_broken_signature_leaves_the_others() {
    // The value of the second signature alone is altered.
    let text = str::from_utf8(B_T_PARALLEL).expect("the fixtures are UTF-8");
    let second = text.rfind("SignatureValue").expect("two signatures");
    let start = text[..second].rfind("SignatureValue").expect("its start");
    let at = start + text[start..].find('>').expect("the tag ends") + 30;
    let other = if &text[at..=at] == "A" { "B" } else { "A" };
    let altered = format!("{}{other}{}", &text[..at], &text[at + 1..]);
    let report = report(altered.as_bytes());
    let [first, second] = report.signatures() else {
        panic!("two signatures: {report:?}");
    };
    assert_eq!(first.integrity(), Some(Integrity::Intact));
    assert_eq!(first.baseline(), Baseline::Achieved(Level::T));
    assert_eq!(second.integrity(), Some(Integrity::Broken));
    assert_eq!(second.indication(), Indication::TotalFailed);
    assert_eq!(second.baseline(), Baseline::NotAchieved);
    // Nobody is shown to have signed what it names.
    assert_eq!(second.covered().len(), 0, "{second:?}");
    assert_eq!(first.covered().len(), 1, "{first:?}");
}

#[test]
fn what_is_covered_is_stated_without_the_signature_s_own_properties() {
    let report = report(B_LT);
    let signature = only(&report);
    let [covered] = signature.covered() else {
        panic!("one object: {signature:?}");
    };
    assert_eq!(covered.state, ObjectState::Intact);
    assert_eq!(covered.object, Object::Document);
    assert_eq!(covered.coverage, Some(Coverage::WithoutSignature));
}

/// `<doc>` with `content` and a signature without `XAdES` properties whose one
/// reference is to `#part` and has the attributes `kind`. `key_info` is its
/// `X509Data`.
fn plain(content: &str, kind: &str, key_info: &str) -> String {
    plain_with_object(content, kind, key_info, "")
}

/// [`plain`] with `object` after the `KeyInfo` of the signature.
fn plain_with_object(content: &str, kind: &str, key_info: &str, object: &str) -> String {
    signed(content, &reference("#part", kind), key_info, object)
}

/// A template of a reference to `uri` with the attributes `kind`.
fn reference(uri: &str, kind: &str) -> String {
    format!(
        "<ds:Reference URI=\"{uri}\"{kind}><ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <ds:DigestValue/></ds:Reference>"
    )
}

fn signed(content: &str, references: &str, key_info: &str, object: &str) -> String {
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let template = format!(
        "<doc>{content}<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>\
         {references}</ds:SignedInfo><ds:SignatureValue/>\
         <ds:KeyInfo><ds:X509Data>{key_info}</ds:X509Data></ds:KeyInfo>{object}</ds:Signature></doc>"
    );
    let key = RsaSigningKey::from_pkcs8_pem(CONTENT_KEY).expect("the fixture key");
    let signed = SignContext::new(&key)
        .policy(policy)
        .sign_template(&template);
    signed.expect("the template signs").output
}

fn carried_certificate() -> String {
    let certificate = structured_base64::STANDARD
        .encode(CONTENT_SIGNER)
        .expect("a short certificate");
    format!("<ds:X509Certificate>{certificate}</ds:X509Certificate>")
}

#[test]
fn an_object_that_only_claims_to_be_the_properties_is_stated() {
    let kind = " Type=\"http://uri.etsi.org/01903#SignedProperties\"";
    for content in [
        "<SignedProperties Id=\"part\">text</SignedProperties>",
        // Of the right vocabulary, and of no signature.
        "<SignedProperties xmlns=\"http://uri.etsi.org/01903/v1.3.2#\" Id=\"part\"/>",
    ] {
        let report = report(plain(content, kind, &carried_certificate()).as_bytes());
        let signature = only(&report);
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
        let [covered] = signature.covered() else {
            panic!("one object: {signature:?}");
        };
        assert_eq!(part(&covered.object), (Some("part"), 2));
    }
}

/// The identifier and the position of an object that is a part.
fn part(object: &Object) -> (Option<&str>, usize) {
    match object {
        Object::Part { id, position } => (id.as_deref(), *position),
        other => panic!("a part: {other:?}"),
    }
}

#[test]
fn two_parts_are_told_apart_however_they_are_named() {
    // Neither has the attribute `Id`. Each has the identifier it was found by,
    // however the reference writes that (XPointer Framework §§3-4), and its
    // place. The comment of the second is not covered, and it is whole all
    // the same.
    // https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#escaping
    let content = "<a xml:id=\"one\">1</a><b><c xml:id=\"two\">2<!-- no --></c></b>";
    let uris = ["#xpointer(id('one'))", "#xpointer(id('two'))", "#t%77o"];
    let references: String = uris.iter().map(|uri| reference(uri, "")).collect();
    let document = signed(content, &references, &carried_certificate(), "");
    let found = report(document.as_bytes());
    let signature = only(&found);
    assert_eq!(signature.integrity(), Some(Integrity::Intact));
    let parts: Vec<_> = signature
        .covered()
        .iter()
        .map(|covered| part(&covered.object))
        .collect();
    let two = (Some("two"), 4);
    assert_eq!(parts, [(Some("one"), 2), two, two]);
    for covered in signature.covered() {
        assert_eq!(covered.coverage, Some(Coverage::Whole), "{covered:?}");
    }

    let altered = document.replace(">2<", ">3<");
    let altered = report(altered.as_bytes());
    let states: Vec<_> = only(&altered)
        .covered()
        .iter()
        .map(|covered| covered.state)
        .collect();
    let changed = ObjectState::Changed;
    assert_eq!(states, [ObjectState::Intact, changed, changed]);
}

#[test]
fn application_data_inside_the_signature_is_not_its_properties() {
    // Named and placed as deep as the properties of the signature are. Only
    // `Object/QualifyingProperties` of one vocabulary holds properties.
    // The older vocabularies have a reference type of their own.
    let any = "http://uri.etsi.org/01903#SignedProperties";
    let v122 = "http://uri.etsi.org/01903/v1.2.2#SignedProperties";
    let v111 = "http://uri.etsi.org/01903/v1.1.1#SignedProperties";
    for (kind, parent, version, hidden) in [
        (any, "x:QualifyingProperties", "v1.3.2#", true),
        (v122, "x:QualifyingProperties", "v1.2.2#", true),
        (v111, "x:QualifyingProperties", "v1.1.1#", true),
        // No such vocabulary, however its name begins, and one that has no
        // signed properties.
        (any, "x:QualifyingProperties", "vbogus", false),
        (any, "x:QualifyingProperties", "v1.4.1#", false),
        (any, "payload", "v1.3.2#", false),
        (any, "x:payload", "v1.3.2#", false),
        (any, "o:QualifyingProperties", "v1.3.2#", false),
        // No type of any vocabulary.
        (
            "urn:example:other",
            "x:QualifyingProperties",
            "v1.3.2#",
            false,
        ),
    ] {
        let kind = &format!(" Type=\"{kind}\"");
        let object = format!(
            "<ds:Object><{parent} xmlns:x=\"http://uri.etsi.org/01903/{version}\" \
             xmlns:o=\"http://uri.etsi.org/01903/v1.2.2#\">\
             <x:SignedProperties Id=\"part\">data</x:SignedProperties></{parent}></ds:Object>"
        );
        let document = plain_with_object("", kind, &carried_certificate(), &object);
        let report = report(document.as_bytes());
        let signature = only(&report);
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
        let case = format!("{parent} {version}");
        assert_eq!(signature.covered().is_empty(), hidden, "{case}");
    }
}

#[test]
fn an_unprocessed_manifest_entry_is_stated_whatever_it_claims() {
    // The policy does not process the Manifest, so nothing is known of the
    // target: what it is, or how much of it was signed. The type is the
    // document's own claim. A reference may have no URI at all (XMLDSig 1.1
    // §4.4.3), which is not one that is empty.
    let kind = " Type=\"http://www.w3.org/2000/09/xmldsig#Manifest\"";
    for written in [Some("#other"), Some(""), Some("annex.pdf"), None] {
        let uri = written.map_or(String::new(), |uri| format!("URI=\"{uri}\" "));
        let entry = format!(
            "<ds:Object><ds:Manifest Id=\"part\"><ds:Reference {uri}\
             Type=\"http://uri.etsi.org/01903#SignedProperties\">\
             <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
             <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>\
             </ds:Reference></ds:Manifest></ds:Object>"
        );
        let document = plain_with_object("", kind, &carried_certificate(), &entry);
        let report = report(document.as_bytes());
        let signature = only(&report);
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
        let unchecked = signature
            .covered()
            .iter()
            .find(|covered| covered.state == ObjectState::Unchecked)
            .expect("the entry is stated");
        let Object::Unresolved(uri) = &unchecked.object else {
            panic!("nothing was resolved: {unchecked:?}");
        };
        assert_eq!(uri.as_deref(), written);
        assert_eq!(unchecked.coverage, None);
    }
}

#[test]
fn the_level_is_that_of_the_chain_that_was_decided_on() {
    // The signer's own certificate is an anchor too, and one that is not
    // recognized: the path it makes alone is valid and comes first, and the
    // signature is decided on the one to the root.
    let text = str::from_utf8(B_LT).expect("the fixtures are UTF-8");
    let (_, rest) = text.split_once("<ds:X509Certificate>").expect("a signer");
    let (signer, _) = rest.split_once('<').expect("its end");
    let root = TrustAnchor::always(ROOT.to_vec());
    let refused = TrustAnchor {
        recognition: AnchorRecognition {
            current: TrustRecognition::NotRecognized,
            over_interval: TrustRecognition::NotRecognized,
        },
        ..TrustAnchor::always(decoded(signer))
    };
    let level = |anchors: &[&TrustAnchor]| {
        let utc = Utc::new(-2_208_988_800, 4_102_444_800, Vec::new()).expect("a period");
        let anchors = anchors.iter().map(|anchor| (*anchor).clone());
        let trust = Trust::new(anchors.collect(), utc);
        let report = Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust)
            .expect("the profile")
            .validate(B_LT)
            .at(AT)
            .execute(&ample())
            .expect("the validation completes");
        let signature = only(&report);
        let chains = signature.chains();
        assert!(chains.iter().all(|chain| chain.accepted));
        (signature.decision(), chains.len(), signature.baseline())
    };
    let complete = Baseline::Achieved(Level::Lt);
    assert_eq!(level(&[&root]), (Decision::Passed, 1, complete));
    assert_eq!(level(&[&root, &refused]), (Decision::Passed, 2, complete));
}

#[test]
fn a_timestamp_that_does_not_read_is_reported_as_one() {
    let archive = "<xadesv141:ArchiveTimeStamp";
    let open = "<xades:EncapsulatedTimeStamp>";
    let text = str::from_utf8(B_LTA).expect("the fixtures are UTF-8");
    let broken = |from: usize| {
        let at = from + text[from..].find(open).expect("a token") + open.len();
        format!("{}****{}", &text[..at], &text[at + 4..])
    };
    let states = |document: &str| {
        let report = report(document.as_bytes());
        let signature = only(&report);
        let states: Vec<_> = signature
            .timestamps()
            .iter()
            .map(|stamp| (stamp.stamped, stamp.state))
            .collect();
        (states, signature.archive_intact())
    };
    let at = text.find(archive).expect("an archive timestamp");
    assert_eq!(
        states(&broken(at)),
        (
            vec![
                (Stamped::Signature, TimestampState::Intact),
                (Stamped::Archive, TimestampState::Broken),
            ],
            Some(false)
        )
    );
    // The archive timestamp covers the signature timestamp as it was.
    assert_eq!(
        states(&broken(0)),
        (
            vec![
                (Stamped::Archive, TimestampState::Broken),
                (Stamped::Signature, TimestampState::Broken),
            ],
            Some(false)
        )
    );
}

#[test]
fn a_plain_signature_may_name_a_supplied_certificate() {
    // The subject of the fixture's signer, which the document does not carry.
    let named = "<ds:X509SubjectName>CN=xml-sec XAdES Test Signer</ds:X509SubjectName>";
    let document = plain("<part Id=\"part\">text</part>", "", named);
    let validator = Validator::new(
        RustCryptoProvider,
        PolicyProfile::Xades,
        trust(CONTENT_ROOT),
    )
    .expect("the profile");
    let run = |certificates: &[&[u8]]| {
        validator
            .validate(document.as_bytes())
            .at(AT)
            .with_evidence(Evidence {
                certificates,
                ..Evidence::default()
            })
            .execute(&ample())
            .expect("the validation completes")
    };
    let supplied = run(&[CONTENT_SIGNER, CONTENT_INTERMEDIATE]);
    let signature = only(&supplied);
    assert_eq!(signature.signer(), Some(CONTENT_SIGNER), "{signature:?}");
    assert!(signature.chains().iter().any(|chain| chain.accepted));
    let bare = run(&[]);
    let signature = only(&bare);
    assert_eq!(signature.signer(), None);
    assert_eq!(
        signature.decision(),
        Decision::Finding(SubIndication::NoSigningCertificateFound)
    );
    assert!(
        signature
            .missing()
            .any(|missing| missing == Missing::SigningCertificate)
    );
}

#[test]
fn an_unknown_anchor_is_a_question_of_trust_only() {
    let validator = Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust(OUTSIDER))
        .expect("the profile");
    let report = validator
        .validate(B_LT)
        .at(AT)
        .execute(&ample())
        .expect("the validation completes");
    let signature = only(&report);
    assert_eq!(signature.integrity(), Some(Integrity::Intact));
    assert_eq!(
        signature.decision(),
        Decision::Finding(SubIndication::NoCertificateChainFound)
    );
    // Its level needs the path that was not found.
    assert_eq!(signature.baseline(), Baseline::Undetermined);
}

#[test]
fn a_refused_algorithm_is_a_finding_with_its_reason() {
    let weak = changed(
        B_LT,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    );
    let unknown = changed(
        B_LT,
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "urn:example:unknown",
    );
    for (document, sub) in [
        (weak, SubIndication::CryptoConstraintsFailureNoPoe),
        (
            unknown,
            SubIndication::Custom(structured_signature::CustomFinding::UnsupportedAlgorithm),
        ),
    ] {
        let report = report(&document);
        let signature = only(&report);
        assert_eq!(signature.decision(), Decision::Finding(sub));
        assert_eq!(signature.stage(), None);
        assert_eq!(signature.integrity(), None);
        assert!(matches!(
            signature.diagnostics(),
            [Diagnostic::Refused(reason)] if !reason.is_empty()
        ));
        // Its signer was not looked for, so no certificate can help.
        assert_eq!(signature.missing().count(), 0);
    }
}

#[test]
fn each_token_that_does_not_read_has_its_own_diagnostic() {
    // Base64 of no DER, then of an INTEGER, which is no CMS.
    let broken = ["AAAA", "AgEF"].map(|token| {
        format!(
            "<xades:SignatureTimeStamp><ds:CanonicalizationMethod \
             Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
             <xades:EncapsulatedTimeStamp>{token}\
             </xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>"
        )
    });
    let open = "<xades:UnsignedSignatureProperties>";
    let document = changed(B_LT, open, &format!("{open}{}", broken.concat()));
    let report = report(&document);
    let signature = only(&report);
    assert_eq!(signature.decision(), Decision::Passed);
    let [
        Diagnostic::PropertiesUnread(first),
        Diagnostic::PropertiesUnread(second),
        // No baseline level has a token that does not read.
        Diagnostic::Baseline(_),
    ] = signature.diagnostics()
    else {
        panic!("{:?}", signature.diagnostics());
    };
    assert!(first.starts_with("token 0: "), "{first:?}");
    assert!(second.starts_with("token 1: "), "{second:?}");
}

#[test]
fn a_time_the_utc_table_does_not_cover_proves_nothing() {
    // The table ends before the fixture's token was made.
    let utc = Utc::new(0, 86_400, Vec::new()).expect("a period");
    let trust = Trust::new(vec![TrustAnchor::always(ROOT.to_vec())], utc);
    let validator =
        Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust).expect("the profile");
    let report = validator
        .validate(B_LT)
        .at(AT)
        .execute(&ample())
        .expect("the validation completes");
    let signature = only(&report);
    assert_eq!(signature.integrity(), Some(Integrity::Intact));
    assert_eq!(signature.baseline(), Baseline::Achieved(Level::B));
    let proven = signature.proven_at().expect("the time of the validation");
    assert_eq!(proven.seconds(), AT);
    // A status the document carries is no evidence then.
    assert_eq!(signature.indication(), Indication::Indeterminate);
    let mut missing = signature.missing();
    assert!(missing.any(|missing| missing == Missing::SignerStatus));
    // One the caller holds may revoke, so it is not passed over.
    let text = str::from_utf8(B_LT).expect("the fixtures are UTF-8");
    let crls = embedded(text, "EncapsulatedCRLValue");
    let error = validator
        .validate(B_T)
        .at(AT)
        .with_evidence(Evidence {
            crls: &borrowed(&crls),
            ..Evidence::default()
        })
        .execute(&ample())
        .expect_err("the status cannot be read");
    assert!(matches!(error, Error::Incomplete { .. }), "{error:?}");
}

#[test]
fn an_unsigned_document_is_known_to_be_unsigned() {
    assert_eq!(report(b"<doc/>").signatures().len(), 0);
}

#[test]
fn the_constraints_of_the_policy_apply_to_the_decision() {
    // Every status of the fixture is older than no time at all.
    let mut policy =
        XadesPolicy::from_profile(&RustCryptoProvider, PolicyProfile::Xades).expect("the profile");
    policy.constraints = ValidationConstraints {
        max_revocation_age_seconds: Some(0),
        ..ValidationConstraints::default()
    };
    let format = Xades::new(Arc::new(RustCryptoProvider), policy).expect("the policy");
    let report = Validator::without_formats(trust(ROOT))
        .with_format(format)
        .expect("one format")
        .validate(B_LT)
        .at(AT)
        .execute(&ample())
        .expect("the validation completes");
    assert_eq!(
        only(&report).decision(),
        Decision::Finding(SubIndication::TryLater)
    );
}

/// The report on a signature that signs properties in the vocabulary of
/// `namespace`, claiming to be made at `time`.
fn historical(namespace: &str, kind: &str, time: &str) -> Report {
    // ETSI TS 101 903 V1.1.1 has digest elements of its own.
    let digest = if namespace.ends_with("v1.1.1#") {
        "x"
    } else {
        "ds"
    };
    // The digest, issuer and serial number of `CONTENT_SIGNER`.
    let object = format!(
        "<ds:Object><x:QualifyingProperties xmlns:x=\"{namespace}\" Target=\"#sig\">\
         <x:SignedProperties Id=\"part\"><x:SignedSignatureProperties>\
         <x:SigningTime>{time}</x:SigningTime><x:SigningCertificate><x:Cert><x:CertDigest>\
         <{digest}:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
         <{digest}:DigestValue>MjAKJI2xvz9+Im/QHwtBQMfRr7NvXdI2UanV9ElJF/Q=</{digest}:DigestValue>\
         </x:CertDigest><x:IssuerSerial>\
         <ds:X509IssuerName>CN=xml-sec XAdES Test Intermediate</ds:X509IssuerName>\
         <ds:X509SerialNumber>610837234052056170404660979364653163146454188446</ds:X509SerialNumber>\
         </x:IssuerSerial></x:Cert></x:SigningCertificate><x:SignaturePolicyIdentifier>\
         <x:SignaturePolicyImplied/></x:SignaturePolicyIdentifier></x:SignedSignatureProperties>\
         </x:SignedProperties></x:QualifyingProperties></ds:Object>"
    );
    let references = [
        reference("#data", ""),
        reference("#part", &format!(" Type=\"{kind}\"")),
    ]
    .concat();
    let data = "<data Id=\"data\"/>";
    // No reference covers the element itself, so naming it changes no digest.
    let document = signed(data, &references, &carried_certificate(), &object).replacen(
        "<ds:Signature ",
        "<ds:Signature Id=\"sig\" ",
        1,
    );
    let mut policy =
        XadesPolicy::from_profile(&RustCryptoProvider, PolicyProfile::Xades).expect("the profile");
    policy.verification.xades_syntax = XadesSyntax::WithHistoricalVocabularies;
    let format = Xades::new(Arc::new(RustCryptoProvider), policy).expect("the policy");
    Validator::without_formats(trust(CONTENT_ROOT))
        .with_format(format)
        .expect("one format")
        .validate(document.as_bytes())
        .at(AT)
        .with_evidence(Evidence {
            certificates: &[CONTENT_INTERMEDIATE],
            ..Evidence::default()
        })
        .execute(&ample())
        .expect("the validation completes")
}

const PRE_EN: (&str, &str) = (
    "http://uri.etsi.org/01903/v1.3.2#",
    "http://uri.etsi.org/01903#SignedProperties",
);

#[test]
fn the_baseline_levels_do_not_describe_a_historical_signature() {
    // EN 319 132-1 V1.3.1 §6 defines its levels for its own properties.
    let v111 = (
        "http://uri.etsi.org/01903/v1.1.1#",
        "http://uri.etsi.org/01903/v1.1.1#SignedProperties",
    );
    let v122 = (
        "http://uri.etsi.org/01903/v1.2.2#",
        "http://uri.etsi.org/01903/v1.2.2#SignedProperties",
    );
    for (namespace, kind) in [v111, v122, PRE_EN] {
        let report = historical(namespace, kind, "2026-06-01T00:00:00Z");
        let signature = only(&report);
        assert_eq!(signature.integrity(), Some(Integrity::Intact));
        assert!(
            signature.chains().iter().any(|chain| chain.accepted),
            "{namespace}: {signature:?}"
        );
        assert!(signature.claimed_at().is_some(), "{namespace}: it is read");
        assert_eq!(
            signature.baseline(),
            Baseline::NotApplicable,
            "{namespace}: {signature:?}"
        );
    }
}

#[test]
fn the_year_before_the_first_is_the_first_before_the_common_era() {
    // XML Schema 1.0 Part 2 §3.2.7: there is no year 0000.
    let claimed = |time| {
        let report = historical(PRE_EN.0, PRE_EN.1, time);
        let signature = only(&report);
        let claimed = signature.claimed_at();
        claimed
            .unwrap_or_else(|| panic!("{time}: {signature:?}"))
            .seconds()
    };
    let first = claimed("0001-01-01T00:00:00Z");
    assert_eq!(first - claimed("-0001-12-31T00:00:00Z"), 86_400);
    // 1 BCE is the leap year before the first.
    assert_eq!(first - claimed("-0001-01-01T00:00:00Z"), 366 * 86_400);
}

#[test]
fn a_request_that_contradicts_itself_is_refused() {
    let twice = [Detached {
        name: "detached.txt",
        bytes: DETACHED,
    }; 2];
    let error = validator()
        .validate(B_LT_DETACHED)
        .at(AT)
        .with_detached(&twice)
        .execute(&ample())
        .expect_err("one name, two objects");
    assert!(matches!(error, Error::Invalid(_)), "{error:?}");
}

#[test]
fn supplied_certificates_are_paid_for_before_they_are_copied() {
    let large = vec![0; 1 << 20];
    let error = validator()
        .validate(B_LT)
        .at(AT)
        .with_evidence(Evidence {
            certificates: &[&large],
            ..Evidence::default()
        })
        .execute(&account(1 << 20, usize::MAX))
        .expect_err("the account holds less");
    assert!(
        matches!(error, Error::Resource(MemoryError::LimitExceeded)),
        "{error:?}"
    );
}

#[test]
fn the_index_of_the_detached_objects_is_paid_for() {
    // No object is read, and the document needs a fraction of the account. The
    // index alone exceeds it, whatever the width of a pointer.
    let limit = 1 << 21;
    let count = limit / size_of::<HeldResource<'_>>() + 1;
    let names: Vec<String> = (0..count).map(|index| index.to_string()).collect();
    let objects: Vec<Detached<'_>> = names
        .iter()
        .map(|name| Detached { name, bytes: &[] })
        .collect();
    let run = |objects| {
        validator()
            .validate(B_LT)
            .at(AT)
            .with_detached(objects)
            .execute(&account(limit, usize::MAX))
            .map(drop)
    };
    run(&objects[..8]).expect("the validation completes");
    let error = run(&objects).expect_err("the account holds less");
    assert!(
        matches!(error, Error::Resource(MemoryError::LimitExceeded)),
        "{error:?}"
    );
}

#[test]
fn a_used_up_account_is_an_error_at_every_point() {
    // Wherever the limit falls, there is no report about a part.
    let validator = validator();
    let run = |work: &Memory| validator.validate(B_LTA).at(AT).execute(work);
    let enough = ample();
    drop(run(&enough).expect("the validation completes"));
    let spent = enough.work_used();
    for step in 0..40 {
        let work = spent * step / 40;
        let error = run(&account(1 << 26, work)).expect_err("too little work");
        assert!(
            matches!(error, Error::Resource(MemoryError::WorkExceeded)),
            "{work}: {error:?}"
        );
    }
    for step in 0..12 {
        let error = run(&account(1 << step, usize::MAX)).expect_err("too little memory");
        assert!(
            matches!(error, Error::Resource(MemoryError::LimitExceeded)),
            "{step}: {error:?}"
        );
    }
}

/// Cancels at the checkpoint after `left` more.
struct Countdown(Cell<u32>);

impl Cancellation for Countdown {
    fn is_cancelled(&self) -> bool {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        left == 0
    }
}

#[test]
fn a_cancelled_operation_ends_alone() {
    let validator = validator();
    let work = ample();
    let run = |left| {
        let countdown = Countdown(Cell::new(left));
        validator
            .validate(B_LTA)
            .at(AT)
            .cancelled_by(&countdown)
            .execute(&work)
    };
    let mut points = 0;
    while let Err(error) = run(points) {
        assert!(matches!(error, Error::Cancelled), "{points}: {error:?}");
        points += 1;
        assert!(points < 100, "the operation ends");
    }
    // Before the format is chosen, inside it, and around each signature.
    assert!(points > 5, "{points}");
    // The account serves the next operation.
    let report = validator.validate(B_LTA).at(AT).execute(&work);
    assert_eq!(
        only(&report.expect("the validation completes")).decision(),
        Decision::Passed
    );
}

/// The choice of the format, with one that is implemented outside the SDK.
mod formats {
    use super::{AT, ROOT, account, trust};
    use structured_signature::format::{
        BoxedDocument, Document, Format, Operation, Recognition, Request,
    };
    use structured_signature::{
        Error, FormatId, PolicyProfile, Report, RustCryptoProvider, Trust, Validator, Work, xades,
    };

    const NOTE: FormatId = FormatId::new("note");
    const UNSIGNED: &[u8] = b"<note/>";

    /// A format of notes that carry no signatures. `prefix` begins one.
    struct Notes {
        id: FormatId,
        prefix: &'static [u8],
    }

    struct Note(FormatId);

    impl<W: Work> Format<W> for Notes {
        fn id(&self) -> FormatId {
            self.id
        }

        fn recognize<'d>(
            &'d self,
            input: &'d [u8],
            operation: &Operation<'_, W>,
        ) -> Result<Recognition<BoxedDocument<'d, W>>, Error> {
            operation.work().charge_work(1)?;
            Ok(match input.strip_prefix(self.prefix) {
                None => Recognition::No,
                Some(rest) if rest.ends_with(b"!") => Recognition::Unreadable("it ends".into()),
                Some(_) => Recognition::Recognized(Box::new(Note(self.id))),
            })
        }
    }

    impl<W: Work> Document<W> for Note {
        fn validate(
            &self,
            _: &Trust,
            _: &Request<'_>,
            operation: &Operation<'_, W>,
        ) -> Result<Report, Error> {
            Ok(Report::new(self.0, operation.work().memory().vector()))
        }
    }

    fn with_notes(prefix: &'static [u8]) -> Validator {
        Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust(ROOT))
            .and_then(|validator| validator.with_format(Notes { id: NOTE, prefix }))
            .expect("two formats")
    }

    fn run(
        validator: &Validator,
        document: &[u8],
        id: Option<FormatId>,
    ) -> Result<FormatId, Error> {
        let validation = validator.validate(document).at(AT);
        let validation = match id {
            Some(id) => validation.as_format(id),
            None => validation,
        };
        let report = validation.execute(&account(1 << 20, 1 << 24));
        report.map(|report| report.format())
    }

    #[test]
    fn the_bytes_tell_the_format() {
        let validator = with_notes(b"note:");
        assert_eq!(run(&validator, UNSIGNED, None).expect("XML"), xades::XADES);
        assert_eq!(run(&validator, b"note: x", None).expect("a note"), NOTE);
    }

    #[test]
    fn a_document_no_format_reads_is_not_called_unsigned() {
        for document in [&b"%PDF-1.7"[..], b""] {
            let error = run(&with_notes(b"note:"), document, None).expect_err("no format");
            assert!(matches!(error, Error::UnknownFormat), "{error:?}");
        }
    }

    #[test]
    fn a_document_of_two_formats_needs_a_choice() {
        let validator = with_notes(b"<note");
        let error = run(&validator, UNSIGNED, None).expect_err("two formats");
        let Error::Ambiguous { first, second } = error else {
            panic!("{error:?}");
        };
        assert_eq!((first, second), (xades::XADES, NOTE));
        for id in [xades::XADES, NOTE] {
            assert_eq!(run(&validator, UNSIGNED, Some(id)).expect("chosen"), id);
        }
    }

    #[test]
    fn a_selected_format_is_the_only_one_tried() {
        let validator = with_notes(b"note:");
        let error = run(&validator, b"note: x", Some(xades::XADES)).expect_err("no XML");
        assert!(
            matches!(error, Error::NotThisFormat(xades::XADES)),
            "{error:?}"
        );
        let other = FormatId::new("cades");
        let error = run(&validator, UNSIGNED, Some(other)).expect_err("no such format");
        assert!(
            matches!(error, Error::FormatUnavailable(id) if id == other),
            "{error:?}"
        );
    }

    #[test]
    fn a_document_that_does_not_read_keeps_its_cause() {
        let validator = with_notes(b"note:");
        for (document, id) in [(&b"<note>"[..], xades::XADES), (b"note: x!", NOTE)] {
            for selected in [None, Some(id)] {
                let error = run(&validator, document, selected).expect_err("it does not read");
                let Error::Unreadable { format, cause } = error else {
                    panic!("{error:?}");
                };
                assert_eq!(format, id);
                assert_ne!(cause.to_string(), "");
            }
        }
        // What one format cannot read, another can.
        let validator = with_notes(b"<note");
        assert_eq!(run(&validator, b"<note>", None).expect("a note"), NOTE);
    }

    #[test]
    fn a_name_belongs_to_one_format() {
        let twice = with_notes(b"note:").with_format(Notes {
            id: NOTE,
            prefix: b"",
        });
        assert!(matches!(twice.err(), Some(Error::Invalid(_))));
    }

    #[test]
    fn a_validator_serves_many_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Validator>();
    }
}
