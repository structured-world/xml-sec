//! One call over independently produced signatures.
//!
//! The fixtures are those of `xml-sec-xades`: OpenSSL issued every
//! certificate, CRL, OCSP response and token, xmlsec1 the XML signatures.
#![expect(clippy::expect_used, reason = "a fixture that fails is a test failure")]

use std::cell::Cell;
use std::sync::Arc;

use signature_sdk::{
    Baseline, Cancellation, Constraints, Coverage, Decision, Detached, Diagnostic, Error, Evidence,
    Indication, Integrity, Level, Memory, MemoryAccount, MemoryError, Missing, Object, ObjectState,
    PolicyProfile, Qualification, Report, RustCryptoProvider, SignatureReport, Stamped,
    SubIndication, TimestampState, Trust, TrustAnchor, Utc, Validator,
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../crates/xml-sec-xades/tests/fixtures/",
            $name
        ))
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
    account(1 << 26, 1 << 32)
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
    assert_eq!(covered.coverage, Coverage::WithoutSignature);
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
            SubIndication::Custom(signature_sdk::CustomFinding::UnsupportedAlgorithm),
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
    }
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
fn the_constraints_apply_to_the_decision() {
    // Every status of the fixture is older than no time at all.
    let report = validator()
        .with_constraints(Constraints {
            max_revocation_age_seconds: Some(0),
            ..Constraints::default()
        })
        .validate(B_LT)
        .at(AT)
        .execute(&ample())
        .expect("the validation completes");
    assert_eq!(
        only(&report).decision(),
        Decision::Finding(SubIndication::TryLater)
    );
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
        let error = run(&account(1 << step, 1 << 32)).expect_err("too little memory");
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
