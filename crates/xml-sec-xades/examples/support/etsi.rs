//! The ETSI EN 319 102-1 V1.4.1 status indication of one corpus signature, in
//! DSS's spelling.
//!
//! [`xml_sec_xades::decide`] decides it. This module holds what belongs to the
//! comparison alone: the conditions both validators run under, which
//! certificate signed, and how a refusal before any decision reads in DSS's
//! vocabulary.

use std::sync::Arc;

use serde_json::{Value, json};
use structured_asn1::memory::{Memory, Work};
use structured_ltv::validation::long_term::Decision;
use structured_ltv::validation::{Anchor, Element, Elements, Indication, Recognition};
use structured_pkix::Certificate;
use structured_pkix::path::Bounds;
use structured_pkix::temporal::{Instant, LeapTable};
use xml_sec::policy::VerificationPolicy;
use xml_sec::xmldsig::{
    DigestAlgorithm, SignatureAlgorithm, SignatureEvidence, VerifiedSession, compute_digest,
};
use xml_sec_xades::{TimestampRole, ValidationConstraints, ValidationPolicy};

/// What one `ds:Signature` declares, read from the document text.
#[derive(Default)]
pub struct Declared {
    /// The `SignatureMethod`, when recognized.
    pub method: Option<SignatureAlgorithm>,
    /// The claimed `SigningTime`, as Unix seconds.
    pub signing_time: Option<i64>,
    /// Each `SigningCertificate(V2)/Cert` digest.
    pub certificate_references: Vec<(Option<DigestAlgorithm>, Vec<u8>)>,
    /// The `KeyInfo/X509Data/X509Certificate` values.
    pub key_info: Vec<Vec<u8>>,
    /// The role of each timestamp token of this signature's own properties.
    pub tokens: Vec<TimestampRole>,
    /// Each timestamp token of this signature whose base64 does not decode,
    /// with its property and why: declared, and never judged.
    pub undecodable_timestamps: Vec<String>,
    /// The signing certificate, DER: the candidate of
    /// [`signing_candidates`] whose key verifies the signature value; none
    /// when no candidate's key does (clause 5.2.3.4).
    pub signer: Option<Vec<u8>>,
}

/// The conditions every signature of one comparison shares.
#[derive(Clone, Copy)]
pub struct Inputs<'a> {
    /// Every readable certificate the document and its tokens carry.
    pub pool: &'a [Vec<u8>],
    /// The trust anchors of the comparison.
    pub anchors: &'a [Vec<u8>],
    /// The validation time, Unix seconds.
    pub now: i64,
    /// Caller-approved UTC facts.
    pub utc: &'a LeapTable<'a>,
    /// The stated accuracy of every authority whose tokens omit theirs.
    pub accuracies: &'a [xml_sec_xades::AuthorityAccuracy<'a>],
}

/// Freshness the comparison grants every status: DSS's policy ignores
/// revocation freshness (`RevocationFreshness Level="IGNORE"`), so neither
/// side may refuse a status as stale. A century in seconds.
const FRESHNESS_IGNORED: u64 = 100 * 366 * 86_400;

/// The policy of a session that verifies under `verification`, deciding under
/// the constraints of the `compared` profile.
pub fn policy(
    verification: VerificationPolicy,
    compared: &Arc<VerificationPolicy>,
) -> ValidationPolicy {
    let constraints = ValidationConstraints {
        max_revocation_age_seconds: Some(FRESHNESS_IGNORED),
        // DSS's policy fails a signature without a claimed signing time
        // (`SigningTime Level="FAIL"`); no other element is required.
        required_elements: Elements::NONE.with(Element::ClaimedSigningTime),
        ..ValidationConstraints::default()
    };
    ValidationPolicy::new(Arc::new(verification), constraints)
        .judging_algorithms_by(Arc::clone(compared))
}

fn instant(seconds: i64) -> Instant {
    Instant::new(seconds, 0).expect("corpus times are in range")
}

/// `name` in `SCREAMING_SNAKE_CASE`, the form DSS reports indications in.
fn screaming(name: &str) -> String {
    let mut text = String::new();
    for (index, character) in name.chars().enumerate() {
        if character.is_ascii_uppercase() && index > 0 {
            text.push('_');
        }
        text.push(character.to_ascii_uppercase());
    }
    text
}

/// An indication and sub-indication in DSS's spelling.
fn verdict(indication: &str, sub: Option<&str>, basis: impl Into<String>) -> Value {
    json!({ "indication": indication, "sub": sub, "basis": basis.into() })
}

/// Whether a signed certificate reference of `declared` names no certificate
/// of `pool`: the certificate it names, perhaps the signer's own, is not
/// available.
pub fn unresolved_reference(declared: &Declared, pool: &[Certificate<'_>]) -> bool {
    declared
        .certificate_references
        .iter()
        .any(|(method, value)| {
            method.is_none_or(|method| {
                !pool
                    .iter()
                    .any(|certificate| compute_digest(method, certificate.as_bytes()) == *value)
            })
        })
}

/// The first of `certificates` that issues none of the others, the end of
/// the path they form; the first one when each issues another.
pub fn leaf<'c>(
    certificates: &[&'c Certificate<'c>],
    memory: &Memory,
) -> Option<&'c Certificate<'c>> {
    let issues = |issuer: &Certificate<'_>, subject: &Certificate<'_>| {
        issuer.as_bytes() != subject.as_bytes()
            && subject
                .tbs()
                .issuer()
                .matches(issuer.tbs().subject(), memory)
                .unwrap_or(false)
    };
    certificates
        .iter()
        .find(|candidate| !certificates.iter().any(|other| issues(candidate, other)))
        .or(certificates.first())
        .copied()
}

/// The certificates that may be the signing certificate (clause 5.2.3.4),
/// in reference order: each one a signed reference digests to. A reference
/// list also names CAs of the signer's path, so which of them signed is the
/// one whose key verifies the signature value; without such references,
/// every certificate the signature's own `KeyInfo` carries, the leaf of
/// their path first: unrelated certificates may stand there, and the one
/// whose key verifies the value is the signer.
pub fn signing_candidates<'c>(
    declared: &Declared,
    pool: &'c [Certificate<'c>],
    memory: &Memory,
) -> Vec<&'c Certificate<'c>> {
    if declared.certificate_references.is_empty() {
        let carried: Vec<&Certificate<'c>> = pool
            .iter()
            .filter(|certificate| {
                declared
                    .key_info
                    .iter()
                    .any(|bytes| bytes.as_slice() == certificate.as_bytes())
            })
            .collect();
        let first = leaf(&carried, memory);
        let rest = carried.into_iter().filter(|certificate| {
            first.is_none_or(|first| first.as_bytes() != certificate.as_bytes())
        });
        return first.into_iter().chain(rest).collect();
    }
    let mut found: Vec<&Certificate<'c>> = Vec::new();
    for (method, value) in &declared.certificate_references {
        let Some(method) = *method else {
            continue;
        };
        for certificate in pool {
            if compute_digest(method, certificate.as_bytes()) == *value
                && !found
                    .iter()
                    .any(|known| known.as_bytes() == certificate.as_bytes())
            {
                found.push(certificate);
            }
        }
    }
    found
}

/// The indication of a signature whose integrity the widest profile
/// established (`computed`), when the compared profile's own verification
/// refused it with `trust`: a structural, transform, URI or bound refusal is
/// a constraint of that profile, which clause 5.2.8 applies last, so it
/// replaces only a passing indication. Algorithm and key refusals are
/// already the process's own through the profile's constraints.
pub fn under_profile(computed: Value, trust: &Value) -> Value {
    if trust["error"] != "Policy" {
        return computed;
    }
    let detail = trust["detail"].as_str().unwrap_or_default();
    let refused = refusal("Policy", detail);
    let constraint = refused["sub"] == "SIG_CONSTRAINTS_FAILURE" || refused["sub"] == "CUSTOM";
    if refused["sub"] == "FORMAT_FAILURE"
        || (constraint && computed["indication"] == "TOTAL_PASSED")
    {
        return refused;
    }
    computed
}

/// What xml-sec's verification refused, as the clause that decides it.
pub fn refusal(kind: &str, detail: &str) -> Value {
    let structural = [
        "XAdES",
        "SignedProperties",
        "QualifyingProperties",
        "Signature requires",
    ]
    .iter()
    .any(|word| detail.contains(word));
    match kind {
        // Clause 5.2.7.4 step 1: the signed data cannot be obtained.
        "Reference" => verdict("INDETERMINATE", Some("SIGNED_DATA_NOT_FOUND"), detail),
        // A mechanism this build lacks is not a finding about the signature
        // (Table 6 names none for it).
        _ if detail.contains("unsupported algorithm")
            || detail.contains("unsupported elliptic curve") =>
        {
            verdict("INDETERMINATE", Some("CUSTOM"), detail)
        }
        // Clause 5.3.4 step 2: no key and no certificate identify the signer.
        "KeyResolution" => verdict(
            "INDETERMINATE",
            Some("NO_SIGNING_CERTIFICATE_FOUND"),
            detail,
        ),
        "Policy" if detail.contains("authorized key") => verdict(
            "INDETERMINATE",
            Some("NO_SIGNING_CERTIFICATE_FOUND"),
            detail,
        ),
        // Conformance to the XAdES profile is signature acceptance, not
        // format checking (clause 5.2.2 NOTE, 5.2.8).
        "Policy" if structural => verdict("INDETERMINATE", Some("SIG_CONSTRAINTS_FAILURE"), detail),
        // An implementation bound is not a finding about the signature.
        "Policy" if detail.contains("exceeds policy maximum") => {
            verdict("INDETERMINATE", Some("CUSTOM"), detail)
        }
        // Clause 5.2.8: transforms and URIs the selected policy refuses.
        "Policy" if detail.contains("transform") || detail.contains("URI") => {
            verdict("INDETERMINATE", Some("SIG_CONSTRAINTS_FAILURE"), detail)
        }
        "Policy" if detail.contains("algorithm") => verdict(
            "INDETERMINATE",
            Some("CRYPTO_CONSTRAINTS_FAILURE_NO_POE"),
            detail,
        ),
        // Clause 5.2.8: a constraint of the selected policy (transforms,
        // URIs, key sources) the signature does not meet.
        "Policy" => verdict("INDETERMINATE", Some("SIG_CONSTRAINTS_FAILURE"), detail),
        // Clause 5.3.4 step 1: the signature cannot be processed.
        _ => verdict("TOTAL_FAILED", Some("FORMAT_FAILURE"), detail),
    }
}

/// Every instant after `inputs.now` at which a certificate the comparison
/// knows starts or stops being valid, as Unix seconds, ascending and once
/// each. Over the same evidence these are the only times after which the
/// process can decide otherwise: the profiles' constraints have no time
/// dimension, and DSS's policy ignores revocation freshness.
pub fn validity_bounds(parser: &structured_asn1::Parser, inputs: &Inputs<'_>) -> Vec<i64> {
    let mut bounds: Vec<i64> = inputs
        .pool
        .iter()
        .chain(inputs.anchors)
        .filter_map(|bytes| Certificate::read(parser, bytes, 0).ok())
        .flat_map(|certificate| {
            let validity = certificate.tbs().validity();
            [validity.not_before(), validity.not_after()].map(|bound| bound.instant().seconds())
        })
        .filter(|bound| *bound >= inputs.now)
        .collect();
    bounds.sort_unstable();
    bounds.dedup();
    bounds
}

/// How far the comparison searches one signer's chains: the deepest chain
/// it builds and the candidates it may consider. Certificates sharing their
/// names multiply the orderings; a search past these bounds ends as an
/// incomplete process, never as "no chain".
pub(crate) fn search_bounds() -> Bounds {
    Bounds {
        depth: 8,
        visited: 100_000,
        edges: 100_000,
        work: 100_000_000,
        paths: 1_024,
        ..Bounds::default()
    }
}

/// The decision of [`xml_sec_xades::decide`] on the signature of `entry` under
/// the comparison's conditions, in DSS's spelling. `policy`, which `session`
/// verified under, trusts every carried key directly, so the result of the
/// session is integrity alone.
pub fn decide<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    entry: &SignatureEvidence,
    policy: &ValidationPolicy,
    declared: &Declared,
    inputs: &Inputs<'_>,
) -> Value {
    if let Err(error) = entry.result() {
        let detail = error.to_string();
        // The widest profile admits every same-document reference, so the
        // class it refuses is an external one, whose bytes the comparison
        // supplies to neither validator: the signed data cannot be obtained
        // (clause 5.2.7.4 step 1).
        if detail.contains("reference URI class") {
            return verdict("INDETERMINATE", Some("SIGNED_DATA_NOT_FOUND"), detail);
        }
        return refusal(&crate::kind(&format!("{error:?}")), &detail);
    }
    // Every certificate at the top of a carried chain is an anchor of the
    // comparison, recognized at any time.
    let anchors: Vec<xml_sec_xades::TrustedAnchor<'_>> = inputs
        .anchors
        .iter()
        .map(|certificate| xml_sec_xades::TrustedAnchor {
            certificate,
            recognition: Anchor {
                current: Recognition::Recognized,
                over_interval: Recognition::Recognized,
            },
            recognized_in_past: true,
            sunset: None,
        })
        .collect();
    let certificates: Vec<&[u8]> = inputs.pool.iter().map(Vec::as_slice).collect();
    let conditions = xml_sec_xades::Conditions {
        now: instant(inputs.now),
        utc: inputs.utc,
        anchors: &anchors,
        certificates: &certificates,
        accuracies: inputs.accuracies,
        responders: &[],
        crls: &[],
        responses: &[],
    };
    xml_sec_xades::decide(session, entry.identity(), policy, &conditions, |found| {
        let mut rendered = decided(found.decision(), &format!("{:?}", found.stage()));
        let judged = found
            .tokens()
            .iter()
            .map(|token| {
                json!({
                    "role": format!("{:?}", token.role()),
                    "current": token.current().map(token_decision),
                    "integrity": format!("{:?}", token.integrity()),
                })
            })
            .collect();
        rendered["tokens"] = with_unjudged(declared, judged).into();
        rendered["token_faults"] = found
            .token_faults()
            .iter()
            .map(|fault| json!({"token": fault.token(), "cause": format!("{:?}", fault.cause())}))
            .collect();
        rendered["unread"] = json!(found.unread().map(|error| format!("{error:?}")));
        rendered["detail"] = json!({
            "chains": format!("{:?}", found.chains()),
            "signer": found.signer().is_some(),
            "revocation": format!("{:?}", found.signer_status()),
        });
        rendered
    })
    .unwrap_or_else(|error| incomplete(declared, format!("{error:?}")))
}

/// A completed ETSI decision in DSS's spelling.
fn decided(decision: Decision, basis: &str) -> Value {
    let indication = screaming(&format!("{:?}", decision.indication()));
    let sub = match decision {
        Decision::Passed => None,
        Decision::Finding(sub) => {
            let debug = format!("{sub:?}");
            Some(if debug.starts_with("Custom") {
                "CUSTOM".to_owned()
            } else {
                screaming(&debug)
            })
        }
    };
    json!({ "indication": indication, "sub": sub, "basis": basis })
}

/// The current decision about one token as a timestamp validation concludes
/// it (EN 319 102-1 V1.4.1 clause 5.4): PASSED, FAILED or INDETERMINATE, the
/// spelling of a DSS TIMESTAMP block.
pub(crate) fn token_decision(current: Decision) -> Value {
    let indication = match current.indication() {
        Indication::TotalPassed => "PASSED",
        Indication::TotalFailed => "FAILED",
        Indication::Indeterminate => "INDETERMINATE",
    };
    json!({ "indication": indication, "sub": decided(current, "")["sub"] })
}

/// The verdict of a signature whose assessment could not complete: `CUSTOM`,
/// with a row not judged for each token it declares, so the report tells it
/// from a signature without timestamps.
pub(crate) fn incomplete(declared: &Declared, error: impl Into<String>) -> Value {
    let mut rendered = verdict("INDETERMINATE", Some("CUSTOM"), error);
    rendered["tokens"] = with_unjudged(declared, Vec::new()).into();
    rendered
}

/// `judged`, with a row not judged for each token `declared` holds beyond
/// those of its role: properties that could not be read still carry tokens.
pub(crate) fn with_unjudged(declared: &Declared, mut judged: Vec<Value>) -> Vec<Value> {
    let mut known: Vec<String> = judged
        .iter()
        .filter_map(|row| row["role"].as_str().map(str::to_owned))
        .collect();
    for role in &declared.tokens {
        let role = format!("{role:?}");
        if let Some(at) = known.iter().position(|judged| *judged == role) {
            known.swap_remove(at);
        } else {
            judged.push(json!({ "role": role, "current": null }));
        }
    }
    judged
}
