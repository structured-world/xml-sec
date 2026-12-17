//! The external data a verification would read is listed from the signature
//! it selects, not from the whole document.

#![cfg(feature = "xmldsig")]

use xml_sec::XmlDocument;
use xml_sec::policy::VerificationPolicy;
use xml_sec::xmldsig::{UriTypeSet, VerifyContext};

fn signature(id: &str, uri: &str) -> String {
    format!(
        concat!(
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="{id}"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            r#"<Reference URI="{uri}"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue>AAAA</DigestValue></Reference>"#,
            r##"<Reference URI="#local"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
            r#"<DigestValue>AAAA</DigestValue></Reference></SignedInfo>"#,
            r#"<SignatureValue>AAAA</SignatureValue></Signature>"#
        ),
        id = id,
        uri = uri
    )
}

#[test]
fn only_the_selected_signature_s_external_references_are_listed() {
    // The first signature is the one selected; the second's reference and
    // the application data's URI attribute are not the verification's.
    let xml = format!(
        "<root><data URI=\"app.xml\"/>{}{}</root>",
        signature("first", "parts/a.xml"),
        signature("second", "parts/b.xml")
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let keys = VerifyContext::new()
        .policy(policy)
        .first_document_signature()
        .reference_resource_keys(&document)
        .unwrap();
    assert_eq!(keys, ["parts/a.xml"]);
}

#[test]
fn manifests_the_signature_reaches_are_listed_and_others_are_not() {
    // The signature references a sibling Manifest by ID; that Manifest
    // references a nested one. Both are reachable, so their files are
    // listed; a Manifest nothing references is not.
    let manifest = |id: &str, uri: &str| {
        format!(
            concat!(
                r#"<Manifest xmlns="http://www.w3.org/2000/09/xmldsig#" Id="{id}">"#,
                r#"<Reference URI="{uri}"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference></Manifest>"#
            ),
            id = id,
            uri = uri
        )
    };
    let xml = format!(
        "<root>{}{}{}{}</root>",
        signature("first", "#outer"),
        manifest("outer", "#inner").replace(
            "</Manifest>",
            r#"<Reference URI="parts/outer.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></Manifest>"#
        ),
        manifest("inner", "parts/inner.xml"),
        manifest("stray", "parts/stray.xml"),
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let keys = |process: bool| {
        VerifyContext::new()
            .policy(policy.clone())
            .process_manifests(process)
            .first_document_signature()
            .reference_resource_keys(&document)
            .unwrap()
    };
    assert_eq!(keys(true), ["parts/inner.xml", "parts/outer.xml"]);
    // Manifests left unprocessed are not followed.
    assert_eq!(keys(false), Vec::<String>::new());
}

#[test]
fn an_ignored_manifest_never_displaces_a_signed_info_reference() {
    // A long reference in a Manifest after SignedInfo would spend the whole
    // XML Base allowance; SignedInfo's own reference is resolved first, and
    // the ignored Manifest is not followed at all.
    let long = format!("{}.xml", "m".repeat(100));
    let xml = signature("only", "a").replace(
        "</SignedInfo>",
        &format!(
            concat!(
                r#"</SignedInfo><Object Id="obj"><Manifest><Reference URI="{long}">"#,
                r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference></Manifest></Object>"#
            ),
            long = long
        ),
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_xml_base_resolution_bytes = 32;
    for process in [false, true] {
        let keys = VerifyContext::new()
            .policy(policy.clone())
            .process_manifests(process)
            .first_document_signature()
            .reference_resource_keys(&document)
            .unwrap();
        assert_eq!(keys, ["a"], "manifests processed: {process}");
    }
}

#[test]
fn reference_classes_admit_local_and_remote_apart() {
    // A policy admitting only local external references refuses a remote
    // one before any digest work, and the reverse; the location is the
    // policy's decision, not the caller's.
    let key = xml_sec::xmldsig::HmacVerificationKey::new(vec![0x31; 32]).unwrap();
    let outcome = |uri: &str, local: bool, remote: bool| {
        let mut policy = VerificationPolicy::default();
        policy.uris.references = UriTypeSet::SAME_DOCUMENT.with_external_locations(local, remote);
        // A SignatureValue of HMAC-SHA256's length, so an admitted URI goes
        // on to reference processing.
        let xml = signature("only", uri)
            .replace("rsa-sha256", "hmac-sha256")
            .replace(
                "<SignatureValue>AAAA",
                &format!("<SignatureValue>{}=", "A".repeat(43)),
            );
        VerifyContext::new().policy(policy).key(&key).verify(&xml)
    };
    // The refusal is the typed URI policy violation.
    let refused = |result: Result<_, xml_sec::xmldsig::DsigError>| {
        matches!(
            result,
            Err(xml_sec::xmldsig::DsigError::Policy(
                xml_sec::policy::PolicyViolation::Uri {
                    reason: "reference URI class is not permitted",
                    ..
                }
            ))
        )
    };
    // An admitted URI is recorded as an admitted external reference, and
    // verification goes on to the signature value, which this unsigned
    // fixture fails.
    let admitted = |result: Result<xml_sec::xmldsig::VerifyResult, _>| {
        use xml_sec::policy::{PolicyDecision, UriRole};
        use xml_sec::xmldsig::{DsigStatus, FailureReason, UriClass};
        let result = result.unwrap();
        assert_eq!(
            result.status,
            DsigStatus::Invalid(FailureReason::SignatureMismatch)
        );
        assert!(result.policy.decisions.contains(&PolicyDecision::Uri {
            role: UriRole::Reference,
            class: UriClass::External,
        }));
    };
    assert!(refused(outcome("https://example.org/a.xml", true, false)));
    admitted(outcome("https://example.org/a.xml", false, true));
    assert!(refused(outcome("file:///parts/a.xml", false, true)));
    admitted(outcome("file:///parts/a.xml", true, false));
    // A relative URI takes its location from its base, so it is admitted
    // as written and its resolved location decides when it is read
    // (a_relative_reference_under_a_remote_base_is_remote).
    admitted(outcome("parts/a.xml", false, true));
}

#[cfg(feature = "xmldsig-sign")]
#[test]
fn a_relative_reference_under_a_remote_base_is_remote() {
    // Admission checks the location of the URI as resolved: `payload.xml`
    // under a remote xml:base names a remote resource, which a local-only
    // policy refuses, in signing and in verification, even though the
    // caller supplies its bytes. Without the base it stays local.
    use xml_sec::c14n::{C14nAlgorithm, C14nMode};
    use xml_sec::policy::SigningPolicy;
    use xml_sec::xmldsig::{
        DigestAlgorithm, DsigStatus, HmacSigningKey, HmacVerificationKey, ReferenceBuilder,
        SignContext, SignatureAlgorithm, SignatureBuilder,
    };
    let local_only = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
    let resources = std::collections::BTreeMap::from([
        (
            "https://example.org/payload.xml".to_owned(),
            b"remote".to_vec(),
        ),
        ("payload.xml".to_owned(), b"local".to_vec()),
    ]);
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::HmacSha256,
    )
    .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("payload.xml"));
    let signing = HmacSigningKey::new(vec![0x31; 32]).unwrap();
    let sign = |root: &str, classes: UriTypeSet| {
        let mut policy = SigningPolicy::default();
        policy.uris.references = classes;
        SignContext::new(&signing)
            .policy(policy)
            .external_resources(&resources)
            .sign_with_builder(root, &builder)
            .map(|signed| signed.output)
    };
    let verifying = HmacVerificationKey::new(vec![0x31; 32]).unwrap();
    let verify_under = |xml: &str, classes: UriTypeSet| {
        let mut policy = VerificationPolicy::default();
        policy.uris.references = classes;
        VerifyContext::new()
            .policy(policy)
            .key(&verifying)
            .external_resources(&resources)
            .verify(xml)
    };
    let verify = |xml: &str| verify_under(xml, local_only);
    let remote_only = UriTypeSet::SAME_DOCUMENT.with_external_locations(false, true);
    let refusal = "resolved reference URI location is not permitted";
    let remote_root = "<root xml:base=\"https://example.org/\"/>";
    let signing_refusal = sign(remote_root, local_only).unwrap_err();
    assert!(
        format!("{signing_refusal:?}").contains(refusal),
        "{signing_refusal:?}"
    );
    let remote = sign(remote_root, UriTypeSet::ALL).unwrap();
    let verified = verify(&remote);
    assert!(
        verified
            .as_ref()
            .map_or(true, |result| result.status != DsigStatus::Valid)
            && format!("{verified:?}").contains(refusal),
        "{verified:?}"
    );
    // A remote-only policy admits the same reference: its written form
    // looks local, its resolved location is remote.
    assert_eq!(
        verify_under(&remote, remote_only).unwrap().status,
        DsigStatus::Valid
    );
    assert!(sign(remote_root, remote_only).is_ok());
    let local = sign("<root/>", local_only).unwrap();
    assert_eq!(verify(&local).unwrap().status, DsigStatus::Valid);
    // The listing of what signing needs refuses the location signing
    // refuses: unbased `payload.xml` is local, which remote-only refuses,
    // whether or not its bytes are supplied.
    let template = local.replace("<DigestValue>", "<DigestValue>x");
    let document = XmlDocument::parse(&template).unwrap();
    let listing = |classes: UriTypeSet, supplied: bool| {
        let mut policy = SigningPolicy::default();
        policy.uris.references = classes;
        let context = SignContext::without_key().policy(policy);
        let context = if supplied {
            context.external_resources(&resources)
        } else {
            context
        };
        format!("{:?}", context.needed_resources(&document))
    };
    for supplied in [false, true] {
        assert!(
            listing(remote_only, supplied).contains(refusal),
            "{supplied}"
        );
        assert!(
            !listing(local_only, supplied).contains(refusal),
            "{supplied}"
        );
    }
}

#[cfg(feature = "xmldsig-sign")]
#[test]
fn a_reader_opening_plain_paths_as_written_keeps_escaped_names_local() {
    // `%5C%5Creport.xml` names a local file for a reader that opens it as
    // written, as the xmlsec1 command does, so a local-only policy admits it
    // in signing and verification. A reader assumed to percent-decode it
    // would open `\\report.xml`, which Windows resolves to a network share,
    // so the default refuses it there.
    use xml_sec::c14n::{C14nAlgorithm, C14nMode};
    use xml_sec::policy::SigningPolicy;
    use xml_sec::xmldsig::{
        DigestAlgorithm, DsigStatus, HmacSigningKey, HmacVerificationKey, PlainPathReading,
        ReferenceBuilder, SignContext, SignatureAlgorithm, SignatureBuilder,
    };
    let name = "%5C%5Creport.xml";
    let local_only = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
    let resources = std::collections::BTreeMap::from([(name.to_owned(), b"report".to_vec())]);
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::HmacSha256,
    )
    .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(name));
    let signing = HmacSigningKey::new(vec![0x31; 32]).unwrap();
    let sign = |reading: PlainPathReading| {
        let mut policy = SigningPolicy::default();
        policy.uris.references = local_only;
        SignContext::new(&signing)
            .policy(policy)
            .external_resources(&resources)
            .plain_path_reading(reading)
            .sign_with_builder("<root/>", &builder)
            .map(|signed| signed.output)
    };
    let verifying = HmacVerificationKey::new(vec![0x31; 32]).unwrap();
    let verify = |xml: &str, reading: PlainPathReading| {
        let mut policy = VerificationPolicy::default();
        policy.uris.references = local_only;
        VerifyContext::new()
            .policy(policy)
            .key(&verifying)
            .external_resources(&resources)
            .plain_path_reading(reading)
            .verify(xml)
    };
    let signed = sign(PlainPathReading::AsWritten).unwrap();
    assert_eq!(
        verify(&signed, PlainPathReading::AsWritten).unwrap().status,
        DsigStatus::Valid
    );
    let refusal = "resolved reference URI location is not permitted";
    let decoded_signing = format!("{:?}", sign(PlainPathReading::PercentDecoded));
    let decoded = format!("{:?}", verify(&signed, PlainPathReading::PercentDecoded));
    assert_eq!(
        decoded_signing.contains(refusal),
        cfg!(windows),
        "{decoded_signing}"
    );
    assert_eq!(decoded.contains(refusal), cfg!(windows), "{decoded}");
}

#[test]
fn reference_key_discovery_shares_one_xml_base_budget() {
    // Many relative references under a long xml:base: their resolutions
    // share the policy's cumulative XML Base allowance, so discovery keeps
    // what that allowance covers instead of a fresh allowance per key.
    let base = format!("https://example.org/{}/", "b".repeat(64));
    let mut references = String::new();
    for index in 0..40 {
        use std::fmt::Write as _;
        write!(
            references,
            concat!(
                r#"<Reference URI="part-{index}.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference>"#
            ),
            index = index
        )
        .unwrap();
    }
    let xml = format!(
        "<root xml:base=\"{base}\">{}</root>",
        signature("only", "#local").replace("</SignedInfo>", &format!("{references}</SignedInfo>"))
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_xml_base_resolution_bytes = 1024;
    let keys = VerifyContext::new()
        .policy(policy)
        .first_document_signature()
        .reference_resource_keys(&document)
        .unwrap();
    let kept: usize = keys.iter().map(String::len).sum();
    assert!(!keys.is_empty() && keys.len() < 40, "{} keys", keys.len());
    assert!(kept <= 1024, "{kept} bytes kept");
}

#[test]
fn a_manifest_reference_verification_never_resolves_spends_no_allowance() {
    // A Manifest Reference with a transform this build cannot run is recorded
    // invalid without its URI being resolved; its long URI, met first in the
    // walk, must not spend the allowance `a` needs.
    let long = "u".repeat(100);
    let xml = signature("only", "#m").replace(
        "</SignedInfo>",
        &format!(
            concat!(
                r#"</SignedInfo><Object Id="m"><Manifest>"#,
                r#"<Reference URI="a"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference>"#,
                r#"<Reference URI="{long}.xml"><Transforms><Transform Algorithm="urn:unsupported"/></Transforms>"#,
                r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference></Manifest></Object>"#
            ),
            long = long
        ),
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_xml_base_resolution_bytes = 64;
    let keys = VerifyContext::new()
        .policy(policy)
        .process_manifests(true)
        .first_document_signature()
        .reference_resource_keys(&document)
        .unwrap();
    assert_eq!(keys, ["a"]);
}

#[test]
fn a_filtered_target_s_manifest_never_displaces_an_authenticating_one() {
    // SignedInfo references `#good` plainly and `#decoy` through an XPath
    // filter, which cannot authenticate a Manifest. The decoy's long URI
    // would spend the whole allowance; it is not followed, so `a` from the
    // authenticated Manifest is listed.
    let reference = |uri: &str, transforms: &str| {
        format!(
            concat!(
                r#"<Reference URI="{uri}">{transforms}<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference>"#
            ),
            uri = uri,
            transforms = transforms
        )
    };
    let xpath = concat!(
        r#"<Transforms><Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">"#,
        "<XPath>false()</XPath></Transform></Transforms>"
    );
    let manifest = |id: &str, uri: &str| {
        format!(
            r#"<Object Id="{id}"><Manifest>{}</Manifest></Object>"#,
            reference(uri, "")
        )
    };
    let xml = format!(
        concat!(
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            "{}{}</SignedInfo><SignatureValue>AAAA</SignatureValue>{}{}</Signature>"
        ),
        reference("#good", ""),
        reference("#decoy", xpath),
        manifest("decoy", &format!("{}.xml", "d".repeat(100))),
        manifest("good", "a"),
    );
    let document = XmlDocument::parse(&xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_xml_base_resolution_bytes = 64;
    let keys = VerifyContext::new()
        .policy(policy)
        .process_manifests(true)
        .reference_resource_keys(&document)
        .unwrap();
    assert_eq!(keys, ["a"]);
}
