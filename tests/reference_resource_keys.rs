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
    let mut keys = VerifyContext::new()
        .policy(policy)
        .first_document_signature()
        .reference_resource_keys(&document)
        .unwrap();
    keys.sort();
    assert_eq!(keys, ["parts/inner.xml", "parts/outer.xml"]);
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
        let xml = signature("only", uri).replace("rsa-sha256", "hmac-sha256");
        VerifyContext::new().policy(policy).key(&key).verify(&xml)
    };
    // The refusal is the typed URI policy violation; an admitted URI goes on
    // to signature work, which this unsigned fixture then fails otherwise.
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
    assert!(refused(outcome("https://example.org/a.xml", true, false)));
    assert!(!refused(outcome("https://example.org/a.xml", false, true)));
    assert!(refused(outcome("parts/a.xml", false, true)));
    assert!(!refused(outcome("parts/a.xml", true, false)));
}
