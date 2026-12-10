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
