//! The external resources an operation needs before authentication, listed
//! under its own selection and policy so the caller can fetch them itself.
//! A verified signature's `Reference`s are never listed here: they are read
//! only after the signature value verified.
#![cfg(feature = "xmldsig")]

use std::collections::BTreeMap;

use xml_sec::XmlDocument;
use xml_sec::policy::{PolicyViolation, VerificationPolicy};
use xml_sec::xmldsig::{
    DsigError, ExternalResource, ExternalResourceKind, HmacVerificationKey, UriTypeSet,
    VerifyContext,
};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";

/// A signature over an external payload whose `KeyInfo` names a raw
/// certificate and an external `KeyInfo` document, both outside it.
fn signature() -> String {
    format!(
        concat!(
            r#"<root><Signature xmlns="{ds}"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            r#"<Reference URI="http://example.test/payload">"#,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue>AAAA</DigestValue></Reference></SignedInfo>"#,
            r#"<SignatureValue>AAAA</SignatureValue><KeyInfo>"#,
            r#"<RetrievalMethod Type="http://www.w3.org/2000/09/xmldsig#rawX509Certificate" URI="certs/leaf.der"/>"#,
            r##"<RetrievalMethod URI="#local"/>"##,
            r#"<dsig11:KeyInfoReference xmlns:dsig11="{ds11}" URI="keys/outer.xml#outer"/>"#,
            r#"</KeyInfo></Signature></root>"#
        ),
        ds = DS,
        ds11 = DS11
    )
}

/// A policy admitting external references and key retrieval.
fn policy() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.uris.retrieval_methods = UriTypeSet::ALL;
    policy.uris.key_info_references = UriTypeSet::ALL;
    policy
}

/// The identity of the first element named `name` of `document`.
fn identity(document: &XmlDocument, name: &str) -> xml_sec::NodeIdentity {
    document.with_view(|view| {
        let node = view
            .document()
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == name)
            .expect("the element exists");
        view.identity_of(node).expect("a node of the document")
    })
}

fn listed(context: &VerifyContext<'_>, xml: &str) -> Result<Vec<ExternalResource>, DsigError> {
    let document = XmlDocument::parse(xml.to_owned()).expect("the document parses");
    context.key_resources(&document)
}

/// The external key retrievals are listed with their element and the key
/// verification looks their bytes up by; the external `Reference` is not,
/// nor is a same-document retrieval.
#[test]
fn key_retrievals_are_listed_and_references_are_not() {
    let xml = signature();
    let document = XmlDocument::parse(xml.clone()).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy())
        .key_resources(&document)
        .expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| (resource.kind, resource.key.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            (ExternalResourceKind::RetrievalMethod, "certs/leaf.der"),
            (ExternalResourceKind::KeyInfoReference, "keys/outer.xml"),
        ]
    );
    assert!(
        listed
            .iter()
            .all(|resource| resource.kind != ExternalResourceKind::Reference)
    );
    assert_eq!(listed[0].element, identity(&document, "RetrievalMethod"));
    assert_eq!(listed[1].element, identity(&document, "KeyInfoReference"));
    assert!(listed.iter().all(|resource| !resource.through_retrieved));
}

/// The merlin vector naming its signing certificate by an external raw
/// `RetrievalMethod` lists that certificate, never its external `Reference`.
#[test]
fn the_merlin_raw_certificate_retrieval_is_listed() {
    let xml = std::fs::read_to_string(
        "tests/fixtures/xmldsig/merlin-xmldsig-twenty-three/signature-retrievalmethod-rawx509crt.xml",
    )
    .expect("the donor vector is readable");
    // The vector signs with DSA-SHA1, which the policy must admit: the
    // listing refuses what verification refuses before key work.
    let mut dsa_sha1 = policy();
    dsa_sha1
        .key_trust
        .allowed_legacy_signature_algorithms
        .insert(xml_sec::xmldsig::SignatureAlgorithm::DsaSha1);
    let listed =
        listed(&VerifyContext::new().policy(dsa_sha1), &xml).expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| (resource.kind, resource.key.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [(
            ExternalResourceKind::RetrievalMethod,
            "tests/merlin-xmldsig-twenty-three/certs/balor.der"
        )]
    );
}

/// A supplied external `KeyInfo` document is read as verification reads it,
/// so the resource it names in turn is listed, attributed to the element
/// that retrieved the document, and the supplied one is not listed again.
#[test]
fn a_supplied_key_info_document_lists_what_it_names() {
    let outer = format!(
        concat!(
            r#"<keys xmlns:dsig="{ds}" xmlns:dsig11="{ds11}"><dsig:KeyInfo Id="outer">"#,
            r#"<dsig11:KeyInfoReference URI="inner.xml"/></dsig:KeyInfo></keys>"#
        ),
        ds = DS,
        ds11 = DS11
    );
    let resources = BTreeMap::from([("keys/outer.xml".to_owned(), outer.into_bytes())]);
    let xml = signature();
    let document = XmlDocument::parse(xml.clone()).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy())
        .external_resources(&resources)
        .key_resources(&document)
        .expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| {
            (
                resource.kind,
                resource.key.as_str(),
                resource.through_retrieved,
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (
                ExternalResourceKind::RetrievalMethod,
                "certs/leaf.der",
                false
            ),
            (
                ExternalResourceKind::KeyInfoReference,
                "keys/inner.xml",
                true
            ),
        ]
    );
    assert_eq!(listed[1].element, identity(&document, "KeyInfoReference"));
}

/// A key the caller supplies makes verification read no `KeyInfo`, so
/// nothing is needed from outside.
#[test]
fn a_caller_key_needs_no_key_resource() {
    let key = HmacVerificationKey::new(vec![0x61; 32]).expect("test key");
    let context = VerifyContext::new().policy(policy()).key(&key);
    let listed = listed(&context, &signature()).expect("the listing completes");
    assert!(listed.is_empty(), "{listed:?}");
}

/// A retrieval class the policy refuses fails the listing as it fails the
/// verification: nothing is offered for fetching that the operation refuses.
#[test]
fn a_refused_retrieval_class_fails_as_verification_does() {
    let mut refusing = policy();
    refusing.uris.retrieval_methods = UriTypeSet::SAME_DOCUMENT;
    let context = VerifyContext::new().policy(refusing);
    let error = listed(&context, &signature()).expect_err("the policy refuses the retrieval");
    assert!(
        matches!(
            error,
            DsigError::Policy(PolicyViolation::Uri {
                reason: "retrieval method URI class is not permitted",
                ..
            })
        ),
        "{error:?}"
    );
}
