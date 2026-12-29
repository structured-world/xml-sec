//! A `Reference` to part of an external resource (`doc.xml#id`): the
//! caller-supplied resource is parsed under the operation's XML input policy
//! and the fragment selects in it as a same-document fragment selects, when
//! the policy dereferences such fragments; otherwise it is refused.
#![cfg(all(feature = "xmldsig", feature = "xmldsig-sign"))]

use std::collections::BTreeMap;

use xml_sec::policy::{
    ExternalResourceFragments, GeneratedCanonicalization, SigningPolicy, VerificationPolicy,
};
use xml_sec::xmldsig::{
    DsigStatus, HmacSigningKey, HmacVerificationKey, SignContext, UriTypeSet, VerifyContext,
};

#[path = "common/xmlsec1.rs"]
mod xmlsec1;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SECRET: [u8; 32] = [0x61; 32];

/// The external resource: the element `target` with a comment, beside an
/// element outside it.
const RESOURCE: &str =
    r#"<root xmlns="urn:x"><a Id="target">text<!--note--></a><b>outside</b></root>"#;

/// A template signing the reference `uri` with HMAC-SHA256, its chain
/// `transforms` (raw `<Transform>` elements).
fn template(uri: &str, transforms: &str) -> String {
    let transforms = if transforms.is_empty() {
        String::new()
    } else {
        format!("<Transforms>{transforms}</Transforms>")
    };
    format!(
        concat!(
            r#"<root><Signature xmlns="{ds}"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
            r#"<Reference URI="{uri}">{transforms}"#,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
        ),
        ds = DS,
        uri = uri,
        transforms = transforms,
    )
}

fn resources(resource: &str) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("doc.xml".to_owned(), resource.as_bytes().to_vec())])
}

fn signing(fragments: ExternalResourceFragments) -> SigningPolicy {
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.transforms.external_resource_fragments = fragments;
    // The node set the fragment selects is digested through the implicit
    // Canonical XML 1.0 conversion, as libxmlsec1 signs.
    policy.transforms.generated_canonicalization = GeneratedCanonicalization::Implicit;
    policy
}

fn verification(fragments: ExternalResourceFragments) -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.transforms.external_resource_fragments = fragments;
    policy
}

fn sign(uri: &str, transforms: &str, resource: &str) -> String {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Dereference))
        .external_resources(&resources(resource))
        .sign_template(&template(uri, transforms))
        .expect("the fragment of the external resource is signed")
        .output
}

fn verify(signed: &str, resource: &str) -> DsigStatus {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Dereference))
        .key(&key)
        .external_resources(&resources(resource))
        .verify(signed)
        .expect("verification completes")
        .status
}

/// Exclusive C14N with comments: the implicit Canonical XML 1.0 conversion
/// drops comments whatever the fragment selected (`XMLDSig` 1.1 section
/// 4.4.3.2), so only an explicit one shows whether the selection kept them.
const WITH_COMMENTS: &str =
    r#"<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments"/>"#;

/// A bare-name fragment selects the element carrying the ID in the parsed
/// resource, without comments (`XMLDSig` 1.1 section 4.4.3.3): a change
/// outside the element or to its comment keeps the signature valid, a change
/// inside it breaks the digest.
#[test]
fn a_bare_name_fragment_digests_the_selected_element_without_comments() {
    let signed = sign("doc.xml#target", WITH_COMMENTS, RESOURCE);
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
    let outside = RESOURCE.replace("outside", "changed");
    assert_eq!(verify(&signed, &outside), DsigStatus::Valid);
    let comment = RESOURCE.replace("note", "other");
    assert_eq!(verify(&signed, &comment), DsigStatus::Valid);
    let inside = RESOURCE.replace(">text<", ">changed<");
    assert!(
        matches!(verify(&signed, &inside), DsigStatus::Invalid(_)),
        "a change inside the selected element breaks the digest"
    );
}

/// `xpointer(id('target'))` selects the same element with its comments.
#[test]
fn an_xpointer_id_fragment_keeps_the_comments() {
    let signed = sign("doc.xml#xpointer(id('target'))", WITH_COMMENTS, RESOURCE);
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
    let comment = RESOURCE.replace("note", "other");
    assert!(
        matches!(verify(&signed, &comment), DsigStatus::Invalid(_)),
        "the comment is part of what xpointer(id()) selects"
    );
    let outside = RESOURCE.replace("outside", "changed");
    assert_eq!(verify(&signed, &outside), DsigStatus::Valid);
}

/// The selection feeds the chain: an explicit canonicalization runs over the
/// selected element, not the whole resource.
#[test]
fn transforms_run_over_the_selected_element() {
    let signed = sign(
        "doc.xml#target",
        r#"<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        RESOURCE,
    );
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
    let outside = RESOURCE.replace("outside", "changed");
    assert_eq!(verify(&signed, &outside), DsigStatus::Valid);
}

/// An empty fragment names the whole resource under either policy, so its
/// octets are digested as they are.
#[test]
fn an_empty_fragment_names_the_whole_resource() {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let signed = SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Refuse))
        .external_resources(&resources(RESOURCE))
        .sign_template(&template("doc.xml#", ""))
        .expect("the whole resource is signed")
        .output;
    let verifier = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let outside = RESOURCE.replace("outside", "changed");
    let status = VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Refuse))
        .key(&verifier)
        .external_resources(&resources(&outside))
        .verify(&signed)
        .expect("verification completes")
        .status;
    assert!(
        matches!(status, DsigStatus::Invalid(_)),
        "the whole resource is covered"
    );
}

/// The policy's default refuses the fragment rather than cover the whole
/// resource, in signing and in verification.
#[test]
fn the_default_policy_refuses_a_fragment_of_an_external_resource() {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let error = SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Refuse))
        .external_resources(&resources(RESOURCE))
        .sign_template(&template("doc.xml#target", ""))
        .expect_err("the default refuses the fragment");
    assert!(
        error.to_string().contains("doc.xml#target"),
        "the refusal names the reference: {error}"
    );

    let signed = sign("doc.xml#target", "", RESOURCE);
    let verifier = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let status = VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Refuse))
        .key(&verifier)
        .external_resources(&resources(RESOURCE))
        .verify(&signed)
        .map(|result| result.status);
    assert!(
        !matches!(status, Ok(DsigStatus::Valid)),
        "a refused fragment never verifies: {status:?}"
    );
}

/// A fragment that names no element of the resource fails rather than
/// select nothing.
#[test]
fn a_fragment_naming_no_element_fails() {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let error = SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Dereference))
        .external_resources(&resources(RESOURCE))
        .sign_template(&template("doc.xml#missing", ""))
        .expect_err("no element carries the ID");
    assert!(
        error
            .to_string()
            .contains("element not found by ID: missing"),
        "{error}"
    );
}

/// The resource is parsed within the operation's XML document size: a
/// resource larger than it is refused, not parsed, while the template itself
/// fits.
#[test]
fn the_resource_parse_is_bounded_by_the_xml_input_policy() {
    let template = template("doc.xml#target", "");
    let large = RESOURCE.replace("outside", &"x".repeat(4 * template.len()));
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let mut policy = signing(ExternalResourceFragments::Dereference);
    policy.resources.max_xml_document_bytes = 2 * template.len();
    policy.resources.max_external_resource_bytes = 2 * large.len();
    let error = SignContext::new(&key)
        .policy(policy.clone())
        .external_resources(&resources(&large))
        .sign_template(&template)
        .expect_err("a resource beyond the document size is refused");
    assert!(
        !error.to_string().contains("not supported"),
        "the parse limit refuses it, not the fragment: {error}"
    );
    // The same resource within the size signs.
    policy.resources.max_xml_document_bytes = 2 * large.len();
    SignContext::new(&key)
        .policy(policy)
        .external_resources(&resources(&large))
        .sign_template(&template)
        .expect("the resource fits");
}

/// The enveloped-signature transform has no signature to remove from an
/// external resource, so it fails rather than select across documents.
#[test]
fn an_enveloped_transform_over_an_external_fragment_fails() {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let error = SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Dereference))
        .external_resources(&resources(RESOURCE))
        .sign_template(&template(
            "doc.xml#target",
            r#"<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
        ))
        .expect_err("no signature of the resource envelops it");
    assert!(
        error.to_string().contains("invalid Signature node"),
        "{error}"
    );
}

/// The node set a fragment selects reaches digesting as a node set, so the
/// implicit Canonical XML 1.0 conversion is admitted by the policy like any
/// transform: a policy denying it refuses the reference in signing, in
/// verification and in a verified session.
#[test]
fn a_policy_denying_the_implicit_canonicalization_refuses_a_fragment_reference() {
    use xml_sec::xmldsig::{DEFAULT_IMPLICIT_C14N_URI, VerificationRequest, with_verified_request};

    let names_implicit =
        |error: &dyn std::fmt::Display| error.to_string().contains(DEFAULT_IMPLICIT_C14N_URI);
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let mut denying = signing(ExternalResourceFragments::Dereference);
    denying
        .transforms
        .denied_algorithms
        .insert(DEFAULT_IMPLICIT_C14N_URI.to_owned());
    let error = SignContext::new(&key)
        .policy(denying)
        .external_resources(&resources(RESOURCE))
        .sign_template(&template("doc.xml#target", ""))
        .expect_err("signing refuses the denied conversion");
    assert!(names_implicit(&error), "{error}");

    let signed = sign("doc.xml#target", "", RESOURCE);
    let mut denying = verification(ExternalResourceFragments::Dereference);
    denying
        .transforms
        .denied_algorithms
        .insert(DEFAULT_IMPLICIT_C14N_URI.to_owned());
    let verifier = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let error = VerifyContext::new()
        .policy(denying.clone())
        .key(&verifier)
        .external_resources(&resources(RESOURCE))
        .verify(&signed)
        .expect_err("verification refuses the denied conversion");
    assert!(names_implicit(&error), "{error}");

    let document = xml_sec::XmlDocument::parse(signed).expect("the signed document parses");
    let supplied = resources(RESOURCE);
    let context = VerifyContext::new()
        .policy(denying)
        .key(&verifier)
        .external_resources(&supplied);
    let work = structured_asn1::memory::Memory::new(std::sync::Arc::new(
        structured_asn1::memory::MemoryAccount::new(1 << 22, 1 << 28),
    ));
    // A session keeps each signature's failure in its evidence.
    let outcome = with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &work,
        |session| {
            Ok(match session.evidence().signatures()[0].result() {
                Ok(result) => Ok(result.status),
                Err(error) => Err(error.to_string()),
            })
        },
    )
    .expect("the session completes");
    match outcome {
        Err(error) => assert!(names_implicit(&error), "{error}"),
        Ok(status) => panic!("a verified session refuses the denied conversion: {status:?}"),
    }
}

/// Signing completes a fragment reference like a same-document one: under
/// the default generated canonicalization the node set ends in an explicit
/// Exclusive C14N transform, which the audit names, never the implicit one.
#[test]
fn signing_writes_the_generated_canonicalization_after_a_fragment() {
    use xml_sec::policy::{AlgorithmRole, PolicyDecision};
    use xml_sec::xmldsig::DEFAULT_IMPLICIT_C14N_URI;

    const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let mut policy = signing(ExternalResourceFragments::Dereference);
    policy.transforms.generated_canonicalization = GeneratedCanonicalization::ExplicitExclusiveC14n;
    let signed = SignContext::new(&key)
        .policy(policy)
        .external_resources(&resources(RESOURCE))
        .sign_template(&template("doc.xml#target", ""))
        .expect("the fragment is signed");
    assert!(
        signed.output.contains(&format!(
            r#"<Transforms><Transform Algorithm="{EXCLUSIVE}"/></Transforms>"#
        )),
        "{}",
        signed.output
    );
    let transforms: Vec<_> = signed
        .policy
        .decisions
        .iter()
        .filter_map(|decision| match decision {
            PolicyDecision::Algorithm {
                role: AlgorithmRole::Transform,
                uri,
            } => Some(uri.as_str()),
            _ => None,
        })
        .collect();
    assert!(transforms.contains(&EXCLUSIVE), "{transforms:?}");
    assert!(
        !transforms.contains(&DEFAULT_IMPLICIT_C14N_URI),
        "{transforms:?}"
    );
    assert_eq!(verify(&signed.output, RESOURCE), DsigStatus::Valid);
}

/// The verification audit names the implicit Canonical XML 1.0 conversion a
/// fragment reference without transforms is digested through.
#[test]
fn the_audit_names_the_implicit_canonicalization_of_a_fragment() {
    use xml_sec::policy::{AlgorithmRole, PolicyDecision};
    use xml_sec::xmldsig::DEFAULT_IMPLICIT_C14N_URI;

    let signed = sign("doc.xml#target", "", RESOURCE);
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let result = VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Dereference))
        .key(&key)
        .external_resources(&resources(RESOURCE))
        .verify(&signed)
        .expect("verification completes");
    assert_eq!(result.status, DsigStatus::Valid);
    assert!(result.policy.decisions.iter().any(|decision| matches!(
        decision,
        PolicyDecision::Algorithm { role: AlgorithmRole::Transform, uri }
            if uri == DEFAULT_IMPLICIT_C14N_URI
    )));
}

/// An `XPath` transform over a fragment reads only the parsed resource,
/// which holds no node of the signature, so signing finds no dependency on
/// the `SignatureValue` it is about to write.
#[test]
fn an_xpath_transform_over_a_fragment_signs() {
    let signed = sign(
        "doc.xml#target",
        r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath>string(.) != ''</XPath></Transform>"#,
        RESOURCE,
    );
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
}

/// The same holds for a whole external resource the chain parses for an
/// `XPath` transform.
#[test]
fn an_xpath_transform_over_a_whole_resource_signs() {
    let signed = sign(
        "doc.xml",
        r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath>string(.) != ''</XPath></Transform>"#,
        RESOURCE,
    );
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
}

/// `here()` names a node of the signature's document, which is not the
/// parsed resource, so an expression cannot reach the signature through it:
/// the evaluation fails rather than read the `SignatureValue`.
#[test]
fn here_cannot_reach_the_signature_from_a_parsed_resource() {
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    for uri in ["doc.xml", "doc.xml#target"] {
        let error = SignContext::new(&key)
            .policy(signing(ExternalResourceFragments::Dereference))
            .external_resources(&resources(RESOURCE))
            .sign_template(&template(
                uri,
                r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath xmlns:ds="http://www.w3.org/2000/09/xmldsig#">string(here()/ancestor::ds:Signature/ds:SignatureValue) = ''</XPath></Transform>"#,
            ))
            .expect_err("here() stays in the signature's document");
        assert!(
            error.to_string().contains("same XML document"),
            "{uri}: {error}"
        );
    }
}

/// The evidence of a fragment reference records the fingerprint of the
/// resource it parsed, not its `DigestValue`, which covers only what the
/// fragment selected.
#[test]
fn the_evidence_fingerprints_the_resource_not_the_selection() {
    use sha2::{Digest as _, Sha256};

    let signed = sign("doc.xml#target", "", RESOURCE);
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let result = VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Dereference))
        .key(&key)
        .external_resources(&resources(RESOURCE))
        .verify(&signed)
        .expect("verification completes");
    assert_eq!(result.status, DsigStatus::Valid);
    let resource: [u8; 32] = Sha256::digest(RESOURCE.as_bytes()).into();
    assert_eq!(
        result.signed_info_references[0].external_resource_fingerprint,
        Some(resource)
    );
}

/// A verified session never offers a fragment reference for streaming:
/// streamed octets would be digested whole, not the part the fragment
/// selects, so the reference needs its resource supplied resident.
#[test]
fn a_fragment_reference_is_never_streamed_as_octets() {
    use std::sync::Arc;
    use structured_asn1::memory::{Memory, MemoryAccount};
    use xml_sec::xmldsig::{DetachedCompletion, VerificationRequest, with_verified_request};

    let signed = sign("doc.xml#target", "", RESOURCE);
    let document = xml_sec::XmlDocument::parse(signed).expect("the signed document parses");
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let context = VerifyContext::new()
        .policy(verification(ExternalResourceFragments::Dereference))
        .key(&key);
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 22, 1 << 28)));
    let pending = with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &work,
        |session| {
            Ok(session
                .pending_detached(DetachedCompletion::Complete)?
                .len())
        },
    )
    .expect("verification completes");
    assert_eq!(pending, 0, "a fragment reference is not streamable");
}

/// The resource is looked up without its fragment (RFC 3986 section 3.5:
/// the fragment is not part of the resource identity), so a listing names
/// the resource the caller supplies once for every fragment of it.
#[test]
fn a_listing_names_the_resource_without_the_fragment() {
    let template = format!(
        concat!(
            r#"<root><Signature xmlns="{ds}"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
            r#"<Reference URI="doc.xml#target"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"#,
            r#"<Reference URI="doc.xml#xpointer(id('target'))"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"#,
            r#"</SignedInfo><SignatureValue/></Signature></root>"#
        ),
        ds = DS
    );
    let document = xml_sec::XmlDocument::parse(template.clone()).expect("the template parses");
    let listed = SignContext::without_key()
        .policy(signing(ExternalResourceFragments::Dereference))
        .needed_resources(&document)
        .expect("the listing completes");
    let keys: Vec<_> = listed
        .iter()
        .map(|resource| resource.key.as_str())
        .collect();
    assert_eq!(keys, ["doc.xml"]);
    let key = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let signed = SignContext::new(&key)
        .policy(signing(ExternalResourceFragments::Dereference))
        .external_resources(&resources(RESOURCE))
        .sign_template(&template)
        .expect("one supplied resource serves both fragments")
        .output;
    assert_eq!(verify(&signed, RESOURCE), DsigStatus::Valid);
}

/// The resource of the oracle tests: `xml:id` is an ID for libxml2 without a
/// DTD or a registration, so libxmlsec1 finds the element too.
const ORACLE_RESOURCE: &str = r#"<doc><a xml:id="target">text<!--note--></a><b>outside</b></doc>"#;

/// `xmlsec1` over `files` written into a fresh directory (`name`, contents),
/// with `args` naming them by file name; the command's success.
fn xmlsec1_in(files: &[(&str, &[u8])], args: &[&str]) -> (bool, String, tempfile::TempDir) {
    let directory = tempfile::tempdir().expect("a temporary directory");
    for (name, contents) in files {
        std::fs::write(directory.path().join(name), contents).expect("the file is written");
    }
    let output = xmlsec1::command()
        .current_dir(directory.path())
        .args(args)
        .output()
        .expect("xmlsec1 runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        directory,
    )
}

/// libxmlsec1 verifies the signature this library makes over a fragment of
/// an external resource: both parse the resource and digest the selected
/// element.
#[test]
fn libxmlsec1_verifies_a_signed_external_fragment() {
    if !xmlsec1::is_available() {
        eprintln!("{}", xmlsec1::skip_reason());
        return;
    }
    let signed = sign("doc.xml#target", "", ORACLE_RESOURCE);
    let (verified, stderr, _directory) = xmlsec1_in(
        &[
            ("signed.xml", signed.as_bytes()),
            ("doc.xml", ORACLE_RESOURCE.as_bytes()),
            ("hmac.key", &SECRET),
        ],
        &[
            "--verify",
            // The signature carries no KeyInfo naming the key.
            "--lax-key-search",
            "--hmackey",
            "hmac.key",
            "--url-map:doc.xml",
            "doc.xml",
            "--enabled-reference-uris",
            "empty,same-doc,local",
            "signed.xml",
        ],
    );
    // libxmlsec1 dereferences a fragment of an external resource since
    // 1.3.14 (master); its 1.3.13 release refuses the reference.
    assert_eq!(
        verified,
        xmlsec1::has_since(EXTERNAL_FRAGMENTS_SINCE),
        "{stderr}"
    );
}

/// The libxmlsec1 version that dereferences a fragment of an external
/// resource.
const EXTERNAL_FRAGMENTS_SINCE: (u16, u16, u16) = (1, 3, 14);

/// This library verifies the signature libxmlsec1 makes over a fragment of
/// an external resource.
#[test]
fn a_libxmlsec1_signed_external_fragment_verifies() {
    if !xmlsec1::is_available() {
        eprintln!("{}", xmlsec1::skip_reason());
        return;
    }
    let (signed, stderr, directory) = xmlsec1_in(
        &[
            ("template.xml", template("doc.xml#target", "").as_bytes()),
            ("doc.xml", ORACLE_RESOURCE.as_bytes()),
            ("hmac.key", &SECRET),
        ],
        &[
            "--sign",
            // The template carries no KeyInfo naming the key.
            "--lax-key-search",
            "--hmackey",
            "hmac.key",
            "--url-map:doc.xml",
            "doc.xml",
            "--enabled-reference-uris",
            "empty,same-doc,local",
            "--output",
            "signed.xml",
            "template.xml",
        ],
    );
    if !xmlsec1::has_since(EXTERNAL_FRAGMENTS_SINCE) {
        assert!(!signed, "libxmlsec1 before 1.3.14 refuses the reference");
        return;
    }
    assert!(signed, "{stderr}");
    let signed =
        std::fs::read_to_string(directory.path().join("signed.xml")).expect("the signed file");
    assert_eq!(verify(&signed, ORACLE_RESOURCE), DsigStatus::Valid);
    let changed = ORACLE_RESOURCE.replace(">text<", ">changed<");
    assert!(matches!(verify(&signed, &changed), DsigStatus::Invalid(_)));
}
