use super::super::SignatureConstraints;
use crate::policy::{PolicyViolation, XadesSyntax};
use crate::xmldsig::transforms::TransformExecutionBudget;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const WSSE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
const SOAP11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const INCLUSIVE: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

/// The reason `profile` gives for the `Signature` of `xml`, or `None` when
/// the profile accepts it.
fn verdict(profile: SignatureConstraints, xml: &str) -> Option<String> {
    let document = crate::Document::parse(xml).expect("document");
    let signature = document
        .root()
        .descendants()
        .find(|node| {
            node.tag_name().name() == "Signature" && node.tag_name().namespace() == Some(DS)
        })
        .expect("a Signature");
    match profile.check(
        XadesSyntax::En319132,
        signature,
        &TransformExecutionBudget::default(),
    ) {
        Ok(()) => None,
        Err(PolicyViolation::SignatureProfile {
            profile: named,
            reason,
        }) => {
            assert_eq!(named, profile);
            Some(reason.to_string())
        }
        Err(other) => panic!("{other:?}"),
    }
}

fn assert_refused(profile: SignatureConstraints, xml: &str, reason: &str) {
    let given = verdict(profile, xml);
    assert!(
        given.as_deref().is_some_and(|given| given.contains(reason)),
        "expected {reason:?}, got {given:?} for {xml}"
    );
}

/// A Signature under `parent_open` .. `parent_close`.
fn soap(parent_open: &str, parent_close: &str) -> String {
    format!(
        r#"<e:Envelope xmlns:e="{SOAP11}" xmlns:w="{WSSE}"><e:Header>{parent_open}<ds:Signature xmlns:ds="{DS}"/>{parent_close}</e:Header><e:Body/></e:Envelope>"#
    )
}

/// WS-Security 1.1.1 section 8.2: the Signature is a direct child of the
/// Security header of a SOAP envelope, and nowhere else.
#[test]
fn ws_security_requires_the_security_header_placement() {
    let profile = SignatureConstraints::WsSecurity;
    assert_eq!(
        verdict(profile, &soap("<w:Security>", "</w:Security>")),
        None
    );
    // Directly in the SOAP Header, without a Security header.
    assert_refused(profile, &soap("", ""), "direct Security-header child");
    // A Security header outside any SOAP Header.
    assert_refused(
        profile,
        &format!(r#"<w:Security xmlns:w="{WSSE}"><ds:Signature xmlns:ds="{DS}"/></w:Security>"#),
        "missing SOAP namespace",
    );
    // A Security header in an element of another vocabulary.
    assert_refused(
        profile,
        &format!(
            r#"<h:Header xmlns:h="urn:other"><w:Security xmlns:w="{WSSE}"><ds:Signature xmlns:ds="{DS}"/></w:Security></h:Header>"#
        ),
        "SOAP Envelope/Header/Security placement",
    );
}

/// An Assertion signed per SAML Core 2.0 section 5.4, with the parts the
/// tests vary.
fn assertion(id: &str, references: &str, c14n: &str) -> String {
    format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"{id}><ds:Signature xmlns:ds="{DS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{c14n}"/>{references}</ds:SignedInfo></ds:Signature></saml:Assertion>"#
    )
}

fn reference(uri: &str, transforms: &str) -> String {
    format!(r#"<ds:Reference URI="{uri}">{transforms}</ds:Reference>"#)
}

fn transforms(algorithms: &[&str]) -> String {
    let mut xml = String::from("<ds:Transforms>");
    for algorithm in algorithms {
        xml.push_str(r#"<ds:Transform Algorithm=""#);
        xml.push_str(algorithm);
        xml.push_str(r#""/>"#);
    }
    xml.push_str("</ds:Transforms>");
    xml
}

/// SAML Core 2.0 sections 5.4.1 to 5.4.4: one enveloped Reference to the ID
/// of the enclosing assertion, under exclusive canonicalization, with no
/// transform that covers less than the whole assertion.
#[test]
fn saml_requires_one_enveloped_reference_to_its_assertion() {
    let profile = SignatureConstraints::Saml;
    let enveloped = transforms(&[ENVELOPED, EXCLUSIVE]);
    let id = r#" ID="a1""#;
    assert_eq!(
        verdict(
            profile,
            &assertion(id, &reference("#a1", &enveloped), EXCLUSIVE)
        ),
        None
    );
    assert_refused(
        profile,
        &format!(
            r#"<x:Other xmlns:x="urn:other" ID="a1"><ds:Signature xmlns:ds="{DS}"/></x:Other>"#
        ),
        "must belong to a SAML assertion or message",
    );
    assert_refused(
        profile,
        &assertion("", &reference("#a1", &enveloped), EXCLUSIVE),
        "requires ID",
    );
    assert_refused(
        profile,
        &assertion(id, "", EXCLUSIVE),
        "requires one Reference",
    );
    for references in [
        reference("#other", &enveloped),
        format!("{0}{0}", reference("#a1", &enveloped)),
    ] {
        assert_refused(
            profile,
            &assertion(id, &references, EXCLUSIVE),
            "exactly one Reference to its enclosing element ID",
        );
    }
    assert_refused(
        profile,
        &assertion(id, &reference("#a1", &enveloped), INCLUSIVE),
        "exclusive SignedInfo canonicalization",
    );
    assert_refused(
        profile,
        &assertion(id, &reference("#a1", ""), EXCLUSIVE),
        "requires enveloped-signature transform",
    );
    assert_refused(
        profile,
        &assertion(
            id,
            &reference("#a1", "<ds:Transforms><ds:Other/></ds:Transforms>"),
            EXCLUSIVE,
        ),
        "invalid SAML transform element",
    );
    assert_refused(
        profile,
        &assertion(
            id,
            &reference(
                "#a1",
                &transforms(&[ENVELOPED, "http://www.w3.org/TR/1999/REC-xpath-19991116"]),
            ),
            EXCLUSIVE,
        ),
        "disallows partial-coverage transforms",
    );
    for algorithms in [&[EXCLUSIVE][..], &[ENVELOPED, ENVELOPED][..]] {
        assert_refused(
            profile,
            &assertion(id, &reference("#a1", &transforms(algorithms)), EXCLUSIVE),
            "one enveloped-signature transform",
        );
    }
}
