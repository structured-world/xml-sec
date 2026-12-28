use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;

#[path = "support/cryptographic.rs"]
mod cryptographic;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode, canonicalize};
use xml_sec::policy::{
    EcdsaSignatureValueEncoding, GeneratedCanonicalization, HmacPolicy, ManifestProcessing,
    PolicyDecision, SigningPolicy, UriRole, VerificationPolicy,
};
use xml_sec::xmldsig::mutation::append_signature_to_root;
use xml_sec::xmldsig::parse::{find_signature_node, parse_signed_info};
use xml_sec::xmldsig::uri::UriReferenceResolver;
use xml_sec::xmldsig::verify::process_all_references;
use xml_sec::xmldsig::{
    DEFAULT_IMPLICIT_C14N_URI, DefaultKeyResolver, DigestAlgorithm, DsigStatus,
    EcdsaP256SigningKey, EcdsaP384SigningKey, KeyInfoWriter, KeyValueInfoWriter, ReferenceBuilder,
    RsaSigningKey, SignContext, SignatureAlgorithm, SignatureBuilder, SignatureTemplateSelection,
    SigningDigestError, SigningError, SigningKey, SigningKeyError, SigningPublicKeyInfo, Transform,
    TransformError, VerificationKey, VerifyContext, X509CertificateKeyInfoWriter, XPathExpression,
    compute_reference_digest_values, fill_reference_digest_values, parse_key_info,
    validate_signing_key, verify_signature_with_pem_key,
};

const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXCLUSIVE_C14N_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// The `Transforms` a builder template gains for a Reference whose chain
/// ends in a node set.
fn generated_transforms() -> String {
    format!("<Transforms><Transform Algorithm=\"{EXCLUSIVE_C14N_URI}\"/></Transforms>")
}

// A late-bound view lifetime, as `with_view` requires of its callback.
fn view_node_count(view: xml_sec::DocumentView<'_>) -> usize {
    view.node_count()
}

/// The SPKI of an RSA signing key.
fn rsa_spki(key: &impl SigningKey) -> Vec<u8> {
    let SigningPublicKeyInfo::Rsa { spki_der, .. } =
        key.public_key_info().expect("public key info")
    else {
        panic!("RSA key must expose RSA public-key info");
    };
    spki_der
}

#[test]
fn certificate_writer_ingestion_obeys_explicit_resource_snapshot() {
    // Neither constructor may replace an application's admission account.
    let der = pem::parse(read_fixture("tests/fixtures/keys/rsa/rsa-2048-cert.pem"))
        .unwrap()
        .into_contents();
    let resources = xml_sec::policy::ResourcePolicy {
        max_x509_work: 1,
        ..Default::default()
    };
    let mut parsing = xml_sec::xmldsig::parse::KeyInfoParsingSession::new(&resources).unwrap();
    assert!(matches!(
        X509CertificateKeyInfoWriter::from_der_chain_in_session([&der], &mut parsing),
        Err(xml_sec::xmldsig::KeyInfoWriteError::Policy(_))
    ));
    let mut parsing = xml_sec::xmldsig::parse::KeyInfoParsingSession::new(&resources).unwrap();
    assert!(matches!(
        xml_sec::xmldsig::X509DigestKeyInfoWriter::from_der_in_session(
            &der,
            DigestAlgorithm::Sha256,
            &mut parsing
        ),
        Err(xml_sec::xmldsig::KeyInfoWriteError::Policy(_))
    ));
}

#[test]
fn certificate_writer_obeys_signing_resource_snapshot() {
    // Retained metadata must not restore default parsing limits during signing.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    let writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .unwrap();
    let digest_writer = xml_sec::xmldsig::X509DigestKeyInfoWriter::from_pem(
        &read_fixture("tests/fixtures/keys/rsa/rsa-2048-cert.pem"),
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    for writer in [
        &writer as &dyn KeyInfoWriter,
        &digest_writer as &dyn KeyInfoWriter,
    ] {
        for memory in [false, true] {
            let mut policy = SigningPolicy::default();
            if memory {
                policy.resources.max_x509_workspace_bytes = 1;
            } else {
                policy.resources.max_x509_work = 1;
            }
            let result = SignContext::new(&key)
                .policy(policy)
                .key_info_writer(writer)
                .sign_with_builder(
                    "<root><payload Id=\"payload\">signed</payload></root>",
                    &namespace_dense_signature_builder(),
                );
            assert!(matches!(result, Err(SigningError::Policy(_))), "{result:?}");
        }
    }
}

#[test]
fn preset_verification_keys_charge_the_operation_certificate_account() {
    // A caller-provided key's SPKI is read under the operation's X.509
    // allowance. A fresh default account would ignore the configured limit and
    // report its refusal as a malformed key instead of a typed policy violation.
    let rsa =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    let ec = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .unwrap();
    let SigningPublicKeyInfo::Ec {
        spki_der: ec_spki, ..
    } = ec.public_key_info().expect("public key info")
    else {
        panic!("P-256 key must expose EC public-key info");
    };
    let cases: [(&dyn SigningKey, SignatureAlgorithm, Vec<u8>); 2] = [
        (&rsa, SignatureAlgorithm::RsaSha256, rsa_spki(&rsa)),
        (&ec, SignatureAlgorithm::EcdsaSha256, ec_spki),
    ];
    for (signing_key, algorithm, spki_der) in cases {
        // No KeyInfo: the key's own SPKI is the only X.509 work.
        let builder = SignatureBuilder::new(exclusive_c14n(), algorithm).add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
        let signed = SignContext::new(signing_key)
            .sign_with_builder(
                "<root><payload Id=\"payload\">signed</payload></root>",
                &builder,
            )
            .expect("signing")
            .output;
        let key = VerificationKey {
            algorithm,
            public_key_bytes: spki_der,
            certificate_der: None,
            name: None,
        };
        let verified = VerifyContext::new()
            .key(&key)
            .verify(&signed)
            .expect("default allowance");
        assert_eq!(verified.status, DsigStatus::Valid, "{algorithm:?}");
        let mut policy = VerificationPolicy::default();
        policy.resources.max_x509_work = 1;
        let result = VerifyContext::new()
            .key(&key)
            .policy(policy)
            .verify(&signed);
        // Key-material refusals surface like key-strength refusals: a typed
        // key-policy violation naming the exhausted allowance.
        assert!(
            matches!(
                &result,
                Err(xml_sec::xmldsig::DsigError::Crypto(
                    xml_sec::xmldsig::SignatureVerificationError::KeyPolicy(
                        xml_sec::policy::PolicyViolation::ResourceLimitExceeded {
                            resource: "X.509 work",
                            maximum: 1,
                        }
                    )
                ))
            ),
            "{algorithm:?}: {result:?}"
        );
    }
}

#[test]
fn public_xpath_id_uses_request_registration() {
    // A URI and XPath id() must select the same registered, namespace-scoped
    // target; an empty XPath selection must not silently authenticate nothing.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    let registrations = [xml_sec::IdAttributeRegistration::global("Token")
        .with_attribute_namespace(Some("urn:trusted"))];
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#target")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let source = r#"<root xmlns:t="urn:trusted" xmlns:f="urn:foreign"><payload t:Token="target">signed</payload><other f:Token="target"/></root>"#;
    let signed = SignContext::new(&key)
        .id_attributes(&registrations)
        .key_info_writer(&KeyValueInfoWriter)
        .sign_with_builder(source, &builder)
        .unwrap()
        .output;
    // Prepare a fixed, independently signed XPath input: the signing dependency
    // analyzer deliberately treats arbitrary XPath value reads conservatively.
    let signed = signed.replace("<Transforms>",
        "<Transforms><Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"><XPath>count(id('target')) = 1 and count(ancestor-or-self::* | id('target')) = count(ancestor-or-self::*)</XPath></Transform>");
    assert!(signed.contains("count(id('target'))"));
    let document = xml_sec::Document::parse(&signed).unwrap();
    let signed_info = document
        .descendants()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "SignedInfo")))
        .unwrap();
    let ids = signed_info
        .descendants()
        .map(xml_sec::Node::id)
        .collect::<HashSet<_>>();
    let mut canonical = Vec::new();
    canonicalize(
        &document,
        Some(&|node| ids.contains(&node.id())),
        &exclusive_c14n(),
        &mut canonical,
    )
    .unwrap();
    let value = structured_base64::STANDARD
        .encode(&key.sign(SignatureAlgorithm::RsaSha256, &canonical).unwrap())
        .expect("test encoding");
    let signed = xml_sec::xmldsig::mutation::fill_signature_value(&signed, &value).unwrap();
    let resolver = DefaultKeyResolver::default();
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    let verify = VerifyContext::new()
        .policy(policy)
        .id_attributes(&registrations)
        .key_resolver(&resolver);
    assert_eq!(verify.verify(&signed).unwrap().status, DsigStatus::Valid);
    assert_eq!(
        verify
            .verify(&signed.replace(">signed<", ">changed<"))
            .unwrap()
            .status,
        DsigStatus::Invalid(xml_sec::xmldsig::FailureReason::ReferenceDigestMismatch {
            ref_index: 0
        })
    );
}

#[test]
fn public_sign_verify_share_dtd_and_namespaced_ids() {
    // DTD typing and request registrations must survive signing mutations and
    // resolve exactly the same authenticated subtree during verification.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    let registrations = [xml_sec::IdAttributeRegistration::global("Token")
        .with_attribute_namespace(Some("urn:trusted"))];
    let mut signing = SigningPolicy::default();
    signing.xml.allow_internal_dtd = true;
    let mut verification = VerificationPolicy::default();
    verification.xml.allow_internal_dtd = true;
    verification.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    let resolver = DefaultKeyResolver::default();
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#target")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    for source in [
        r#"<!DOCTYPE root [<!ATTLIST payload Token ID #REQUIRED>]><root><payload Token="  target  ">signed</payload></root>"#,
        r#"<root xmlns:t="urn:trusted" xmlns:f="urn:foreign"><payload t:Token="target">signed</payload><other f:Token="target"/></root>"#,
    ] {
        let signed = SignContext::new(&key)
            .policy(signing.clone())
            .id_attributes(&registrations)
            .key_info_writer(&KeyValueInfoWriter)
            .sign_with_builder(source, &builder)
            .unwrap()
            .output;
        let result = VerifyContext::new()
            .policy(verification.clone())
            .id_attributes(&registrations)
            .key_resolver(&resolver)
            .verify(&signed)
            .unwrap();
        assert_eq!(result.status, DsigStatus::Valid);
        let tampered = VerifyContext::new()
            .policy(verification.clone())
            .id_attributes(&registrations)
            .key_resolver(&resolver)
            .verify(&signed.replace(">signed<", ">changed<"))
            .unwrap();
        assert_eq!(
            tampered.status,
            DsigStatus::Invalid(xml_sec::xmldsig::FailureReason::ReferenceDigestMismatch {
                ref_index: 0
            })
        );
    }
    let duplicate = r#"<!DOCTYPE root [<!ATTLIST payload Token ID #REQUIRED>]><root><payload Token="target"/><payload Token="target"/></root>"#;
    assert!(
        SignContext::new(&key)
            .policy(signing)
            .id_attributes(&registrations)
            .sign_with_builder(duplicate, &builder)
            .is_err()
    );
}

fn exclusive_c14n() -> C14nAlgorithm {
    C14nAlgorithm::new(C14nMode::Exclusive1_0, false)
}

fn namespace_dense_document(items: usize) -> String {
    let mut namespaces = String::new();
    for index in 0..257 {
        write!(namespaces, r#" xmlns:n{index}="urn:{index}""#)
            .expect("writing to a String cannot fail");
    }
    format!(
        "<root{namespaces}><payload ID=\"payload\">{}</payload></root>",
        "<item/>".repeat(items)
    )
}

fn namespace_dense_signature_builder() -> SignatureBuilder {
    SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
}

/// A document of the shape and size of the German national trusted list:
/// 140,000 nodes, seven namespaces in scope of each of 46,667 elements.
fn trusted_list_sized_document() -> String {
    let mut xml = String::from(concat!(
        "<TrustServiceStatusList xmlns='http://uri.etsi.org/02231/v2#'",
        " xmlns:ns2='http://www.w3.org/2000/09/xmldsig#'",
        " xmlns:ns3='http://uri.etsi.org/02231/v2/additionaltypes#'",
        " xmlns:ns4='http://uri.etsi.org/01903/v1.3.2#'",
        " xmlns:ns5='http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#'",
        " xmlns:ns6='http://uri.etsi.org/01903/v1.4.1#'>",
    ));
    xml.push_str(&"<Name>TSP</Name>\n".repeat(46_667));
    xml.push_str("</TrustServiceStatusList>");
    xml
}

#[test]
fn default_policy_signs_and_verifies_a_document_the_size_of_a_national_trusted_list() {
    // The list needs more nodes, node-set entries and namespace name bytes than
    // small limits leave; a published document must pass without a policy of
    // the caller's own, on both operations and on the owned document.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA key must parse");
    let writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("certificate must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("")
                .transform(Transform::Enveloped)
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let signed = SignContext::new(&key)
        .key_info_writer(&writer)
        .sign_with_builder(&trusted_list_sized_document(), &builder)
        .expect("the default signing policy must accept the list")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("the default verification policy must accept the list");
    assert_eq!(result.status, DsigStatus::Valid);
    xml_sec::XmlDocument::parse(signed).expect("a document parsed without a policy");
}

#[test]
fn public_sign_and_verify_accept_a_namespace_dense_node_set() {
    // 257 inherited namespaces across 257 children are more than 65,536
    // entries, which both public operations accept by default.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA key must parse");
    let writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("certificate must parse");
    let signed = SignContext::new(&key)
        .key_info_writer(&writer)
        .sign_with_builder(
            &namespace_dense_document(257),
            &namespace_dense_signature_builder(),
        )
        .expect("signing must accept the node set")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("verification must accept the node set");
    assert_eq!(result.status, DsigStatus::Valid);
}

#[test]
fn public_sign_and_verify_enforce_configured_node_set_boundary() {
    // 257 inherited namespaces across 1,024 children exceed a policy of
    // 262,144 entries and fit the default.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA key must parse");
    let writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("certificate must parse");
    let xml = namespace_dense_document(1_024);
    let builder = namespace_dense_signature_builder();
    let resources = xml_sec::policy::ResourcePolicy {
        max_node_set_entries: 262_144,
        ..xml_sec::policy::ResourcePolicy::default()
    };
    let error = SignContext::new(&key)
        .key_info_writer(&writer)
        .policy(SigningPolicy {
            resources: resources.clone(),
            ..SigningPolicy::default()
        })
        .sign_with_builder(&xml, &builder)
        .expect_err("a lower signing policy must bound node-set materialization");
    assert!(error.to_string().contains("node-set entries"));
    let signed = SignContext::new(&key)
        .key_info_writer(&writer)
        .sign_with_builder(&xml, &builder)
        .expect("the default signing policy must accept the same document")
        .output;
    let resolver = DefaultKeyResolver::default();
    // The embedded certificate is untrusted; the mathematical mode lets the
    // verified signature reach the Reference whose node set is bounded.
    let cryptographic_only = xml_sec::policy::KeyTrustPolicy {
        mode: xml_sec::policy::VerificationTrustMode::CryptographicOnly,
        ..xml_sec::policy::KeyTrustPolicy::default()
    };
    let error = VerifyContext::new()
        .key_resolver(&resolver)
        .policy(VerificationPolicy {
            resources,
            key_trust: cryptographic_only.clone(),
            ..VerificationPolicy::default()
        })
        .verify(&signed)
        .expect_err("a lower verification policy must bound node-set materialization");
    assert!(error.to_string().contains("node-set entries"));
    let result = VerifyContext::new()
        .key_resolver(&resolver)
        .policy(VerificationPolicy {
            key_trust: cryptographic_only,
            ..VerificationPolicy::default()
        })
        .verify(&signed)
        .expect("the default verification policy must accept the same document");
    assert_eq!(result.status, DsigStatus::Valid);
}

#[test]
fn owned_builder_signing_rejects_projected_node_limit_atomically() {
    // A document parsed under a broader creation ceiling must still obey the
    // signing operation's node policy before the generated template is appended.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(""));
    let mut document =
        XmlDocument::parse("<root><payload/></root>").expect("owned input must parse");
    let input_nodes = document.with_view(view_node_count);
    let before = document.as_xml().to_owned();
    let input_policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_nodes: input_nodes - 1,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let input_error = SignContext::new(&key)
        .policy(input_policy)
        .sign_document_with_builder(&mut document, &builder)
        .expect_err("owned input must obey the active signing node ceiling");
    assert!(matches!(
        input_error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML nodes",
            maximum,
            actual,
        }) if maximum == input_nodes - 1 && actual == input_nodes
    ));
    assert_eq!(document.as_xml(), before);
    assert_eq!(document.generation(), 0);

    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_nodes: input_nodes,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&key)
        .policy(policy)
        .sign_document_with_builder(&mut document, &builder)
        .expect_err("appended signature must exceed the active node ceiling");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML nodes",
            maximum,
            ..
        }) if maximum == input_nodes
    ));
    assert_eq!(document.as_xml(), before);
    assert_eq!(document.generation(), 0);
}

#[test]
fn owned_builder_signing_rejects_projected_byte_limit_atomically() {
    // The active signing policy can be tighter than the document's parse
    // ceiling, so template growth must be rejected before append allocation.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(""));
    let mut document =
        XmlDocument::parse("<root><payload/></root>").expect("owned input must parse");
    let before = document.as_xml().to_owned();
    let maximum = before.len() + 1;
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: maximum,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&key)
        .policy(policy)
        .sign_document_with_builder(&mut document, &builder)
        .expect_err("appended template must exceed the active byte ceiling");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML document",
            maximum: observed_maximum,
            actual,
        }) if observed_maximum == maximum && actual > maximum
    ));
    assert_eq!(document.as_xml(), before);
    assert_eq!(document.generation(), 0);
}

#[test]
fn owned_template_signing_rejects_value_node_growth_atomically() {
    // DigestValue and SignatureValue text nodes are created after the initial
    // owned-document policy check, so every fill must retain that same ceiling.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let xml = r##"<root><payload Id="payload"/><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#payload"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>pending</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></root>"##;
    let mut document = XmlDocument::parse(xml).expect("owned template must parse");
    let before = document.as_xml().to_owned();
    let input_nodes = document.with_view(view_node_count);
    let active_node_limit = input_nodes;
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_nodes: active_node_limit,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&key)
        .policy(policy)
        .sign_document(&mut document)
        .expect_err("value text nodes must not exceed the active signing ceiling");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML nodes",
            maximum,
            ..
        }) if maximum == active_node_limit
    ));
    assert_eq!(document.as_xml(), before);
    assert_eq!(document.generation(), 0);
}

#[test]
fn owned_signing_failure_keeps_template_and_builder_documents_unchanged() {
    struct FailingSigningKey;

    impl SigningKey for FailingSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            Err(SigningKeyError::SigningFailed)
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(SigningPublicKeyInfo::Rsa {
                spki_der: Vec::new(),
                modulus: vec![0x80; 256],
                exponent: vec![1, 0, 1],
            })
        }
    }

    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let template_xml = append_signature_to_root(
        "<root><payload ID=\"payload\">content</payload></root>",
        &template,
    )
    .expect("signature template must append");
    let mut template_document =
        XmlDocument::parse(template_xml.clone()).expect("template must parse");

    let template_error = SignContext::new(&FailingSigningKey)
        .sign_document(&mut template_document)
        .expect_err("provider signing failure must be surfaced");
    assert!(matches!(
        template_error,
        SigningError::Key(SigningKeyError::SigningFailed)
    ));
    assert_eq!(template_document.as_xml(), template_xml);
    assert_eq!(template_document.generation(), 0);

    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let builder_xml = "<root><payload ID=\"payload\">content</payload></root>";
    let mut builder_document = XmlDocument::parse(builder_xml).expect("builder input must parse");

    let builder_error = SignContext::new(&FailingSigningKey)
        .sign_document_with_builder(&mut builder_document, &builder)
        .expect_err("provider signing failure must be surfaced");
    assert!(matches!(
        builder_error,
        SigningError::Key(SigningKeyError::SigningFailed)
    ));
    assert_eq!(builder_document.as_xml(), builder_xml);
    assert_eq!(builder_document.generation(), 0);
}

fn template_with_reference(reference: ReferenceBuilder) -> String {
    SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(reference)
        .build_template()
        .expect("valid signature template")
}

fn assert_reference_digests_verify(xml: &str) {
    let document = roxmltree::Document::parse(xml).expect("filled XML must parse");
    let signature = find_signature_node(&document).expect("Signature element");
    let signed_info_node = signature
        .children()
        .find(|node| {
            node.is_element()
                && node.tag_name().name() == "SignedInfo"
                && node.tag_name().namespace() == Some("http://www.w3.org/2000/09/xmldsig#")
        })
        .expect("SignedInfo element");
    let signed_info = parse_signed_info(signed_info_node).expect("filled SignedInfo must parse");
    let resolver = UriReferenceResolver::new(&document);
    let result = process_all_references(&signed_info.references, &resolver, signature, true)
        .expect("reference verification must run");
    assert!(result.all_valid(), "filled digest values must verify");
}

fn read_fixture(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn assert_signed_template_verifies(signed: &str, public_key_path: &str) {
    let public_key_pem = read_fixture(public_key_path);
    let verify_result = verify_signature_with_pem_key(signed, &public_key_pem, true)
        .expect("signed donor template must verify without pipeline errors");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<SignatureValue>"));
    assert!(!signed.contains("<DigestValue></DigestValue>"));
}

#[test]
fn rsa_signing_key_exposes_structured_public_key_info() {
    // Public-key metadata must be available without reparsing the private key in
    // each KeyInfo writer. RSA exposes SPKI plus normalized KeyValue fields.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let public_key_info = private_key
        .public_key_info()
        .expect("RSA public-key info must encode");

    match public_key_info {
        SigningPublicKeyInfo::Rsa {
            spki_der,
            modulus,
            exponent,
        } => {
            assert_ne!(spki_der, b"");
            assert_eq!(modulus.len(), 256);
            assert_eq!(exponent, [1, 0, 1]);
        }
        SigningPublicKeyInfo::Ec { .. } => panic!("RSA key must expose RSA public-key info"),
        _ => panic!("RSA key must expose known public-key info"),
    }
}

#[test]
fn signing_key_preflight_enforces_legacy_algorithm_policy() {
    // Candidate search must reject RSA-SHA1 under secure defaults, while an
    // explicit compatibility allowlist can opt into the implemented primitive.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let policy = SigningPolicy::default();

    assert!(matches!(
        validate_signing_key(&key, SignatureAlgorithm::RsaSha1, &policy),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::Algorithm { .. }
        ))
    ));
    let ecdsa_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    assert!(matches!(
        validate_signing_key(&ecdsa_key, SignatureAlgorithm::EcdsaSha1, &policy),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::Algorithm { .. }
        ))
    ));
    let mut compatibility_policy = policy.clone();
    compatibility_policy.signature_algorithms = Some([SignatureAlgorithm::RsaSha1].into());
    validate_signing_key(&key, SignatureAlgorithm::RsaSha1, &compatibility_policy)
        .expect("an explicit compatibility policy may enable implemented RSA-SHA1 signing");
    validate_signing_key(&key, SignatureAlgorithm::RsaSha256, &policy)
        .expect("secure signing algorithm must remain usable");
}

#[test]
fn signing_key_preflight_compares_custom_hmac_metadata_in_bits() {
    struct HmacMetadataKey {
        key_bits: usize,
    }

    impl SigningKey for HmacMetadataKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            Ok(vec![0; 32])
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(SigningPublicKeyInfo::Hmac {
                key_bits: self.key_bits,
            })
        }
    }

    // Metadata from HSM-backed implementations is already measured in bits;
    // rounding 127 up to 16 bytes would overstate the key's actual strength.
    let policy = SigningPolicy {
        hmac: HmacPolicy {
            minimum_key_bits: 128,
            minimum_output_bits: 128,
        },
        ..SigningPolicy::default()
    };
    assert!(matches!(
        validate_signing_key(
            &HmacMetadataKey { key_bits: 127 },
            SignatureAlgorithm::HmacSha256,
            &policy,
        ),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::InvalidKeyMaterial { .. }
        ))
    ));
    validate_signing_key(
        &HmacMetadataKey { key_bits: 128 },
        SignatureAlgorithm::HmacSha256,
        &policy,
    )
    .expect("an exact 128-bit HMAC key must meet the configured minimum");
}

#[test]
fn ecdsa_signing_keys_expose_curve_public_key_info() {
    // ECDSA metadata includes the named curve and uncompressed SEC1 point needed
    // by XMLDSig 1.1 ECKeyValue writers.
    let p256_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    let p384_key = EcdsaP384SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime384v1-key.pem",
    ))
    .expect("P-384 private key fixture must parse");

    for (public_key_info, expected_oid, expected_len) in [
        (
            p256_key
                .public_key_info()
                .expect("P-256 public-key info must encode"),
            "1.2.840.10045.3.1.7",
            65,
        ),
        (
            p384_key
                .public_key_info()
                .expect("P-384 public-key info must encode"),
            "1.3.132.0.34",
            97,
        ),
    ] {
        match public_key_info {
            SigningPublicKeyInfo::Ec {
                spki_der,
                curve_oid,
                public_key,
            } => {
                assert_ne!(spki_der, b"");
                assert_eq!(curve_oid, expected_oid);
                assert_eq!(public_key.len(), expected_len);
                assert_eq!(public_key[0], 0x04);
            }
            SigningPublicKeyInfo::Rsa { .. } => panic!("EC key must expose EC public-key info"),
            _ => panic!("EC key must expose known public-key info"),
        }
    }
}

#[test]
fn signing_keys_reject_unsupported_signature_algorithms() {
    // The trait abstraction must fail closed when the caller asks a key to
    // produce an incompatible XMLDSig SignatureMethod.
    let rsa_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let p256_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    for (result, expected_uri) in [
        (
            rsa_key.sign(SignatureAlgorithm::EcdsaSha256, b"signed-info"),
            SignatureAlgorithm::EcdsaSha256.uri(),
        ),
        (
            p256_key.sign(SignatureAlgorithm::RsaSha256, b"signed-info"),
            SignatureAlgorithm::RsaSha256.uri(),
        ),
    ] {
        assert!(matches!(
            result,
            Err(SigningKeyError::UnsupportedAlgorithm { uri }) if uri == expected_uri
        ));
    }
}

#[test]
fn signing_facade_rejects_malformed_key_specific_signature_output() {
    // Custom signing keys cannot bypass fixed-width RSA and XMLDSig ECDSA
    // output framing before SignatureValue serialization.
    struct FixedOutputSigningKey {
        output: Vec<u8>,
        public_key: SigningPublicKeyInfo,
    }

    impl SigningKey for FixedOutputSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            Ok(self.output.clone())
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(self.public_key.clone())
        }
    }

    let xml = "<root><payload ID=\"payload\">hello</payload></root>";
    let cases = [
        (
            SignatureAlgorithm::RsaSha256,
            SigningPublicKeyInfo::Rsa {
                spki_der: Vec::new(),
                modulus: vec![0x80_u8; 256],
                exponent: vec![1, 0, 1],
            },
            255,
            256,
        ),
        (
            SignatureAlgorithm::EcdsaSha256,
            SigningPublicKeyInfo::Ec {
                spki_der: Vec::new(),
                curve_oid: "1.2.840.10045.3.1.7",
                public_key: [vec![4], vec![1_u8; 64]].concat(),
            },
            63,
            64,
        ),
    ];

    for (algorithm, public_key, actual, expected) in cases {
        let key = FixedOutputSigningKey {
            output: vec![1_u8; actual],
            public_key,
        };
        let builder = SignatureBuilder::new(exclusive_c14n(), algorithm).add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

        assert!(matches!(
            SignContext::new(&key).sign_with_builder(xml, &builder),
            Err(SigningError::InvalidSignatureOutputLength {
                expected: expected_len,
                actual: actual_len,
            }) if expected_len == expected && actual_len == actual
        ));
    }
}

#[test]
fn signing_policy_rejects_weak_rsa_key_before_provider_dispatch() {
    struct CountingSigningKey {
        calls: Arc<AtomicUsize>,
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    }

    impl SigningKey for CountingSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![1_u8; self.modulus.len()])
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(SigningPublicKeyInfo::Rsa {
                spki_der: Vec::new(),
                modulus: self.modulus.clone(),
                exponent: self.exponent.clone(),
            })
        }
    }

    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    for (modulus_bytes, actual_bits) in [(128, 1024), (1025, 8200)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let key = CountingSigningKey {
            calls: Arc::clone(&calls),
            modulus: vec![0x80_u8; modulus_bytes],
            exponent: vec![1, 0, 1],
        };
        assert!(matches!(
            SignContext::new(&key).sign_with_builder(
                "<root><payload ID=\"payload\">hello</payload></root>",
                &builder
            ),
            Err(SigningError::Policy(
                xml_sec::policy::PolicyViolation::KeySize {
                    operation: "signing",
                    minimum_bits: 2048,
                    maximum_bits: 8192,
                    actual_bits: observed_bits,
                    ..
                }
            )) if observed_bits == actual_bits
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let key = CountingSigningKey {
        calls: Arc::clone(&calls),
        modulus: vec![0x80_u8; 256],
        exponent: vec![2],
    };
    assert!(matches!(
        SignContext::new(&key).sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder
        ),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::InvalidKeyMaterial {
                operation: "signing",
                ..
            }
        ))
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[test]
fn x509_key_info_writer_uses_structured_public_key_info() {
    struct PublicInfoFailingKey;

    impl SigningKey for PublicInfoFailingKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            unreachable!("KeyInfo writer must not sign while serializing metadata");
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Err(SigningKeyError::PublicKeyEncodingFailed)
        }
    }

    let certificate = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let err = certificate
        .write_key_info(&PublicInfoFailingKey)
        .expect_err("writer must surface public-key info extraction failures");

    assert!(matches!(
        err,
        xml_sec::xmldsig::KeyInfoWriteError::SigningKey(SigningKeyError::PublicKeyEncodingFailed)
    ));
}

#[test]
fn fills_single_same_document_reference_digest() {
    // Signing templates start with an empty DigestValue; the digest pass must
    // compute bytes from the referenced node and make the template parseable by
    // the stricter verification parser.
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#payload")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let digests = compute_reference_digest_values(&xml).expect("compute digest");
    assert_eq!(digests.len(), 1);
    assert_eq!(digests[0].index, 0);
    assert_eq!(digests[0].uri, "#payload");
    assert_eq!(digests[0].digest_method, DigestAlgorithm::Sha256);
    assert_ne!(digests[0].digest_value, "");

    let filled = fill_reference_digest_values(&xml).expect("fill digest values");
    assert_reference_digests_verify(&filled);
}

#[test]
fn preserves_multiple_reference_digest_order() {
    // DigestValue replacement is positional; this prevents accidentally sorting
    // or otherwise normalizing Reference order before the SignedInfo pass.
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#first"))
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha384).uri("#second"))
        .build_template()
        .expect("valid signature template");
    let xml = append_signature_to_root(
        "<root><first ID=\"first\">one</first><second ID=\"second\">two</second></root>",
        &template,
    )
    .expect("append signature");

    let digests = compute_reference_digest_values(&xml).expect("compute digests");
    assert_eq!(digests.len(), 2);
    assert_eq!(digests[0].index, 0);
    assert_eq!(digests[0].uri, "#first");
    assert_eq!(digests[0].digest_method, DigestAlgorithm::Sha256);
    assert_eq!(digests[1].index, 1);
    assert_eq!(digests[1].uri, "#second");
    assert_eq!(digests[1].digest_method, DigestAlgorithm::Sha384);
    assert_ne!(digests[0].digest_value, digests[1].digest_value);

    let filled = fill_reference_digest_values(&xml).expect("fill digest values");
    let document = roxmltree::Document::parse(&filled).expect("filled XML must parse");
    let signature = find_signature_node(&document).expect("Signature element");
    let signed_info = signature
        .children()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "SignedInfo")))
        .expect("SignedInfo element");
    let references = signed_info
        .children()
        .filter(|node| node.has_tag_name((XMLDSIG_NS, "Reference")))
        .collect::<Vec<_>>();
    assert_eq!(references.len(), 2);
    for reference in references {
        let generated = reference
            .descendants()
            .filter(|node| {
                node.has_tag_name((XMLDSIG_NS, "Transform"))
                    && node.attribute("Algorithm") == Some(EXCLUSIVE_C14N_URI)
            })
            .count();
        assert_eq!(
            generated, 1,
            "each node-set Reference must contain exactly one generated Exclusive C14N transform"
        );
    }
    assert_reference_digests_verify(&filled);
}

#[test]
fn generated_c14n_preserves_self_closing_transforms_namespace() {
    // Expanding a self-closing Transforms element must retain namespace
    // declarations from its original start tag.
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"))
            .replacen(
                &generated_transforms(),
                r#"<t:Transforms xmlns:t="http://www.w3.org/2000/09/xmldsig#"/>"#,
                1,
            );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">one</payload></root>",
        &template,
    )
    .expect("append signature");

    let filled = fill_reference_digest_values(&xml)
        .expect("locally prefixed self-closing Transforms must remain valid XML");
    let document = roxmltree::Document::parse(&filled).expect("filled XML must parse");
    let transforms = document
        .descendants()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "Transforms")))
        .expect("Transforms element");
    assert_eq!(transforms.lookup_namespace_uri(Some("t")), Some(XMLDSIG_NS));
    assert_reference_digests_verify(&filled);
}

#[test]
fn computed_digest_matches_materialized_c14n_digest() {
    // C14N 1.0 inherits xml:id onto a subtree apex while Exclusive C14N does
    // not, so this template detects divergence between compute and fill
    // preparation.
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"))
            .replacen(&generated_transforms(), "", 1);
    let xml = append_signature_to_root(
        "<root xml:id=\"ancestor\"><payload ID=\"payload\">one</payload></root>",
        &template,
    )
    .expect("append signature");

    let computed = compute_reference_digest_values(&xml).expect("compute digest");
    let filled = fill_reference_digest_values(&xml).expect("fill digest");
    let document = roxmltree::Document::parse(&filled).expect("filled XML must parse");
    let written = document
        .descendants()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "DigestValue")))
        .and_then(xml_sec::Node::text)
        .expect("filled DigestValue text");

    assert_eq!(computed.len(), 1);
    assert_eq!(computed[0].digest_value, written);
    assert_reference_digests_verify(&filled);
}

#[test]
fn implicit_generated_canonicalization_leaves_the_node_set_to_c14n_1_0() {
    // A signing policy that leaves the conversion implicit writes no
    // Transform into a Reference whose chain ends in a node set, as
    // libxmlsec1 signs a template, and digests the node set with Canonical
    // XML 1.0 (XMLDSig 1.1 section 4.4.3.2). C14N 1.0 inherits xml:id onto
    // the subtree apex where Exclusive C14N does not, so an exclusive digest
    // would not verify.
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"))
            .replacen(&generated_transforms(), "", 1);
    let xml = append_signature_to_root(
        "<root xml:id=\"ancestor\"><payload ID=\"payload\">one</payload></root>",
        &template,
    )
    .expect("append signature");
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let public_key = "tests/fixtures/keys/rsa/rsa-2048-pubkey.pem";
    let generated = format!("Transform Algorithm=\"{EXCLUSIVE_C14N_URI}\"");

    let mut policy = SigningPolicy::default();
    policy.transforms.generated_canonicalization = GeneratedCanonicalization::Implicit;
    let implicit = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(&xml)
        .expect("an implicit conversion signs")
        .output;
    assert!(!implicit.contains(&generated), "no Transform was written");
    assert_signed_template_verifies(&implicit, public_key);

    let explicit = SignContext::new(&private_key)
        .sign_template(&xml)
        .expect("the default policy signs")
        .output;
    assert!(
        explicit.contains(&generated),
        "the default writes Exclusive C14N"
    );
    assert_signed_template_verifies(&explicit, public_key);
}

#[test]
fn public_digest_helpers_target_the_last_signature() {
    // These public helpers predate indexed signing and intentionally operate on
    // the last template, matching append-then-fill callers with existing signatures.
    let first = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#first")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let second = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#second")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let with_first = append_signature_to_root(
        "<root><payload ID=\"first\">one</payload><payload ID=\"second\">two</payload></root>",
        &first,
    )
    .expect("first signature template must append");
    let xml = append_signature_to_root(&with_first, &second)
        .expect("second signature template must append");

    let digests = compute_reference_digest_values(&xml).expect("last digest must compute");
    let filled = fill_reference_digest_values(&xml).expect("last digest must fill");
    let document = roxmltree::Document::parse(&filled).expect("filled XML must parse");
    let signatures = document
        .descendants()
        .filter(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 2);
    assert_eq!(digests.len(), 1);
    assert_eq!(digests[0].uri, "#second");
    assert_eq!(
        signatures[0]
            .descendants()
            .find(|node| {
                node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue"))
            })
            .and_then(xml_sec::Node::text),
        None
    );
    assert_eq!(
        signatures[1]
            .descendants()
            .find(|node| {
                node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue"))
            })
            .and_then(xml_sec::Node::text),
        Some(digests[0].digest_value.as_str())
    );
}

#[test]
fn sign_context_targets_the_last_signature_template_by_default() {
    // Core callers commonly append a new template to a document that already
    // contains signatures. The default must sign that newly appended template.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let first = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#first")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let second = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#second")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let with_first = append_signature_to_root(
        "<root><payload ID=\"first\">one</payload><payload ID=\"second\">two</payload></root>",
        &first,
    )
    .expect("first signature template must append");
    let xml = append_signature_to_root(&with_first, &second)
        .expect("second signature template must append");

    let signed = SignContext::new(&private_key)
        .sign_template(&xml)
        .expect("last signature template must sign")
        .output;
    let document = roxmltree::Document::parse(&signed).expect("signed XML must parse");
    let values = document
        .descendants()
        .filter(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureValue")))
        .map(|node| node.text().unwrap_or_default().trim().to_owned())
        .collect::<Vec<_>>();

    assert_eq!(values[0], "");
    assert_ne!(values[1], "");
}

#[test]
fn computes_enveloped_signature_digest_for_whole_document() {
    // URI="" signs the full document; the enveloped transform must exclude the
    // generated Signature subtree before digesting, matching verification.
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha512)
            .uri("")
            .transform(Transform::Enveloped)
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let xml = append_signature_to_root("<root><payload>hello</payload></root>", &template)
        .expect("append signature");

    let filled = fill_reference_digest_values(&xml).expect("fill digest values");
    assert_reference_digests_verify(&filled);
}

#[test]
fn signing_policy_rejects_disallowed_reference_transform() {
    // A signing policy is an execution boundary, not advisory metadata: every
    // template transform must be accepted before any digest work runs.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    let xml =
        append_signature_to_root("<root><payload/></root>", &template).expect("append signature");
    let policy = SigningPolicy {
        transforms: xml_sec::policy::TransformPolicy {
            allowed_algorithms: Some(BTreeSet::from([exclusive_c14n().uri().to_owned()])),
            ..xml_sec::policy::TransformPolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(policy)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::Algorithm { .. }
        ))
    ));
}

#[test]
fn signing_policy_bounds_document_bytes_before_parsing() {
    // Signing must reject a large low-node document at the same policy
    // boundary as verification rather than parsing it before work limits run.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let xml = format!("<root>{}</root>", "x".repeat(1_024));
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: xml.len() - 1,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(policy)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "XML document",
                maximum,
                actual,
            }
        )) if maximum == xml.len() - 1 && actual == xml.len()
    ));
}

#[test]
fn signing_policy_charges_the_supplied_key_candidate_before_inspection() {
    // A caller-supplied key is still one inspected candidate. A deny-all
    // candidate policy must reject both public signing entry points before
    // either key metadata or the signing primitive is touched.
    struct CountingSigningKey {
        metadata_calls: Arc<AtomicUsize>,
        sign_calls: Arc<AtomicUsize>,
    }

    impl SigningKey for CountingSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            self.sign_calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![1_u8; 256])
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            self.metadata_calls.fetch_add(1, Ordering::Relaxed);
            Ok(SigningPublicKeyInfo::Rsa {
                spki_der: Vec::new(),
                modulus: vec![0x80_u8; 256],
                exponent: vec![1, 0, 1],
            })
        }
    }

    let metadata_calls = Arc::new(AtomicUsize::new(0));
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let key = CountingSigningKey {
        metadata_calls: Arc::clone(&metadata_calls),
        sign_calls: Arc::clone(&sign_calls),
    };
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let template = builder.build_template().expect("valid signature template");
    let templated = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature template");
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_key_candidates: 0,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    for result in [
        validate_signing_key(&key, SignatureAlgorithm::RsaSha256, &policy),
        SignContext::new(&key)
            .policy(policy.clone())
            .sign_template(&templated)
            .map(|_| ()),
        SignContext::new(&key)
            .policy(policy)
            .sign_with_builder(
                "<root><payload ID=\"payload\">hello</payload></root>",
                &builder,
            )
            .map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(SigningError::Policy(
                xml_sec::policy::PolicyViolation::ResourceLimit {
                    resource: "key candidates",
                    maximum: 0,
                    actual: 1,
                }
            ))
        ));
    }
    assert_eq!(metadata_calls.load(Ordering::Relaxed), 0);
    assert_eq!(sign_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn signing_preflights_signature_placeholder_before_allocating_it() {
    // Untrusted custom-key metadata can imply an arbitrarily wide ECDSA
    // SignatureValue. The document policy must reject its projected Base64
    // replacement directly, before allocating the placeholder or signing.
    struct OversizedEcSigningKey {
        sign_calls: Arc<AtomicUsize>,
    }

    impl SigningKey for OversizedEcSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            self.sign_calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![1_u8; 4_096])
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(SigningPublicKeyInfo::Ec {
                spki_der: Vec::new(),
                curve_oid: "1.2.840.10045.3.1.7",
                public_key: [vec![0x04], vec![1_u8; 4_096]].concat(),
            })
        }
    }

    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::EcdsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template");
    let templated = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature template");
    let maximum = templated.len() + 256;
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: maximum,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let sign_calls = Arc::new(AtomicUsize::new(0));
    let key = OversizedEcSigningKey {
        sign_calls: Arc::clone(&sign_calls),
    };

    let error = SignContext::new(&key)
        .policy(policy)
        .sign_template(&templated)
        .expect_err("projected SignatureValue must exceed the document policy");
    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML document",
            maximum: observed_maximum,
            actual,
        }) if observed_maximum == maximum && actual > observed_maximum
    ));
    assert_eq!(sign_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn signing_policy_rechecks_document_bytes_after_mutation() {
    // Filling DigestValue and SignatureValue grows the caller's document, so
    // the same byte ceiling must cover intermediate and returned XML.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#payload")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let xml = append_signature_to_root("<root><payload ID=\"payload\"/></root>", &template)
        .expect("append signature");
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: xml.len(),
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(policy)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "XML document",
                maximum,
                actual,
            }
        )) if maximum == xml.len() && actual > maximum
    ));
}

#[test]
fn sign_with_builder_preflights_exact_signature_value_growth() {
    // The key-aware builder path knows the exact RSA output width. It must
    // reject a final-document ceiling before dispatching the signing primitive.
    struct CountingSigningKey {
        calls: Arc<AtomicUsize>,
    }

    impl SigningKey for CountingSigningKey {
        fn sign(
            &self,
            _algorithm: SignatureAlgorithm,
            _canonical_signed_info: &[u8],
        ) -> Result<Vec<u8>, SigningKeyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![1_u8; 256])
        }

        fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
            Ok(SigningPublicKeyInfo::Rsa {
                spki_der: Vec::new(),
                modulus: vec![0x80_u8; 256],
                exponent: vec![1, 0, 1],
            })
        }
    }

    let xml = "<root><payload ID=\"payload\">hello</payload></root>";
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let baseline_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let final_len = SignContext::new(&baseline_key)
        .sign_with_builder(xml, &builder)
        .expect("baseline signing must succeed")
        .output
        .len();
    let calls = Arc::new(AtomicUsize::new(0));
    let key = CountingSigningKey {
        calls: Arc::clone(&calls),
    };
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: final_len - 1,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&key)
        .policy(policy)
        .sign_with_builder(xml, &builder)
        .expect_err("final SignatureValue growth must be rejected during preflight");
    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML document",
            maximum,
            actual,
        }) if maximum == final_len - 1 && actual == final_len
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    let allowed_calls = Arc::new(AtomicUsize::new(0));
    let allowed_key = CountingSigningKey {
        calls: Arc::clone(&allowed_calls),
    };
    let exact_policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: final_len,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let signed = SignContext::new(&allowed_key)
        .policy(exact_policy)
        .sign_with_builder(xml, &builder)
        .expect("an exact final-document ceiling must remain usable")
        .output;
    assert_eq!(signed.len(), final_len);
    assert_eq!(allowed_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn sign_with_builder_shares_canonicalization_budget_with_signing() {
    // The builder canonicalizes the digest-filled SignedInfo before appending
    // its template. That preflight and the real signing pass are one operation
    // and must consume one cumulative canonicalization budget.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::Base64Decode),
        );
    let xml = "<root><payload ID=\"payload\">YQ==</payload></root>";
    let template = builder.build_template().expect("valid signature template");
    let templated = append_signature_to_root(xml, &template).expect("append signature template");
    let digest_filled = fill_reference_digest_values(&templated)
        .expect("base64 reference digest must be materialized");
    let document = roxmltree::Document::parse(&digest_filled).expect("filled template must parse");
    let signed_info = document
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignedInfo")))
        .expect("filled template contains SignedInfo");
    let signed_info_subtree: HashSet<_> =
        signed_info.descendants().map(xml_sec::Node::id).collect();
    let mut canonical_signed_info = Vec::new();
    canonicalize(
        &document,
        Some(&|node| signed_info_subtree.contains(&node.id())),
        &exclusive_c14n(),
        &mut canonical_signed_info,
    )
    .expect("filled SignedInfo must canonicalize");
    let individual_pass_limit = canonical_signed_info.len();
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_canonicalized_bytes: individual_pass_limit,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    builder
        .build_template_with_policy(&policy)
        .expect("builder preflight must fit the individual pass limit");
    SignContext::new(&private_key)
        .policy(policy.clone())
        .sign_template(&templated)
        .expect("standalone signing must fit the individual pass limit");

    let error = SignContext::new(&private_key)
        .policy(policy)
        .sign_with_builder(xml, &builder)
        .expect_err("builder preflight and signing must exceed one-pass capacity");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "canonicalized bytes",
            maximum,
            actual,
        }) if maximum == individual_pass_limit && actual > maximum
    ));
}

#[test]
fn sign_with_builder_shares_xpath_parse_budget_with_signing() {
    // Builder validation and the signing parses are one public operation. A
    // caller must not receive a fresh XPath expression allowance between them.
    // Standalone signing parses the expression three times (discovery,
    // dependency analysis, final SignedInfo); builder validation adds a fourth.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::XPath(XPathExpression::new("true()"))),
        );
    let xml = "<root><payload ID=\"payload\">content</payload></root>";
    let mut policy = SigningPolicy::default();
    policy.resources.max_xpath_expressions = 3;

    builder
        .build_template_with_policy(&policy)
        .expect("builder validation must fit the individual expression limit");
    let template = builder.build_template().expect("valid signature template");
    let templated = append_signature_to_root(xml, &template).expect("append signature template");
    SignContext::new(&private_key)
        .policy(policy.clone())
        .sign_template(&templated)
        .expect("standalone signing must fit the individual expression limit");

    let error = SignContext::new(&private_key)
        .policy(policy)
        .sign_with_builder(xml, &builder)
        .expect_err("builder validation and signing must share the expression limit");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XPath expressions",
            maximum: 3,
            actual,
        }) if actual > 3
    ));
}

#[test]
fn signing_policy_bounds_key_info_writer_bytes_before_parsing() {
    // Writer output is untrusted XML input. Its byte ceiling must win before
    // parsing, even when an oversized fragment is also malformed at its tail.
    struct OversizedWriter(String);

    impl KeyInfoWriter for OversizedWriter {
        fn write_key_info(
            &self,
            _signing_key: &dyn SigningKey,
        ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
            Ok(self.0.clone())
        }
    }

    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(""))
        .build_template()
        .expect("valid signature template");
    let xml = append_signature_to_root("<root/>", &template).expect("append signature");
    let maximum = xml.len() + 64;
    let writer = OversizedWriter(format!("<KeyName>{}", "x".repeat(maximum)));
    let writer_len = writer.0.len();
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: maximum,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(policy)
            .key_info_writer(&writer)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "XML document",
                maximum: observed_maximum,
                actual,
            }
        )) if observed_maximum == maximum && actual == writer_len
    ));
}

#[test]
fn signing_policy_bounds_merged_key_info_before_reparsing() {
    // The template and writer fragment can each fit independently while their
    // merged document exceeds the byte ceiling. Byte policy must reject that
    // composition before the mutation helper reparses its additional nodes.
    struct KeyNameWriter(String);

    impl KeyInfoWriter for KeyNameWriter {
        fn write_key_info(
            &self,
            _signing_key: &dyn SigningKey,
        ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
            Ok(self.0.clone())
        }
    }

    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(""))
        .build_template()
        .expect("valid signature template");
    let xml = append_signature_to_root("<root/>", &template).expect("append signature");
    let writer = KeyNameWriter(
        r#"<KeyName xmlns="http://www.w3.org/2000/09/xmldsig#">recipient</KeyName>"#.into(),
    );
    let maximum = xml.len() + 1;
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_document_bytes: maximum,
            max_xml_nodes: roxmltree::Document::parse(&xml)
                .expect("template must parse")
                .descendants()
                .count(),
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(policy)
            .key_info_writer(&writer)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "XML document",
                maximum: observed_maximum,
                actual,
            }
        )) if observed_maximum == maximum && actual > maximum
    ));
}

#[test]
fn signing_policy_bounds_key_info_nodes_and_preserves_owned_input() {
    struct NodeWriter;

    impl KeyInfoWriter for NodeWriter {
        fn write_key_info(
            &self,
            _signing_key: &dyn SigningKey,
        ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
            Ok(r#"<KeyName xmlns="http://www.w3.org/2000/09/xmldsig#">recipient</KeyName>"#.into())
        }
    }

    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(""))
        .build_template()
        .expect("valid signature template");
    let xml = append_signature_to_root("<root/>", &template).expect("append signature");
    let mut document = XmlDocument::parse(xml.clone()).expect("owned template must parse");
    let input_nodes = document.with_view(view_node_count);
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_nodes: input_nodes,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&private_key)
        .policy(policy)
        .key_info_writer(&NodeWriter)
        .sign_document(&mut document)
        .expect_err("KeyInfo writer output must obey the active node ceiling");

    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "XML nodes",
            maximum,
            ..
        }) if maximum == input_nodes
    ));
    assert_eq!(document.as_xml(), xml);
    assert_eq!(document.generation(), 0);
}

#[test]
fn signing_policy_shares_canonicalization_budget_with_signed_info() {
    // Reference transforms and SignedInfo consume one operation-wide C14N
    // allowance, preventing a template from multiplying the configured cap.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#payload")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">x</payload></root>",
        &template,
    )
    .expect("append signature");
    let constrained = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            // The reference serializes below this bound; SignedInfo pushes the
            // operation-wide total over it.
            max_canonicalized_bytes: 64,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    assert!(matches!(
        SignContext::new(&private_key)
            .policy(constrained)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "canonicalized bytes",
                maximum: 64,
                ..
            }
        ))
    ));

    let sufficient = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_canonicalized_bytes: 4_096,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    SignContext::new(&private_key)
        .policy(sufficient)
        .sign_template(&xml)
        .expect("the same reference must sign when the combined budget fits");
}

#[test]
fn a_handed_over_parsed_template_signs_like_its_text() {
    // A caller that parsed the template to read its metadata signs that same
    // document: the output and the operation's policy refusals match signing
    // the text, which would parse it a second time.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">x</payload></root>",
        &template,
    )
    .expect("append signature");
    let policy = SigningPolicy::default();
    let from_text = SignContext::new(&private_key)
        .sign_template(&xml)
        .expect("template must sign");
    let document = XmlDocument::parse_with_policy_and_backend(
        xml.as_str(),
        &policy,
        xml_sec::XmlBackend::default(),
    )
    .expect("template must parse under the signing policy");
    let from_document = SignContext::new(&private_key)
        .sign_template_document(document)
        .expect("parsed template must sign");
    assert_eq!(from_document, from_text);

    let constrained = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_canonicalized_bytes: 64,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let document = XmlDocument::parse_with_policy_and_backend(
        xml.as_str(),
        &constrained,
        xml_sec::XmlBackend::default(),
    )
    .expect("template must parse under the constrained policy");
    assert!(matches!(
        SignContext::new(&private_key)
            .policy(constrained)
            .sign_template_document(document),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "canonicalized bytes",
                maximum: 64,
                ..
            }
        ))
    ));
}

#[test]
fn a_handed_over_signed_input_charges_its_parse_to_verification() {
    // A caller that parses the input to select keys hands that parse to the
    // verification, which must stay within one cumulative parser allowance,
    // exactly like verifying the text.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    // Canonical octets fed to a second canonicalization are parsed back, so
    // verification itself spends parser work on this Reference.
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n()))
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let signed = SignContext::new(&private_key)
        .sign_with_builder("<root><payload ID=\"payload\">x</payload></root>", &builder)
        .expect("signing")
        .output;
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: rsa_spki(&private_key),
        certificate_der: None,
        name: None,
    };
    let limited = |limit: usize| {
        let mut policy = VerificationPolicy::default();
        policy.resources.max_xml_parse_work_bytes = limit;
        policy
    };
    let parses = |limit: usize| {
        XmlDocument::parse_with_policy_and_backend(
            signed.as_str(),
            &limited(limit),
            xml_sec::XmlBackend::default(),
        )
        .is_ok()
    };
    let verifies_text = |limit: usize| {
        VerifyContext::new()
            .key(&key)
            .policy(limited(limit))
            .verify(&signed)
            .is_ok_and(|result| result.status == DsigStatus::Valid)
    };
    let smallest = |accepts: &dyn Fn(usize) -> bool| {
        let (mut refused, mut accepted) = (0, 64 * signed.len());
        assert!(accepts(accepted));
        while accepted - refused > 1 {
            let middle = refused + (accepted - refused) / 2;
            if accepts(middle) {
                accepted = middle;
            } else {
                refused = middle;
            }
        }
        accepted
    };
    let parse_only = smallest(&parses);
    let whole = smallest(&verifies_text);
    assert!(
        whole > parse_only,
        "verification must itself spend parser work: {whole} <= {parse_only}"
    );
    for (limit, expected) in [(whole - 1, false), (whole, true)] {
        let policy = limited(limit);
        let document = XmlDocument::parse_with_policy_and_backend(
            signed.as_str(),
            &policy,
            xml_sec::XmlBackend::default(),
        )
        .expect("the input alone fits either allowance");
        let outcome = VerifyContext::new()
            .key(&key)
            .policy(policy)
            .verify_parsed(&document);
        assert_eq!(
            outcome
                .as_ref()
                .is_ok_and(|result| result.status == DsigStatus::Valid),
            expected,
            "limit {limit}: {outcome:?}"
        );
    }
    // Decoding encoded input is a charged pass of the same allowance, so a
    // document parsed from bytes hands that pass over too.
    let verifies_decoded = |limit: usize| {
        let policy = limited(limit);
        XmlDocument::parse_bytes_with_policy(signed.as_bytes(), &policy).is_ok_and(|document| {
            VerifyContext::new()
                .key(&key)
                .policy(policy)
                .verify_parsed(&document)
                .is_ok_and(|result| result.status == DsigStatus::Valid)
        })
    };
    assert_eq!(smallest(&verifies_decoded), whole + signed.len());
}

/// Shrink the `padding` element of a parsed input through a public mutation.
fn parse_and_drop_padding(xml: &str, policy: &impl xml_sec::XmlDocumentPolicy) -> XmlDocument {
    let mut document = XmlDocument::parse_with_policy(xml, policy).expect("input must parse");
    let padding = document.with_view(|view| view.node_for_id("padding", &[]).expect("padding"));
    document
        .replace_element(padding, "<padding/>")
        .expect("shrinking mutation");
    document
}

#[test]
fn a_mutated_document_hands_over_the_parses_of_its_earlier_generations() {
    // Shrinking a document must not drop the work already spent on it: the
    // allowance below admits the mutated text on its own, but not that text
    // on top of the original parse.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let padded = format!(
        "<root><padding ID=\"padding\">{}</padding><payload ID=\"payload\">x</payload></root>",
        "x".repeat(16 * 1024)
    );
    let allowance = padded.len() * 8;
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let signed = SignContext::new(&private_key)
        .sign_with_builder(&padded, &builder)
        .expect("signing")
        .output;
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: rsa_spki(&private_key),
        certificate_der: None,
        name: None,
    };
    let verification = |limit: usize| {
        let mut policy = VerificationPolicy::default();
        policy.resources.max_xml_parse_work_bytes = limit;
        policy
    };
    let exact = {
        let (mut refused, mut accepted) = (0, allowance);
        while accepted - refused > 1 {
            let middle = refused + (accepted - refused) / 2;
            let policy = verification(middle);
            if XmlDocument::parse_with_policy(signed.as_str(), &policy).is_ok() {
                accepted = middle;
            } else {
                refused = middle;
            }
        }
        accepted
    };
    let policy = verification(exact);
    let document = parse_and_drop_padding(&signed, &policy);
    assert!(
        VerifyContext::new()
            .key(&key)
            .policy(verification(exact))
            .verify(document.as_xml())
            .is_ok_and(|result| result.status == DsigStatus::Valid),
        "the mutated text alone fits the allowance"
    );
    assert!(
        VerifyContext::new()
            .key(&key)
            .policy(policy)
            .verify_parsed(&document)
            .is_err(),
        "the original parse already spent this allowance"
    );

    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let xml = append_signature_to_root(&padded, &template).expect("append signature");
    let signing = |limit: usize| SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_parse_work_bytes: limit,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let exact = {
        let (mut refused, mut accepted) = (0, allowance);
        while accepted - refused > 1 {
            let middle = refused + (accepted - refused) / 2;
            if XmlDocument::parse_with_policy(xml.as_str(), &signing(middle)).is_ok() {
                accepted = middle;
            } else {
                refused = middle;
            }
        }
        accepted
    };
    let document = parse_and_drop_padding(&xml, &signing(exact));
    assert!(
        SignContext::new(&private_key)
            .policy(signing(exact))
            .sign_template(document.as_xml())
            .is_ok(),
        "the mutated text alone fits the allowance"
    );
    assert!(
        SignContext::new(&private_key)
            .policy(signing(exact))
            .sign_template_document(document)
            .is_err(),
        "the original parse already spent this allowance"
    );
}

#[test]
fn a_handed_over_template_charges_its_parse_to_the_operation() {
    // Parser work is cumulative across the whole signing operation: handing
    // over the parsed template must not give the signing passes a fresh
    // allowance, so both entry points pass and fail at the same limit.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    // Canonical octets fed to a second canonicalization are parsed back into
    // a node set, so signing itself spends parser work on this Reference.
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#payload")
            .transform(Transform::C14n(exclusive_c14n()))
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">x</payload></root>",
        &template,
    )
    .expect("append signature");
    let limited = |limit: usize| SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_parse_work_bytes: limit,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };
    let parses = |limit: usize| {
        XmlDocument::parse_with_policy_and_backend(
            xml.as_str(),
            &limited(limit),
            xml_sec::XmlBackend::default(),
        )
        .is_ok()
    };
    let signs_text = |limit: usize| {
        SignContext::new(&private_key)
            .policy(limited(limit))
            .sign_template(&xml)
            .is_ok()
    };
    // The smallest allowance that passes `accepts`.
    let smallest = |accepts: &dyn Fn(usize) -> bool| {
        let (mut refused, mut accepted) = (0, 64 * xml.len());
        assert!(accepts(accepted));
        while accepted - refused > 1 {
            let middle = refused + (accepted - refused) / 2;
            if accepts(middle) {
                accepted = middle;
            } else {
                refused = middle;
            }
        }
        accepted
    };
    let parse_only = smallest(&parses);
    let whole = smallest(&signs_text);
    assert!(
        whole > parse_only,
        "signing must itself spend parser work: {whole} <= {parse_only}"
    );
    // Between the two, the template parses but the operation exceeds its
    // allowance, whichever entry point runs it.
    for (limit, expected) in [(whole - 1, false), (whole, true)] {
        let policy = limited(limit);
        let document = XmlDocument::parse_with_policy_and_backend(
            xml.as_str(),
            &policy,
            xml_sec::XmlBackend::default(),
        )
        .expect("the template alone fits either allowance");
        let outcome = SignContext::new(&private_key)
            .policy(policy)
            .sign_template_document(document);
        assert_eq!(outcome.is_ok(), expected, "limit {limit}: {outcome:?}");
    }
}

#[test]
fn signing_policy_applies_xml_base_budget_to_signed_info_c14n() {
    // SignedInfo canonicalization is part of the same operation as Reference
    // transforms and must not replace the compiled XML Base policy with hard
    // defaults when inherited context is reconstructed.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"));
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">x</payload></root>",
        &template,
    )
    .expect("append signature")
    .replacen(
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2006/12/xml-c14n11",
        1,
    )
    .replace(
        "<Signature xmlns=",
        "<outer xml:base=\"one/\"><inner xml:base=\"two/\"><Signature xmlns=",
    )
    .replace("</Signature>", "</Signature></inner></outer>");
    let policy = SigningPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_xml_base_components: 1,
            ..xml_sec::policy::ResourcePolicy::default()
        },
        ..SigningPolicy::default()
    };

    let result = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(&xml);
    assert!(
        matches!(
            result,
            Err(SigningError::Policy(
                xml_sec::policy::PolicyViolation::ResourceLimit {
                    resource: "XML Base components",
                    maximum: 1,
                    actual: 2,
                }
            ))
        ),
        "unexpected signing result: {result:?}"
    );
}

#[test]
fn signing_policy_covers_implicit_and_signed_info_canonicalization() {
    // The transform allowlist covers algorithms executed implicitly by the
    // pipeline, not only explicit Reference/Transforms children.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    // A Reference without Transforms, signed with the implicit conversion,
    // so Canonical XML 1.0 runs although no element names it.
    let template =
        template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("#payload"))
            .replacen(&generated_transforms(), "", 1);
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">x</payload></root>",
        &template,
    )
    .expect("append signature");

    let implicit_disallowed = SigningPolicy {
        transforms: xml_sec::policy::TransformPolicy {
            allowed_algorithms: Some(BTreeSet::from([exclusive_c14n().uri().to_owned()])),
            generated_canonicalization: GeneratedCanonicalization::Implicit,
            ..xml_sec::policy::TransformPolicy::default()
        },
        ..SigningPolicy::default()
    };
    assert!(matches!(
        SignContext::new(&private_key)
            .policy(implicit_disallowed)
            .sign_template(&xml),
        Err(SigningError::Policy(
            xml_sec::policy::PolicyViolation::Algorithm { .. }
        ))
    ));

    let signed_info_disallowed = SigningPolicy {
        transforms: xml_sec::policy::TransformPolicy {
            allowed_algorithms: Some(BTreeSet::from([DEFAULT_IMPLICIT_C14N_URI.to_owned()])),
            ..xml_sec::policy::TransformPolicy::default()
        },
        ..SigningPolicy::default()
    };
    assert!(matches!(
        SignContext::new(&private_key)
            .policy(signed_info_disallowed)
            .sign_template(&xml),
        Err(SigningError::Policy(xml_sec::policy::PolicyViolation::Algorithm {
            operation: "SignedInfo canonicalization",
            algorithm,
        })) if algorithm == exclusive_c14n().uri()
    ));
}

#[test]
fn signing_internal_dtd_policy_reaches_builder_and_mutation_reparses() {
    // The parser opt-in is operation-wide: source validation, digest mutation,
    // SignedInfo canonicalization, and final mutation must agree on DTD policy.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let xml = "<!DOCTYPE root [<!ENTITY value 'signed'>]><root><payload ID=\"payload\">&value;</payload></root>";

    assert!(matches!(
        SignContext::new(&private_key).sign_with_builder(xml, &builder),
        Err(SigningError::XmlMutation(
            xml_sec::xmldsig::mutation::XmlMutationError::XmlParse(
                xml_sec::ParseError::DtdDetected
            )
        ))
    ));

    let mut policy = SigningPolicy::default();
    policy.xml.allow_internal_dtd = true;
    let signed = SignContext::new(&private_key)
        .policy(policy)
        .sign_with_builder(xml, &builder)
        .expect("internal-DTD opt-in must reach every signing parse and reparse")
        .output;
    assert!(!signed.contains("<DigestValue></DigestValue>"));
    assert!(!signed.contains("<SignatureValue></SignatureValue>"));
}

#[test]
fn fills_only_signed_info_reference_digest_values() {
    // Manifests can contain their own DigestValue elements inside the same
    // Signature. Signing the outer SignedInfo must not treat those as template
    // reference slots or overwrite their existing values.
    let template = template_with_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("#payload")
            .transform(Transform::C14n(exclusive_c14n())),
    );
    let template = template.replace(
        "</Signature>",
        "<Object><Manifest><Reference URI=\"#manifest-payload\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue>keep-manifest-digest</DigestValue></Reference></Manifest></Object></Signature>",
    );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload><manifest-payload ID=\"manifest-payload\">manifest</manifest-payload></root>",
        &template,
    )
    .expect("append signature");

    let filled = fill_reference_digest_values(&xml).expect("fill only SignedInfo digest values");

    assert!(filled.contains("<DigestValue>keep-manifest-digest</DigestValue>"));
    assert_reference_digests_verify(&filled);
}

fn manifest_signing_template() -> &'static str {
    r##"<root><payload Id="payload">manifest payload</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#payload"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>stale</ds:DigestValue></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
}

#[test]
fn sign_context_processes_manifests_before_signed_info() {
    // SignedInfo references the Manifest itself, so filling Manifest values
    // after SignedInfo would leave an internally stale but well-formed signature.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let spki_der = rsa_spki(&private_key);
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: spki_der,
        certificate_der: None,
        name: None,
    };
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };

    let signed = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(manifest_signing_template())
        .expect("Manifest-aware signing must succeed");
    let verified = VerifyContext::new()
        .key(&verification_key)
        .process_manifests(true)
        .verify(&signed.output)
        .expect("signed Manifest must verify");

    assert_eq!(verified.status, DsigStatus::Valid);
    assert_eq!(verified.manifest_references.len(), 1);
    assert!(matches!(
        verified.manifest_references[0].status,
        DsigStatus::Valid
    ));
    assert!(!signed.output.contains(">stale</ds:DigestValue>"));
    // Both operations report the Manifest processing they applied and the
    // Manifest reference their policy admitted, in the same order.
    assert!(
        signed
            .policy
            .decisions
            .contains(&PolicyDecision::Manifests(ManifestProcessing::Process))
    );
    assert!(signed.policy.decisions.contains(&PolicyDecision::Uri {
        role: UriRole::ManifestReference,
        class: xml_sec::xmldsig::UriClass::SameDocument,
    }));
    assert_eq!(verified.policy.decisions, signed.policy.decisions);
}

#[test]
fn an_unrecognized_transform_does_not_carry_document_text_into_the_audit() {
    // The Algorithm of a transform this build does not know is document text;
    // the audit names the refusal without copying that text into the log.
    const SECRET: &str = "urn:x:account-4111111111111111";
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: rsa_spki(&private_key),
        certificate_der: None,
        name: None,
    };
    // The default signing policy leaves the Manifest as application data, so
    // its unknown transform is signed rather than executed.
    let template = manifest_signing_template()
        .replace(
            r##"<ds:Reference URI="#payload">"##,
            &format!(
                r##"<ds:Reference URI="#payload"><ds:Transforms><ds:Transform Algorithm="{SECRET}"/></ds:Transforms>"##
            ),
        )
        .replace(">stale<", ">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=<");
    let tampered = SignContext::new(&private_key)
        .sign_template(&template)
        .expect("signing must leave the Manifest untouched")
        .output;
    let verified = VerifyContext::new()
        .key(&verification_key)
        .process_manifests(true)
        .allowed_transforms([EXCLUSIVE_C14N_URI, DEFAULT_IMPLICIT_C14N_URI])
        .verify(&tampered)
        .expect("a refused Manifest Reference is that Reference's own result");
    assert!(
        verified.policy.decisions.iter().any(|decision| matches!(
            decision,
            PolicyDecision::Rejected(xml_sec::policy::PolicyViolation::Algorithm { algorithm, .. })
                if algorithm == xml_sec::policy::UNRECOGNIZED_ALGORITHM
        )),
        "{:?}",
        verified.policy.decisions
    );
    assert!(
        !format!("{:?}", verified.policy).contains(SECRET),
        "{:?}",
        verified.policy
    );
}

#[test]
fn verification_audits_a_manifest_reference_its_policy_refuses() {
    // A Manifest Reference refused by the transform allowlist fails alone while
    // the signature stays valid; the audit must record that refusal rather
    // than drop it, so the log shows what the operation did not authenticate.
    const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: rsa_spki(&private_key),
        certificate_der: None,
        name: None,
    };
    let template = manifest_signing_template().replace(
        r##"<ds:Reference URI="#payload">"##,
        &format!(
            r##"<ds:Reference URI="#payload"><ds:Transforms><ds:Transform Algorithm="{XPATH}"><ds:XPath>true()</ds:XPath></ds:Transform></ds:Transforms>"##
        ),
    );
    let signed = SignContext::new(&private_key)
        .policy(SigningPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..SigningPolicy::default()
        })
        .sign_template(&template)
        .expect("Manifest-aware signing must succeed")
        .output;
    let verified = VerifyContext::new()
        .key(&verification_key)
        .process_manifests(true)
        // Signing materializes Exclusive C14N where a generated chain ends as
        // a node set.
        .allowed_transforms([EXCLUSIVE_C14N_URI, DEFAULT_IMPLICIT_C14N_URI])
        .verify(&signed)
        .expect("a refused Manifest Reference is that Reference's own result");
    assert_eq!(verified.status, DsigStatus::Valid);
    assert!(matches!(
        verified.manifest_references[0].status,
        DsigStatus::Invalid(xml_sec::xmldsig::FailureReason::ReferencePolicyViolation { .. })
    ));
    assert!(
        verified.policy.decisions.iter().any(|decision| matches!(
            decision,
            PolicyDecision::Rejected(xml_sec::policy::PolicyViolation::Algorithm { algorithm, .. })
                if algorithm == XPATH
        )),
        "{:?}",
        verified.policy.decisions
    );
}

#[test]
fn sign_context_orders_nested_manifest_dependencies() {
    // A Manifest may reference another Manifest. The outer digest must observe
    // the inner Manifest after its DigestValue has been populated.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let spki_der = rsa_spki(&private_key);
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: spki_der,
        certificate_der: None,
        name: None,
    };
    let template = r##"<root><payload Id="payload">nested payload</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#outer"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="outer"><ds:Reference URI="#inner"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest><ds:Manifest Id="inner"><ds:Reference URI="#payload"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##;
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };

    let signed = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(template)
        .expect("nested Manifest dependencies must be signed in dependency order")
        .output;
    let verified = VerifyContext::new()
        .key(&verification_key)
        .process_manifests(true)
        .verify(&signed)
        .expect("nested Manifest signature must verify");

    assert_eq!(verified.status, DsigStatus::Valid);
    assert_eq!(verified.manifest_references.len(), 2);
    assert!(
        verified
            .manifest_references
            .iter()
            .all(|reference| reference.status == DsigStatus::Valid)
    );

    let tampered = signed.replace("nested payload", "tampered payload");
    let tampered_result = VerifyContext::new()
        .key(&verification_key)
        .process_manifests(true)
        .verify(&tampered)
        .expect("nested Manifest payload mutation must produce verification results");
    assert_eq!(tampered_result.status, DsigStatus::Valid);
    let payload_reference = tampered_result
        .manifest_references
        .iter()
        .find(|reference| reference.uri == "#payload")
        .expect("the inner Manifest reference to #payload must be reported");
    assert!(matches!(payload_reference.status, DsigStatus::Invalid(_)));
    let inner_reference = tampered_result
        .manifest_references
        .iter()
        .find(|reference| reference.uri == "#inner")
        .expect("the outer Manifest reference to #inner must be reported");
    assert_eq!(inner_reference.status, DsigStatus::Valid);
}

#[test]
fn manifest_signing_allows_xpath_excluded_self_digest() {
    // A Manifest may reference itself when its XPath input excludes the mutable
    // DigestValue subtree; no digest dependency exists in the effective node-set.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    let spki_der = rsa_spki(&private_key);
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: spki_der,
        certificate_der: None,
        name: None,
    };
    let transforms = [
        r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(ancestor-or-self::ds:DigestValue)</ds:XPath></ds:Transform>"#,
        r#"<ds:Transform Algorithm="http://www.w3.org/2002/06/xmldsig-filter2"><xf:XPath xmlns:xf="http://www.w3.org/2002/06/xmldsig-filter2" Filter="subtract">//ds:DigestValue</xf:XPath></ds:Transform>"#,
        concat!(
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(ancestor-or-self::ds:DigestValue)</ds:XPath></ds:Transform>"#,
        ),
        concat!(
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/2002/06/xmldsig-filter2"><xf:XPath xmlns:xf="http://www.w3.org/2002/06/xmldsig-filter2" Filter="subtract">//ds:DigestValue</xf:XPath></ds:Transform>"#,
        ),
    ];
    for transform in transforms {
        let template = format!(
            r##"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#manifest"><ds:Transforms>{transform}</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
        );
        let signed = SignContext::new(&private_key)
            .policy(policy.clone())
            .sign_template(&template)
            .expect("XPath-excluded self DigestValue must not form a dependency cycle")
            .output;
        let verified = VerifyContext::new()
            .key(&verification_key)
            .process_manifests(true)
            .verify(&signed)
            .expect("self-referencing Manifest must verify");

        assert_eq!(verified.status, DsigStatus::Valid);
        assert_eq!(verified.manifest_references.len(), 1);
        assert_eq!(verified.manifest_references[0].status, DsigStatus::Valid);
    }
}

#[test]
fn manifest_signing_rejects_self_dependency_kept_as_text() {
    // Excluding only the DigestValue element does not exclude its text node.
    // Replacing stale simple content therefore changes the effective node-set,
    // so treating this self-reference as independent would emit a stale digest.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    for transforms in [
        r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(self::ds:DigestValue)</ds:XPath></ds:Transform>"#,
        concat!(
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(self::ds:DigestValue)</ds:XPath></ds:Transform>"#,
        ),
    ] {
        let template = format!(
            r##"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#manifest"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>stale</ds:DigestValue></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
        );

        let error = SignContext::new(&private_key)
            .policy(policy.clone())
            .sign_template(&template)
            .expect_err("retained DigestValue text must form a dependency cycle");

        assert!(matches!(
            error,
            SigningError::Digest(SigningDigestError::InvalidStructure(message))
                if message.contains("cycle")
        ));
    }
}

#[test]
fn manifest_signing_rejects_empty_self_dependency_kept_as_future_text() {
    // Filling an empty DigestValue creates character data. XPath that excludes
    // only the element still retains that future text and therefore forms a
    // self-dependency even though no text node exists in the template yet.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    let template = r##"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#manifest"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(self::ds:DigestValue)</ds:XPath></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##;

    let error = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(template)
        .expect_err("future DigestValue text must form a dependency cycle");

    assert!(matches!(
        error,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("cycle")
    ));
}

#[test]
fn manifest_signing_rejects_cross_set_digest_dependency_cycle() {
    // SignedInfo and Manifest digest slots are one mutation graph. Each side
    // authenticating the other has no stable fill order and must fail closed.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    let template = r##"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo Id="signed-info"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#signed-info"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##;

    let error = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(template)
        .expect_err("cross-set digest dependencies must form a cycle");

    assert!(matches!(
        error,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("cycle")
    ));
}

#[test]
fn manifest_signing_rejects_digest_dependency_cycles() {
    // Circular Manifest references have no stable fill order and must fail
    // before the signing template is partially mutated.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = r##"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#outer"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="outer"><ds:Reference URI="#inner"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest><ds:Manifest Id="inner"><ds:Reference URI="#outer"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##;
    let policy = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };

    let error = SignContext::new(&private_key)
        .policy(policy)
        .sign_template(template)
        .expect_err("cyclic Manifest digest dependencies must fail closed");

    assert!(matches!(
        error,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("cycle")
    ));
}

#[test]
fn manifest_signing_rejects_malformed_structure_and_aggregate_overflow() {
    // Ignoring Manifests may leave application-defined content untouched, but
    // processing mode must validate grammar and share one Reference ceiling.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let malformed = manifest_signing_template().replace(
        "<ds:Reference URI=\"#payload\"",
        "<ds:NotReference URI=\"#payload\"",
    );
    let malformed = malformed.replace(
        "</ds:Reference></ds:Manifest>",
        "</ds:NotReference></ds:Manifest>",
    );
    let process = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    let error = SignContext::new(&private_key)
        .policy(process)
        .sign_template(&malformed)
        .expect_err("processed Manifest grammar must be enforced");
    assert!(matches!(
        error,
        SigningError::Digest(SigningDigestError::InvalidStructure(_))
    ));

    let mut bounded = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    bounded.resources.max_references = 1;
    let error = SignContext::new(&private_key)
        .policy(bounded)
        .sign_template(manifest_signing_template())
        .expect_err("SignedInfo and Manifest must share one reference limit");
    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "signature references",
            maximum: 1,
            actual: 2,
        })
    ));

    let malformed_overflow = manifest_signing_template()
        .replace(r##"<ds:Reference URI="#payload">"##, r"<ds:Reference>");
    let mut bounded = SigningPolicy {
        manifest_processing: ManifestProcessing::Process,
        ..SigningPolicy::default()
    };
    bounded.resources.max_references = 1;
    let error = SignContext::new(&private_key)
        .policy(bounded)
        .sign_template(&malformed_overflow)
        .expect_err("exhausted reference capacity must stop before parsing overflow entries");
    assert!(matches!(
        error,
        SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
            resource: "signature references",
            maximum: 1,
            actual: 2,
        })
    ));
}

#[test]
fn ignored_manifests_do_not_disable_signed_info_dependency_checks() {
    // ManifestProcessing::Ignore excludes Manifest references only. SignedInfo
    // still cannot retain SignatureValue because signing mutates it last.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = r#"<root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(ancestor-or-self::ds:DigestValue)</ds:XPath></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest><ds:Reference><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>untouched</ds:DigestValue></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"#;

    let process_error = SignContext::new(&private_key)
        .policy(SigningPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..SigningPolicy::default()
        })
        .sign_template(template)
        .expect_err("processing must parse the malformed Manifest reference");
    assert!(matches!(
        process_error,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("URI")
    ));

    let error = SignContext::new(&private_key)
        .policy(SigningPolicy {
            manifest_processing: ManifestProcessing::Ignore,
            ..SigningPolicy::default()
        })
        .sign_template(template)
        .expect_err("ignored Manifest content must not disable SignedInfo dependency checks");

    assert!(matches!(
        error,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("SignatureValue") && message.contains("cycle")
    ));
}

#[test]
fn rejects_reference_without_uri() {
    // External/object reference support is not implicit: signing must know what
    // bytes are being digested, so malformed input with an omitted URI fails
    // before mutation. The builder itself always emits the explicit empty URI.
    let template = template_with_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256))
        .replacen("<Reference URI=\"\">", "<Reference>", 1);
    let xml = append_signature_to_root("<root><payload>hello</payload></root>", &template)
        .expect("append signature");

    let err = compute_reference_digest_values(&xml).expect_err("missing URI must fail");
    assert!(
        matches!(err, SigningDigestError::InvalidStructure(message) if message.contains("URI"))
    );
}

#[test]
fn validates_reference_elements_before_reporting_the_cardinality_limit() {
    // A foreign child after 64 valid References is a structural violation, not
    // a 65th Reference, and must retain the precise fail-closed error contract.
    let references = (0..64)
        .map(|_| {
            r#"<Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"#
        })
        .collect::<String>();
    let xml = format!(
        r#"<root><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>{references}<NotAReference/></SignedInfo><SignatureValue/></Signature></root>"#
    );

    let error = compute_reference_digest_values(&xml)
        .expect_err("foreign SignedInfo child must fail structural validation");

    assert!(
        matches!(error, SigningDigestError::InvalidStructure(ref message) if message.contains("Reference"))
    );
    assert!(!error.to_string().contains("more than 64"));
}

#[test]
fn signing_template_bounds_xpath_expressions_across_references() {
    // Signing has a dedicated template parser because DigestValue may be empty.
    // It must share the verifier/parser aggregate XPath contract rather than
    // resetting the budget for each Reference.
    let filters = r#"<XPath xmlns="http://www.w3.org/2002/06/xmldsig-filter2" Filter="intersect">true()</XPath>"#
        .repeat(64);
    let filter_transform = format!(
        r#"<Transform Algorithm="http://www.w3.org/2002/06/xmldsig-filter2">{filters}</Transform>"#
    );
    let max_transforms = filter_transform.repeat(64);
    let references = format!(
        r##"<Reference URI="#item-0"><Transforms>{max_transforms}</Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference><Reference URI="#item-1"><Transforms><Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath>true()</XPath></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"##
    );
    let xml = format!(
        r#"<root><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>{references}</SignedInfo><SignatureValue/></Signature></root>"#
    );

    let error = compute_reference_digest_values(&xml)
        .expect_err("signing parser must enforce the signature-wide XPath budget");

    assert!(matches!(
        error,
        SigningDigestError::Transform(TransformError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "XPath expressions",
                ..
            }
        ))
    ));
}

#[test]
fn rejects_sha1_digest_for_signing_template() {
    // SHA-1 remains disabled by default. This manually crafted template bypasses
    // the builder, so the digest pass must enforce the same policy before signing.
    let xml = r##"<root><payload ID="payload">hello</payload><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#payload"><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"##;

    let err = compute_reference_digest_values(xml).expect_err("SHA-1 signing digest must fail");
    assert!(matches!(
        err,
        SigningDigestError::SigningAlgorithmDisabled {
            uri: "http://www.w3.org/2000/09/xmldsig#sha1"
        }
    ));
}

#[test]
fn signs_rsa_sha256_template_and_verifies_round_trip() {
    // Full signing pipeline: append template, compute Reference digest,
    // canonicalize SignedInfo, RSA-sign it, fill SignatureValue, then verify
    // the final XML through the existing end-to-end verifier.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let public_key_pem = read_fixture("tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("")
                .transform(Transform::Enveloped)
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .sign_with_builder("<root><payload>hello</payload></root>", &builder)
        .expect("RSA signing pipeline must succeed")
        .output;
    let verify_result = verify_signature_with_pem_key(&signed, &public_key_pem, true)
        .expect("signed RSA XML must verify without pipeline errors");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<SignatureValue>"));
    assert!(!signed.contains("<DigestValue></DigestValue>"));
}

#[test]
fn x509_key_info_writer_serializes_certificate_data() {
    // The writer emits XMLDSig X509Data child content, not escaped text, so the
    // existing KeyInfo parser must be able to consume it directly.
    let certificate = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let key_info_xml = format!(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{}</KeyInfo>",
        certificate
            .write_key_info(
                &RsaSigningKey::from_pkcs8_pem(&read_fixture(
                    "tests/fixtures/keys/rsa/rsa-2048-key.pem",
                ))
                .expect("RSA private key fixture must parse"),
            )
            .expect("write KeyInfo")
    );
    let doc = roxmltree::Document::parse(&key_info_xml).expect("writer output must parse");
    let key_info = parse_key_info(doc.root_element()).expect("writer output must parse as KeyInfo");

    assert_eq!(key_info.sources.len(), 1);
}

#[test]
fn signs_rsa_template_with_embedded_x509_key_info() {
    // KeyInfo is outside SignedInfo, but SAML verifiers commonly need the
    // embedded signing certificate to resolve the public key. This verifies the
    // writer path through the existing DefaultKeyResolver.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect("RSA signing with KeyInfo must succeed")
        .output;
    let resolver = DefaultKeyResolver::default();
    let verify_result = cryptographic::context()
        .key_resolver(&resolver)
        .verify(&signed)
        .expect("embedded certificate KeyInfo must resolve");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"));
    assert!(signed.contains("<X509Certificate>"));
}

#[test]
fn key_info_writer_populates_signed_key_info_before_reference_digests() {
    // KeyInfo may itself be a signed reference. Populate its template source
    // before digesting so the final embedded certificate is what was signed.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#key-info")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template")
        .replace(
            "<KeyInfo/>",
            "<KeyInfo Id=\"key-info\"><X509Data/></KeyInfo>",
        );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let signed = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_template(&xml)
        .expect("signed KeyInfo template must succeed")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("signed KeyInfo reference must verify without pipeline errors");

    assert_eq!(result.status, DsigStatus::Valid);
    let document = roxmltree::Document::parse(&signed).expect("signed XML must parse");
    let certificates = document
        .descendants()
        .filter(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "X509Certificate")))
        .collect::<Vec<_>>();
    assert_eq!(certificates.len(), 1);
    assert!(certificates[0].text().is_some_and(|text| !text.is_empty()));
}

#[test]
fn key_info_writer_accepts_multiple_direct_child_fragments() {
    // KeyInfoWriter returns child content, so sibling sources are valid output
    // and must be merged without requiring a synthetic single root from callers.
    struct MultiSourceWriter(X509CertificateKeyInfoWriter);

    impl KeyInfoWriter for MultiSourceWriter {
        fn write_key_info(
            &self,
            signing_key: &dyn SigningKey,
        ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
            Ok(format!(
                "<KeyName xmlns=\"{}\">selected</KeyName>{}",
                "http://www.w3.org/2000/09/xmldsig#",
                self.0.write_key_info(signing_key)?
            ))
        }
    }

    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let writer = MultiSourceWriter(
        X509CertificateKeyInfoWriter::from_pem(&read_fixture(
            "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
        ))
        .expect("RSA certificate fixture must parse"),
    );
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .key_info_writer(&writer)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect("multiple KeyInfo child fragments must be accepted")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("writer certificate must resolve");

    assert_eq!(result.status, DsigStatus::Valid);
    assert!(signed.contains(">selected</KeyName>"));
}

#[test]
fn key_info_writer_replaces_stale_cryptographic_sources() {
    // Writer-provided key material is authoritative. Keeping an older source
    // first would make the default resolver verify with the wrong public key.
    let stale_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-4096-key.pem"))
            .expect("stale RSA private key fixture must parse");
    let stale_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-4096-cert.pem",
    ))
    .expect("stale RSA certificate fixture must parse");
    let stale_source = stale_writer
        .write_key_info(&stale_key)
        .expect("stale KeyInfo source must render");
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template")
        .replace(
            "<KeyInfo/>",
            &format!("<KeyInfo><KeyName>selected</KeyName>{stale_source}</KeyInfo>"),
        );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let signed = SignContext::new(&private_key)
        .key_info_writer(&writer)
        .sign_template(&xml)
        .expect("authoritative KeyInfo source must replace stale material")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("replacement certificate must resolve");

    assert_eq!(result.status, DsigStatus::Valid);
    assert!(signed.contains(">selected</KeyName>"));
    assert_eq!(signed.matches("<X509Data").count(), 1);
}

#[test]
fn key_info_writer_generated_id_can_be_signed() {
    // A writer-generated ID on a reused placeholder must exist before the
    // digest pass so SignedInfo can authenticate the resulting key metadata.
    struct IdentifiedWriter(X509CertificateKeyInfoWriter);

    impl KeyInfoWriter for IdentifiedWriter {
        fn write_key_info(
            &self,
            signing_key: &dyn SigningKey,
        ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
            Ok(self.0.write_key_info(signing_key)?.replacen(
                "<X509Data ",
                "<X509Data Id=\"generated\" ",
                1,
            ))
        }
    }

    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let writer = IdentifiedWriter(
        X509CertificateKeyInfoWriter::from_pem(&read_fixture(
            "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
        ))
        .expect("RSA certificate fixture must parse"),
    );
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#generated")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template")
        .replace("<KeyInfo/>", "<KeyInfo><X509Data/></KeyInfo>");
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let signed = SignContext::new(&private_key)
        .key_info_writer(&writer)
        .sign_template(&xml)
        .expect("writer-generated ID must resolve during digesting")
        .output;
    let result = cryptographic::context()
        .key_resolver(&DefaultKeyResolver::default())
        .verify(&signed)
        .expect("signed generated KeyInfo source must verify");

    assert_eq!(result.status, DsigStatus::Valid);
    assert!(signed.contains("Id=\"generated\""));
}

#[test]
fn key_info_writer_requires_direct_template_placeholder() {
    // The writer is intentionally opt-in and template-scoped. Without a direct
    // KeyInfo slot, signing fails instead of inventing insertion policy.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let err = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect_err("writer without KeyInfo placeholder must fail");

    assert!(matches!(
        err,
        SigningError::XmlMutation(
            xml_sec::xmldsig::mutation::XmlMutationError::ValueCountMismatch {
                element: "KeyInfo",
                expected: 1,
                actual: 0,
            }
        )
    ));
}

#[test]
fn key_info_writer_rejects_duplicate_direct_template_placeholders() {
    // Duplicate direct KeyInfo slots are ambiguous: signing must fail instead of
    // choosing one and silently leaving another template placeholder behind.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template")
        .replace("</Signature>", "<KeyInfo/></Signature>");
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let err = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_template(&xml)
        .expect_err("duplicate direct KeyInfo placeholders must fail");

    assert!(matches!(
        err,
        SigningError::Digest(SigningDigestError::InvalidStructure(message))
            if message.contains("KeyInfo must appear at most once")
    ));
}

#[test]
fn signing_without_key_info_writer_rejects_malformed_signature_children() {
    // Structural validation is independent of KeyInfo population: signing must
    // never emit a document that the verification parser necessarily rejects.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let template = builder.build_template().expect("valid signature template");

    let malformed_templates = [
        template.replace("</Signature>", "<KeyInfo/></Signature>"),
        template.replace("<SignatureValue/>", "<KeyInfo/><SignatureValue/>"),
    ];
    for malformed in malformed_templates {
        let xml = append_signature_to_root(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &malformed,
        )
        .expect("append malformed signature template");
        let error = SignContext::new(&private_key)
            .sign_template(&xml)
            .expect_err("malformed Signature children must fail without a writer");
        assert!(
            matches!(
                error,
                SigningError::Digest(SigningDigestError::InvalidStructure(_))
            ),
            "{error:?}"
        );
    }
}

#[test]
fn x509_key_info_writer_rejects_certificate_for_different_key() {
    // A successful signing call must not produce a document that embeds an
    // unrelated certificate which the default resolver will later reject.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-cert.pem",
    ))
    .expect("EC certificate fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let err = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect_err("mismatched certificate must fail before output");

    assert!(matches!(
        err,
        SigningError::KeyInfo(xml_sec::xmldsig::KeyInfoWriteError::CertificateKeyMismatch)
    ));
}

#[test]
fn sign_with_builder_targets_appended_signature_when_existing_key_info_is_present() {
    // Signing an already-signed document should fill only the newly appended
    // template. Existing Signature/KeyInfo blocks are immutable historical data.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let key_info_writer = X509CertificateKeyInfoWriter::from_pem(&read_fixture(
        "tests/fixtures/keys/rsa/rsa-2048-cert.pem",
    ))
    .expect("RSA certificate fixture must parse");
    let first_builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#first")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let first_signed = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_with_builder(
            "<root><payload ID=\"first\">one</payload><payload ID=\"second\">two</payload></root>",
            &first_builder,
        )
        .expect("initial signing with KeyInfo must succeed")
        .output;
    let second_builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .key_info(true)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#second")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let second_signed = SignContext::new(&private_key)
        .key_info_writer(&key_info_writer)
        .sign_with_builder(&first_signed, &second_builder)
        .expect("existing Signature/KeyInfo must not block appended template signing")
        .output;
    let document = roxmltree::Document::parse(&second_signed).expect("signed XML must parse");
    let signature_count = document
        .descendants()
        .filter(|node| {
            node.is_element()
                && node.tag_name().namespace() == Some("http://www.w3.org/2000/09/xmldsig#")
                && node.tag_name().name() == "Signature"
        })
        .count();

    assert_eq!(signature_count, 2);
    assert_eq!(second_signed.matches("<X509Certificate>").count(), 2);
    assert!(!second_signed.contains("<DigestValue></DigestValue>"));
    assert!(!second_signed.contains("<SignatureValue></SignatureValue>"));
}

/// Two templates of one document, for `#first` and `#second`.
const TWO_TEMPLATES: &str = r##"<root><payload Id="first"/><payload Id="second"/><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#first"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#second"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></root>"##;

/// The `SignatureValue` texts of the document's signatures, in order.
fn signature_values(document: &XmlDocument) -> Vec<Option<String>> {
    document.with_view(|view| {
        view.document()
            .descendants()
            .filter(|node| {
                node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureValue"))
            })
            .map(|node| node.text().map(str::to_owned))
            .collect()
    })
}

#[test]
fn exact_template_selection_signs_only_the_named_template() {
    // libxmlsec1 signs the template node its caller passes; the other
    // template keeps its empty values, whichever position it has.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let mut document = XmlDocument::parse(TWO_TEMPLATES).expect("templates must parse");
    let first = VerifyContext::new()
        .signature_identities(&document)
        .expect("templates are discoverable")[0];
    SignContext::new(&key)
        .signature_template_selection(SignatureTemplateSelection::Exact(first))
        .sign_document(&mut document)
        .expect("the first template signs");
    let values = signature_values(&document);
    assert!(values[0].is_some(), "{values:?}");
    assert_eq!(values[1], None);
}

#[test]
fn base64_line_size_lays_out_values_that_still_verify() {
    // libxmlsec1 writes values in lines of its Base64 line size; the digest
    // value is laid out before SignedInfo is canonicalized, so the signature
    // covers the text as written.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let mut document = XmlDocument::parse(TWO_TEMPLATES).expect("templates must parse");
    let first = VerifyContext::new()
        .signature_identities(&document)
        .expect("templates are discoverable")[0];
    SignContext::new(&key)
        .signature_template_selection(SignatureTemplateSelection::Exact(first))
        .base64_line_size(std::num::NonZeroUsize::new(16))
        .sign_document(&mut document)
        .expect("the first template signs");
    let value = signature_values(&document)[0]
        .clone()
        .expect("a signature value");
    let lines: Vec<&str> = value.split('\n').collect();
    assert_eq!(lines.len(), 344_usize.div_ceil(16), "{value}");
    assert!(lines[..lines.len() - 1].iter().all(|line| line.len() == 16));
    assert!(!value.ends_with('\n'));
    let digest = document.with_view(|view| {
        view.document()
            .descendants()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue")))
            .and_then(|node| node.text().map(str::to_owned))
    });
    assert_eq!(digest.map(|digest| digest.matches('\n').count()), Some(2));

    // Signing committed a new generation.
    let first = VerifyContext::new()
        .signature_identities(&document)
        .expect("signatures are discoverable")[0];
    let verified = VerifyContext::new()
        .key(&VerificationKey {
            algorithm: SignatureAlgorithm::RsaSha256,
            public_key_bytes: rsa_spki(&key),
            certificate_der: None,
            name: None,
        })
        .signature(first)
        .verify_document(&document)
        .expect("the laid out signature verifies");
    assert!(
        matches!(verified.status, DsigStatus::Valid),
        "{:?}",
        verified.status
    );
}

#[test]
fn base64_line_size_lays_out_digests_of_every_dependency_level() {
    // A SignedInfo Reference over a Manifest digests the Manifest after its
    // own Reference's digest is written, a level earlier; that earlier
    // value is laid out in lines as well, before the later digest covers it.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let template = r##"<root><payload Id="payload">p</payload><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#payload"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##;
    let mut document = XmlDocument::parse(template).expect("the template parses");
    SignContext::new(&key)
        .policy(SigningPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..SigningPolicy::default()
        })
        .base64_line_size(std::num::NonZeroUsize::new(16))
        .sign_document(&mut document)
        .expect("the template signs");
    let digests: Vec<String> = document.with_view(|view| {
        view.document()
            .descendants()
            .filter(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue")))
            .filter_map(|node| node.text().map(str::to_owned))
            .collect()
    });
    assert_eq!(digests.len(), 2);
    // A SHA-256 value is 44 characters: three lines of at most 16.
    for digest in &digests {
        assert_eq!(digest.matches('\n').count(), 2, "{digest}");
    }

    // The outer digest covers the Manifest as laid out: a digest taken
    // before the Manifest's value was wrapped would not verify.
    let first = VerifyContext::new()
        .signature_identities(&document)
        .expect("signatures are discoverable")[0];
    let verified = VerifyContext::new()
        .policy(VerificationPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..VerificationPolicy::default()
        })
        .key(&VerificationKey {
            algorithm: SignatureAlgorithm::RsaSha256,
            public_key_bytes: rsa_spki(&key),
            certificate_der: None,
            name: None,
        })
        .signature(first)
        .verify_document(&document)
        .expect("the laid out signature verifies");
    assert!(
        matches!(verified.status, DsigStatus::Valid),
        "{:?}",
        verified.status
    );
    assert_eq!(verified.manifest_references.len(), 1);
    assert!(
        verified
            .manifest_references
            .iter()
            .all(|reference| matches!(reference.status, DsigStatus::Valid)),
        "{:?}",
        verified.manifest_references
    );
}

#[test]
fn base64_line_size_counts_signature_line_feeds_before_signing() {
    // The document limit is decided once, before the private key is used:
    // the projection includes the line feeds the SignatureValue will carry.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let line_size = std::num::NonZeroUsize::new(16);
    let mut signed = XmlDocument::parse(TWO_TEMPLATES).expect("templates must parse");
    let first = VerifyContext::new()
        .signature_identities(&signed)
        .expect("templates are discoverable")[0];
    SignContext::new(&key)
        .signature_template_selection(SignatureTemplateSelection::Exact(first))
        .base64_line_size(line_size)
        .sign_document(&mut signed)
        .expect("the first template signs");
    let mut policy = SigningPolicy::default();
    policy.resources.max_xml_document_bytes = signed.content_len() - 1;
    let mut document = XmlDocument::parse(TWO_TEMPLATES).expect("templates must parse");
    let first = VerifyContext::new()
        .signature_identities(&document)
        .expect("templates are discoverable")[0];
    let counted = CountingKey {
        key,
        signatures: std::cell::Cell::new(0),
    };
    let error = SignContext::new(&counted)
        .policy(policy)
        .signature_template_selection(SignatureTemplateSelection::Exact(first))
        .base64_line_size(line_size)
        .sign_document(&mut document)
        .expect_err("the laid out signature exceeds the document limit");
    assert!(
        matches!(
            error,
            SigningError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit { .. })
        ),
        "{error:?}"
    );
    assert_eq!(counted.signatures.get(), 0, "the private key was used");
}

/// A signing key that counts the signatures it makes.
struct CountingKey {
    key: RsaSigningKey,
    signatures: std::cell::Cell<usize>,
}

impl xml_sec::xmldsig::SigningKey for CountingKey {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, xml_sec::xmldsig::SigningKeyError> {
        self.signatures.set(self.signatures.get() + 1);
        self.key.sign(algorithm, canonical_signed_info)
    }

    fn sign_with_provider(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, xml_sec::xmldsig::SigningKeyError> {
        self.signatures.set(self.signatures.get() + 1);
        self.key
            .sign_with_provider(provider, algorithm, canonical_signed_info)
    }

    fn public_key_info(
        &self,
    ) -> Result<xml_sec::xmldsig::SigningPublicKeyInfo, xml_sec::xmldsig::SigningKeyError> {
        self.key.public_key_info()
    }
}

#[test]
fn exact_template_selection_refuses_a_node_that_is_no_signature() {
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let mut document = XmlDocument::parse(TWO_TEMPLATES).expect("templates must parse");
    let root = document
        .with_view(|view| view.identity_of(view.document().root_element()))
        .expect("the root has an identity");
    let error = SignContext::new(&key)
        .signature_template_selection(SignatureTemplateSelection::Exact(root))
        .sign_document(&mut document)
        .expect_err("the root element is no template");
    assert!(
        error
            .to_string()
            .contains("the selected node is not a Signature element"),
        "{error}"
    );
    assert_eq!(signature_values(&document), vec![None, None]);
}

#[test]
fn sign_with_builder_appends_and_targets_within_the_selected_start_node() {
    // A start-node selector scopes both template placement and target choice;
    // an older template in that subtree must remain untouched.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let old_builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#old")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let old_template = old_builder
        .build_template()
        .expect("old template must build");
    let xml = format!(
        "<root><scope Id=\"selected\"><payload Id=\"old\">old</payload><payload Id=\"new\">new</payload>{old_template}</scope></root>"
    );
    let new_builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#new")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .start_node_id("selected")
        .sign_with_builder(&xml, &new_builder)
        .expect("builder signing must target its appended selected-node template")
        .output;
    let document = roxmltree::Document::parse(&signed).expect("signed XML must parse");
    let scope = document
        .descendants()
        .find(|node| node.attribute("Id") == Some("selected"))
        .expect("selected scope must remain");
    let signatures = scope
        .children()
        .filter(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature")))
        .collect::<Vec<_>>();
    assert_eq!(signatures.len(), 2);
    assert_eq!(
        signatures[0]
            .descendants()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue")))
            .and_then(xml_sec::Node::text),
        None
    );
    assert_eq!(
        signatures[1]
            .descendants()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Reference")))
            .and_then(|node| node.attribute("URI")),
        Some("#new")
    );
    assert!(
        signatures[1]
            .descendants()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "DigestValue")))
            .and_then(xml_sec::Node::text)
            .is_some()
    );
    assert!(
        signatures[1]
            .children()
            .find(|node| {
                node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureValue"))
            })
            .and_then(xml_sec::Node::text)
            .is_some()
    );
}

#[test]
fn signing_fills_only_top_level_signature_value() {
    // Object payloads may contain SignatureValue-named XMLDSig elements. The
    // signing pass must fill only the direct child of the selected Signature.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let public_key_pem = read_fixture("tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    let template = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .build_template()
        .expect("valid signature template")
        .replace(
            "</Signature>",
            "<Object><SignatureValue>keep-object-signature</SignatureValue></Object></Signature>",
        );
    let xml = append_signature_to_root(
        "<root><payload ID=\"payload\">hello</payload></root>",
        &template,
    )
    .expect("append signature");

    let signed = SignContext::new(&private_key)
        .sign_template(&xml)
        .expect("signing must ignore object SignatureValue")
        .output;
    let verify_result = verify_signature_with_pem_key(&signed, &public_key_pem, true)
        .expect("signed RSA XML must verify without pipeline errors");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<SignatureValue>keep-object-signature</SignatureValue>"));
}

#[test]
fn signs_ecdsa_p256_template_and_verifies_round_trip() {
    // ECDSA XMLDSig SignatureValue must be fixed-width r||s bytes, not ASN.1
    // DER. The verifier accepts the generated value as a final interop check.
    let private_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    let public_key_pem = read_fixture("tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::EcdsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect("ECDSA signing pipeline must succeed")
        .output;
    let verify_result = verify_signature_with_pem_key(&signed, &public_key_pem, true)
        .expect("signed ECDSA XML must verify without pipeline errors");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<SignatureValue>"));
    assert!(!signed.contains("<DigestValue></DigestValue>"));
}

#[test]
fn ecdsa_asn1_compatibility_is_explicit_across_the_signing_pipeline() {
    // libxmlsec1's ASN.1 mode is a compatibility wire format, not an
    // auto-detected alternative. Both producer and consumer must select it.
    let private_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    let verification_key = match private_key.public_key_info().expect("public key info") {
        SigningPublicKeyInfo::Ec { spki_der, .. } => VerificationKey {
            algorithm: SignatureAlgorithm::EcdsaSha256,
            public_key_bytes: spki_der,
            certificate_der: None,
            name: None,
        },
        _ => panic!("P-256 key must expose EC public-key info"),
    };
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::EcdsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
    let signing_policy = SigningPolicy {
        ecdsa_signature_value_encoding: EcdsaSignatureValueEncoding::XmlSecAsn1Der,
        ..SigningPolicy::default()
    };

    let signed = SignContext::new(&private_key)
        .policy(signing_policy)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect("explicit ASN.1 signing must succeed")
        .output;
    let document = roxmltree::Document::parse(&signed).expect("signed XML must parse");
    let encoded = document
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignatureValue")))
        .and_then(xml_sec::Node::text)
        .expect("SignatureValue must have text")
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    let signature = structured_base64::STANDARD
        .decode(encoded.as_bytes())
        .expect("SignatureValue must be base64");
    assert_eq!(
        signature.first(),
        Some(&0x30),
        "DER must start with SEQUENCE"
    );
    assert_ne!(signature.len(), 64, "DER must not be fixed-width r||s");

    let default_error = VerifyContext::new()
        .key(&verification_key)
        .verify(&signed)
        .expect_err("standards-default verification must reject DER framing");
    assert!(
        default_error
            .to_string()
            .contains("invalid ECDSA signature encoding"),
        "unexpected default-mode error: {default_error}"
    );

    let verification_policy = VerificationPolicy {
        ecdsa_signature_value_encoding: EcdsaSignatureValueEncoding::XmlSecAsn1Der,
        ..VerificationPolicy::default()
    };
    let result = VerifyContext::new()
        .key(&verification_key)
        .policy(verification_policy)
        .verify(&signed)
        .expect("explicit ASN.1 verification must run");
    assert_eq!(result.status, DsigStatus::Valid);
}

#[test]
fn signs_ecdsa_p384_template_and_verifies_round_trip() {
    // P-384 uses the XMLDSig ecdsa-sha384 URI and the same fixed-width r||s
    // SignatureValue encoding as P-256, with a wider component size.
    let private_key = EcdsaP384SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime384v1-key.pem",
    ))
    .expect("P-384 private key fixture must parse");
    let public_key_pem = read_fixture("tests/fixtures/keys/ec/ec-prime384v1-pubkey.pem");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::EcdsaSha384)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha384)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );

    let signed = SignContext::new(&private_key)
        .sign_with_builder(
            "<root><payload ID=\"payload\">hello</payload></root>",
            &builder,
        )
        .expect("P-384 signing pipeline must succeed")
        .output;
    let verify_result = verify_signature_with_pem_key(&signed, &public_key_pem, true)
        .expect("signed P-384 XML must verify without pipeline errors");

    assert_eq!(verify_result.status, DsigStatus::Valid);
    assert!(signed.contains("<SignatureValue>"));
    assert!(!signed.contains("<DigestValue></DigestValue>"));
}

#[test]
fn signs_ecdsa_with_digest_independent_of_curve() {
    // XMLDSig SignatureMethod selects the hash; the signing key selects the
    // curve and SignatureValue width. Exercise both non-default pairings
    // through the complete template, signing, and verification pipeline.
    let p256_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    let p384_key = EcdsaP384SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime384v1-key.pem",
    ))
    .expect("P-384 private key fixture must parse");
    let cases: [(&dyn SigningKey, SignatureAlgorithm, &str); 2] = [
        (
            &p384_key,
            SignatureAlgorithm::EcdsaSha256,
            "tests/fixtures/keys/ec/ec-prime384v1-pubkey.pem",
        ),
        (
            &p256_key,
            SignatureAlgorithm::EcdsaSha384,
            "tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem",
        ),
    ];

    for (key, algorithm, public_key_path) in cases {
        let builder = SignatureBuilder::new(exclusive_c14n(), algorithm).add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        );
        let signed = SignContext::new(key)
            .sign_with_builder(
                "<root><payload ID=\"payload\">hello</payload></root>",
                &builder,
            )
            .expect("curve-independent ECDSA signing must succeed")
            .output;
        let public_key_pem = read_fixture(public_key_path);
        let result = verify_signature_with_pem_key(&signed, &public_key_pem, true)
            .expect("curve-independent ECDSA verification must run");

        assert_eq!(result.status, DsigStatus::Valid, "{}", algorithm.uri());
    }
}

#[test]
fn signs_rsa_donor_templates_and_verifies_round_trip() {
    // These are xmlsec1's supported enveloping signing templates. They exercise
    // template parsing, object dereference, digest fill, SignedInfo c14n, and
    // RSA PKCS#1 v1.5 signing without relying on our SignatureBuilder output.
    for (template_path, private_key_path, public_key_path) in [
        (
            "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha256-rsa-sha256.tmpl",
            "tests/fixtures/keys/rsa/rsa-2048-key.pem",
            "tests/fixtures/keys/rsa/rsa-2048-pubkey.pem",
        ),
        (
            "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha384-rsa-sha384.tmpl",
            "tests/fixtures/keys/rsa/rsa-4096-key.pem",
            "tests/fixtures/keys/rsa/rsa-4096-pubkey.pem",
        ),
        (
            "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha512-rsa-sha512.tmpl",
            "tests/fixtures/keys/rsa/rsa-4096-key.pem",
            "tests/fixtures/keys/rsa/rsa-4096-pubkey.pem",
        ),
    ] {
        let private_key = RsaSigningKey::from_pkcs8_pem(&read_fixture(private_key_path))
            .expect("RSA private key fixture must parse");

        let signed = SignContext::new(&private_key)
            .sign_template(&read_fixture(template_path))
            .expect("RSA donor template must sign")
            .output;

        assert_signed_template_verifies(&signed, public_key_path);
    }
}

#[test]
fn explicit_legacy_sha1_policy_builds_signs_and_verifies() {
    // A compatibility opt-in must reach builder validation, digest filling,
    // built-in RSA signing, and verification without weakening secure defaults.
    let private_key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .expect("RSA private key fixture must parse");
    let builder = SignatureBuilder::new(exclusive_c14n(), SignatureAlgorithm::RsaSha1)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha1)
                .uri("#payload")
                .transform(Transform::C14n(exclusive_c14n())),
        )
        .key_info(true);
    assert!(
        builder.build_template().is_err(),
        "secure defaults must continue to reject SHA-1 signing"
    );

    let signing_policy = SigningPolicy {
        signature_algorithms: Some(BTreeSet::from([SignatureAlgorithm::RsaSha1])),
        digest_algorithms: Some(BTreeSet::from([DigestAlgorithm::Sha1])),
        ..SigningPolicy::default()
    };
    let signed = SignContext::new(&private_key)
        .policy(signing_policy)
        .key_info_writer(&KeyValueInfoWriter)
        .sign_with_builder(
            "<root><payload ID=\"payload\">legacy interop</payload></root>",
            &builder,
        )
        .expect("explicit compatibility policy must enable RSA-SHA1 signing")
        .output;

    let mut verification_policy = VerificationPolicy::default();
    verification_policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    verification_policy
        .key_trust
        .allowed_legacy_signature_algorithms
        .insert(SignatureAlgorithm::RsaSha1);
    let resolver = DefaultKeyResolver::default();
    let result = VerifyContext::new()
        .key_resolver(&resolver)
        .policy(verification_policy)
        .verify(&signed)
        .expect("explicit compatibility policy must verify generated RSA-SHA1");
    assert_eq!(result.status, DsigStatus::Valid);
}

#[cfg(feature = "legacy-algorithms")]
#[test]
fn historical_rsa_methods_require_independent_digest_permission() {
    // Optional primitives do not weaken either policy: the signature and each
    // reference digest require explicit permission, including KeyValue resolution.
    let key =
        RsaSigningKey::from_pkcs8_pem(&read_fixture("tests/fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    for (method, digest) in [
        (SignatureAlgorithm::RsaMd5, DigestAlgorithm::Md5),
        (SignatureAlgorithm::RsaRipemd160, DigestAlgorithm::Ripemd160),
    ] {
        let builder = SignatureBuilder::new(exclusive_c14n(), method)
            .add_reference(
                ReferenceBuilder::new(digest)
                    .uri("#payload")
                    .transform(Transform::C14n(exclusive_c14n())),
            )
            .key_info(true);
        assert!(builder.build_template().is_err());
        let source = "<root><payload ID=\"payload\">historical interop</payload></root>";
        let mut signing = SigningPolicy {
            signature_algorithms: Some(BTreeSet::from([method])),
            ..SigningPolicy::default()
        };
        assert!(
            SignContext::new(&key)
                .policy(signing.clone())
                .sign_with_builder(source, &builder)
                .is_err()
        );
        signing.digest_algorithms = Some(BTreeSet::from([digest]));
        let signed = SignContext::new(&key)
            .policy(signing)
            .key_info_writer(&KeyValueInfoWriter)
            .sign_with_builder(source, &builder)
            .unwrap()
            .output;
        let resolver = DefaultKeyResolver::default();
        assert!(
            VerifyContext::new()
                .key_resolver(&resolver)
                .verify(&signed)
                .is_err()
        );
        let mut verification = VerificationPolicy::default();
        verification.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
        verification.signature_algorithms = Some(BTreeSet::from([method]));
        assert!(
            VerifyContext::new()
                .policy(verification.clone())
                .key_resolver(&resolver)
                .verify(&signed)
                .is_err()
        );
        verification.digest_algorithms = Some(BTreeSet::from([digest]));
        assert_eq!(
            VerifyContext::new()
                .policy(verification.clone())
                .key_resolver(&resolver)
                .verify(&signed)
                .unwrap()
                .status,
            DsigStatus::Valid
        );
        let altered = signed.replace("historical interop", "altered interop");
        assert_ne!(
            VerifyContext::new()
                .policy(verification)
                .key_resolver(&resolver)
                .verify(&altered)
                .unwrap()
                .status,
            DsigStatus::Valid
        );
    }
}

#[test]
fn signs_ecdsa_donor_templates_and_verifies_round_trip() {
    // The donor enveloped ECDSA templates include an XPath transform, which is
    // intentionally blocked until XPath support lands. The enveloping templates
    // cover the same ECDSA SignatureValue format without that blocked transform.
    let p256_key = EcdsaP256SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime256v1-key.pem",
    ))
    .expect("P-256 private key fixture must parse");
    let p256_signed = SignContext::new(&p256_key)
        .sign_template(&read_fixture(
            "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha256-ecdsa-sha256.tmpl",
        ))
        .expect("P-256 donor template must sign")
        .output;
    assert_signed_template_verifies(
        &p256_signed,
        "tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem",
    );

    let p384_key = EcdsaP384SigningKey::from_pkcs8_pem(&read_fixture(
        "tests/fixtures/keys/ec/ec-prime384v1-key.pem",
    ))
    .expect("P-384 private key fixture must parse");
    let p384_signed = SignContext::new(&p384_key)
        .sign_template(&read_fixture(
            "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha384-ecdsa-sha384.tmpl",
        ))
        .expect("P-384 donor template must sign")
        .output;
    assert_signed_template_verifies(
        &p384_signed,
        "tests/fixtures/keys/ec/ec-prime384v1-pubkey.pem",
    );
}
use xml_sec as roxmltree;
