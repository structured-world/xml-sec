//! OPC normalization must use the normative contract, not donor omissions.

#![cfg(all(feature = "xmldsig-sign", feature = "c14n"))]

use xml_sec::Document;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{
    OpcRelationshipEdition, SigningPolicy, VerificationPolicy, VerificationTrustMode,
};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigStatus, ReferenceBuilder, RelationshipSelector,
    RsaSigningKey, SignContext, SignatureAlgorithm, SignatureBuilder, Transform, UriTypeSet,
    VerifyContext, X509CertificateKeyInfoWriter,
};
use xml_sec::xmldsig::{NodeSet, TransformData, execute_transforms, parse_transforms};

const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const PARAM: &str = "http://schemas.openxmlformats.org/package/2006/digital-signature";
const URI: &str = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";

fn normalize_mce_edition(
    content: &str,
    edition: OpcRelationshipEdition,
) -> Result<Vec<u8>, String> {
    let input = format!(
        "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:ext\" xmlns:v=\"urn:ext\" mc:Ignorable=\"u\">{content}</Relationships>"
    );
    let document = Document::parse("<Signature/>").unwrap();
    let mut policy = VerificationPolicy::default();
    policy.transforms.opc_relationship_edition = edition;
    xml_sec::xmldsig::execute_transforms_with_policy(
        document.root_element(),
        TransformData::Binary(input.into_bytes()),
        &[
            Transform::Relationship(vec![RelationshipSelector::SourceId("x".into())]),
            Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
        ],
        &policy,
    )
    .map_err(|error| error.to_string())
}

#[test]
fn mce_must_understand_checks_follow_selected_edition() {
    // 2012 §§10.1.3/10.2.1 checks encountered ignored elements and every branch;
    // 2015 §9.4 excludes ignored elements and unselected branch attributes.
    for content in [
        "<u:extension mc:MustUnderstand=\"u\"/>",
        "<mc:AlternateContent><u:extension mc:MustUnderstand=\"u\"/><mc:Choice Requires=\"u\"/><mc:Fallback/></mc:AlternateContent>",
        "<mc:AlternateContent><mc:Choice Requires=\"u\" mc:MustUnderstand=\"u\"/><mc:Fallback/></mc:AlternateContent>",
        "<mc:AlternateContent xmlns:r=\"http://schemas.openxmlformats.org/package/2006/relationships\"><mc:Choice Requires=\"r\"/><mc:Fallback mc:MustUnderstand=\"u\"/></mc:AlternateContent>",
    ] {
        let old = normalize_mce_edition(content, OpcRelationshipEdition::Ecma2012);
        assert!(old.is_err(), "2012: {content}");
        assert!(
            normalize_mce_edition(content, OpcRelationshipEdition::Ecma2021).is_ok(),
            "2021: {content}"
        );
    }
    // Unselected content does not exist semantically in either edition.
    let hidden = "<mc:AlternateContent><mc:Choice Requires=\"u\"><u:extension mc:MustUnderstand=\"u\"/></mc:Choice><mc:Fallback/></mc:AlternateContent>";
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        assert!(normalize_mce_edition(hidden, edition).is_ok());
    }
}

#[test]
fn mce_process_content_requires_edition_specific_ignorable_scope() {
    // 2012 §10.1.2 requires the same element, not a lexical prefix match.
    for (attribute, old_valid, new_valid) in [
        ("mc:ProcessContent=\"v:extension\"", false, true),
        (
            "mc:Ignorable=\"u\" mc:ProcessContent=\"v:extension\"",
            true,
            true,
        ),
        (
            "xmlns:v=\"urn:other\" mc:Ignorable=\"u\" mc:ProcessContent=\"v:extension\"",
            false,
            false,
        ),
        ("mc:ProcessContent=\"\"", true, true),
    ] {
        let content = format!("<u:extension {attribute}/>");
        assert_eq!(
            normalize_mce_edition(&content, OpcRelationshipEdition::Ecma2012).is_ok(),
            old_valid,
            "2012: {attribute}"
        );
        assert_eq!(
            normalize_mce_edition(&content, OpcRelationshipEdition::Ecma2021).is_ok(),
            new_valid,
            "2021: {attribute}"
        );
    }
}

#[test]
fn mce_alternate_content_validates_ignored_child_attributes() {
    // Ignoring a foreign child must not hide malformed MCE attributes.
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        for attribute in [
            "mc:Future=\"\"",
            "mc:Ignorable=\"missing\"",
            "mc:ProcessContent=\"missing:x\"",
        ] {
            let content = format!(
                "<mc:AlternateContent><u:extension {attribute}/><mc:Choice Requires=\"u\"/><mc:Fallback/></mc:AlternateContent>"
            );
            assert!(
                normalize_mce_edition(&content, edition).is_err(),
                "{edition:?}: {attribute}"
            );
        }
        assert!(normalize_mce_edition("<mc:AlternateContent><u:extension/><mc:Choice Requires=\"u\"/><mc:Fallback/></mc:AlternateContent>", edition).is_ok());
    }
}

#[test]
fn mce_ignorable_reset_follows_selected_edition() {
    // 2012 resets inherited ProcessContent; 2015 explicitly considers any ancestor.
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        for local_override in [false, true] {
            let input = format!(
                "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:ext\" xmlns:v=\"urn:ext\" mc:Ignorable=\"u\" mc:ProcessContent=\"u:wrapper\"><v:wrapper mc:Ignorable=\"v\" {}><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/></v:wrapper></Relationships>",
                if local_override {
                    "mc:ProcessContent=\"v:wrapper\""
                } else {
                    ""
                }
            );
            let document = Document::parse(&input).unwrap();
            let chain = [
                Transform::Relationship(vec![RelationshipSelector::SourceId("x".into())]),
                Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
            ];
            let mut policy = VerificationPolicy::default();
            policy.transforms.opc_relationship_edition = edition;
            let output = xml_sec::xmldsig::execute_transforms_with_policy(
                document.root_element(),
                TransformData::Binary(input.as_bytes().to_vec()),
                &chain,
                &policy,
            )
            .unwrap();
            let expected = if local_override || edition == OpcRelationshipEdition::Ecma2021 {
                format!(
                    "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
                )
            } else {
                format!("<Relationships xmlns=\"{REL}\"></Relationships>")
            };
            assert_eq!(
                output,
                expected.as_bytes(),
                "{edition:?} local_override={local_override}"
            );
        }
    }
}

#[test]
fn relationships_reject_dtd_even_under_permissive_xml_policy() {
    // OPC XML restrictions cannot be widened by generic XML operation allowances.
    let document = Document::parse("<Signature/>").unwrap();
    let input = format!(
        "<!DOCTYPE Relationships [<!ENTITY target 'a'>]><Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"&target;\"/></Relationships>"
    );
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceId("x".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    let mut policy = VerificationPolicy::default();
    policy.xml.allow_internal_dtd = true;
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        policy.transforms.opc_relationship_edition = edition;
        assert!(
            xml_sec::xmldsig::execute_transforms_with_policy(
                document.root_element(),
                TransformData::Binary(input.as_bytes().to_vec()),
                &chain,
                &policy
            )
            .is_err()
        );
    }
}

#[test]
fn relationships_restrict_physical_and_declared_encodings() {
    // Both editions require UTF-8/UTF-16 bytes and forbid other declaration labels.
    let document = Document::parse("<Signature/>").unwrap();
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceId("x".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        let mut policy = VerificationPolicy::default();
        policy.transforms.opc_relationship_edition = edition;
        for (label, valid) in [
            ("UTF-8", true),
            ("ISO-8859-1", false),
            ("US-ASCII", false),
            ("UTF-16", true),
            ("UTF-16LE", false),
            ("UTF-32", false),
        ] {
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"{label}\"?><Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
            );
            let bytes = if label.starts_with("UTF-16") {
                std::iter::once(0xfeffu16)
                    .chain(xml.encode_utf16())
                    .flat_map(u16::to_le_bytes)
                    .collect()
            } else if label == "UTF-32" {
                std::iter::once(0xfeffu32)
                    .chain(xml.chars().map(u32::from))
                    .flat_map(u32::to_le_bytes)
                    .collect()
            } else {
                xml.into_bytes()
            };
            let result = xml_sec::xmldsig::execute_transforms_with_policy(
                document.root_element(),
                TransformData::Binary(bytes),
                &chain,
                &policy,
            );
            assert_eq!(result.is_ok(), valid, "{edition:?} {label}: {result:?}");
        }
    }
}

#[test]
fn public_executor_can_select_2012_policy() {
    // The public executor must honor trusted policy rather than hard-code 2021 case folding.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let document = Document::parse(&xml).unwrap();
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceId("X".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    let mut policy = VerificationPolicy::default();
    policy.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
    let output = xml_sec::xmldsig::execute_transforms_with_policy(
        document.root_element(),
        TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap()),
        &chain,
        &policy,
    )
    .unwrap();
    assert_eq!(
        output,
        format!("<Relationships xmlns=\"{REL}\"></Relationships>").as_bytes()
    );
    policy.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2021;
    let input =
        || TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap());
    let output = xml_sec::xmldsig::execute_transforms_with_policy(
        document.root_element(),
        input(),
        &chain,
        &policy,
    )
    .unwrap();
    assert_eq!(output, format!("<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>").as_bytes());
    policy.resources.max_opc_workspace_bytes = 0;
    assert!(
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            input(),
            &chain,
            &policy
        )
        .is_err()
    );
    policy.resources = xml_sec::policy::ResourcePolicy::default();
    policy.resources.max_transforms_per_reference = 1;
    assert!(
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            input(),
            &chain,
            &policy
        )
        .is_err()
    );
    policy.resources = xml_sec::policy::ResourcePolicy::default();
    policy.resources.max_opc_parameter_bytes = 0;
    assert!(
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            input(),
            &chain,
            &policy
        )
        .is_err()
    );
    policy.resources = xml_sec::policy::ResourcePolicy::default();
    policy.transforms.allowed_algorithms = Some(std::collections::BTreeSet::default());
    assert!(
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            input(),
            &chain,
            &policy
        )
        .is_err()
    );
}

#[test]
fn a_relationships_namespace_target_mode_follows_the_policy() {
    // ECMA-376 Part 2 declares the Relationship attributes unqualified, so
    // the specification reading refuses rel:TargetMode; the libxmlsec1
    // reading takes it as TargetMode, prefers an unprefixed one present on
    // the same element, and writes a single unprefixed TargetMode. Inputs are
    // libxmlsec1's targetmode and targetmode-both fixtures.
    use xml_sec::policy::RelationshipTargetModeSemantics;
    let kind = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
    let part = |modes: &str| {
        format!(
            "<Relationships xmlns=\"{REL}\" xmlns:rel=\"{REL}\"><Relationship Id=\"rId1\" {modes} Type=\"{kind}\" Target=\"word/document.xml\"/></Relationships>"
        )
    };
    let normalized = |mode: &str| {
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rId1\" Target=\"word/document.xml\" TargetMode=\"{mode}\" Type=\"{kind}\"></Relationship></Relationships>"
        )
    };
    let run = |xml: &str, semantics| {
        let document = Document::parse(xml).unwrap();
        let mut policy = VerificationPolicy::default();
        policy.transforms.relationship_target_mode_semantics = semantics;
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap()),
            &[
                Transform::Relationship(vec![RelationshipSelector::SourceId("rId1".into())]),
                Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
            ],
            &policy,
        )
        .map_err(|error| error.to_string())
    };
    let prefixed = part("rel:TargetMode=\"External\"");
    let both = part("TargetMode=\"Internal\" rel:TargetMode=\"External\"");
    for xml in [&prefixed, &both] {
        let error = run(xml, RelationshipTargetModeSemantics::Specification)
            .expect_err("the schema has no qualified TargetMode");
        assert!(
            error.contains("unexpected Relationships part attribute"),
            "{error}"
        );
    }
    assert_eq!(
        run(&prefixed, RelationshipTargetModeSemantics::Libxmlsec1).unwrap(),
        normalized("External").as_bytes()
    );
    assert_eq!(
        run(&both, RelationshipTargetModeSemantics::Libxmlsec1).unwrap(),
        normalized("Internal").as_bytes()
    );
    // An unprefixed TargetMode alone reads the same under either policy.
    for semantics in [
        RelationshipTargetModeSemantics::Specification,
        RelationshipTargetModeSemantics::Libxmlsec1,
    ] {
        assert_eq!(
            run(&part("TargetMode=\"External\""), semantics).unwrap(),
            normalized("External").as_bytes()
        );
    }
}

#[test]
fn relationships_namespace_attributes_follow_the_policy() {
    // The libxmlsec1 reading takes every Relationships-namespace attribute of
    // a Relationship as the unprefixed one (an unprefixed one present on the
    // same element wins) and writes it unprefixed; the specification reading
    // refuses them, as the schema declares the attributes unqualified.
    use xml_sec::policy::RelationshipTargetModeSemantics;
    let kind = "urn:t";
    let run = |attributes: &str, semantics| {
        let xml = format!(
            "<Relationships xmlns=\"{REL}\" xmlns:rel=\"{REL}\"><Relationship {attributes}/></Relationships>"
        );
        let document = Document::parse(&xml).unwrap();
        let mut policy = VerificationPolicy::default();
        policy.transforms.relationship_target_mode_semantics = semantics;
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap()),
            &[
                Transform::Relationship(vec![RelationshipSelector::SourceId("rId1".into())]),
                Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
            ],
            &policy,
        )
        .map_err(|error| error.to_string())
    };
    let expected = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rId1\" Target=\"a\" TargetMode=\"Internal\" Type=\"{kind}\"></Relationship></Relationships>"
    );
    let qualified = format!("rel:Id=\"rId1\" rel:Type=\"{kind}\" rel:Target=\"a\"");
    assert_eq!(
        run(&qualified, RelationshipTargetModeSemantics::Libxmlsec1).unwrap(),
        expected.as_bytes()
    );
    let both =
        format!("Id=\"rId1\" rel:Id=\"other\" Type=\"{kind}\" Target=\"a\" rel:Target=\"b\"");
    assert_eq!(
        run(&both, RelationshipTargetModeSemantics::Libxmlsec1).unwrap(),
        expected.as_bytes()
    );
    let error = run(&qualified, RelationshipTargetModeSemantics::Specification)
        .expect_err("the schema has no qualified Relationship attributes");
    assert!(
        error.contains("unexpected Relationships part attribute"),
        "{error}"
    );
}

#[test]
fn node_set_input_to_relationship_needs_the_implicit_c14n_permission() {
    // The Relationship transform renders a node-set input with inclusive
    // C14N 1.0 before it reads the part, as an XSLT step does (XMLDSig 1.1
    // section 4.4.3.2), so that algorithm runs and must be admitted even
    // though every explicit transform is.
    use xml_sec::policy::PolicyViolation;
    use xml_sec::xmldsig::{SigningError, XPathExpression};
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let part = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let resources =
        std::collections::BTreeMap::from([("_rels/.rels".to_owned(), part.into_bytes())]);
    let with_comments = C14nAlgorithm::new(C14nMode::Inclusive1_0, true);
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::RsaSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("_rels/.rels")
            .transform(Transform::XPath(XPathExpression::new("true()")))
            .transform(Transform::Relationship(vec![
                RelationshipSelector::SourceId("rid".into()),
            ]))
            .transform(Transform::C14n(with_comments)),
    );
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.transforms.allowed_algorithms = Some(
        [
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            URI,
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
            "http://www.w3.org/2001/10/xml-exc-c14n#",
        ]
        .into_iter()
        .map(Into::into)
        .collect(),
    );
    let error = SignContext::new(&key)
        .policy(policy)
        .external_resources(&resources)
        .sign_with_builder("<root/>", &builder)
        .expect_err("inclusive C14N 1.0 is excluded");
    assert!(
        matches!(
            &error,
            SigningError::Policy(PolicyViolation::Algorithm { algorithm, .. })
                if algorithm == xml_sec::xmldsig::DEFAULT_IMPLICIT_C14N_URI
        ),
        "{error:?}"
    );
}

/// A part whose only relationship carries a Relationships-namespace `TargetMode`.
fn qualified_target_mode_part() -> String {
    format!(
        "<Relationships xmlns=\"{REL}\" xmlns:rel=\"{REL}\"><Relationship Id=\"rid\" rel:TargetMode=\"External\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    )
}

#[test]
fn relationship_target_mode_policy_reaches_signing_and_verification() {
    // The operation's compiled policy, not only the standalone executor,
    // decides how rel:TargetMode is read: signing and verification refuse it
    // under the specification reading and read it as TargetMode under the
    // libxmlsec1 one.
    use xml_sec::policy::RelationshipTargetModeSemantics::{Libxmlsec1, Specification};
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let key_info = X509CertificateKeyInfoWriter::from_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-cert.pem").unwrap(),
    )
    .unwrap();
    let resources = std::collections::BTreeMap::from([(
        "_rels/.rels".to_owned(),
        qualified_target_mode_part().into_bytes(),
    )]);
    let canonical = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("_rels/.rels")
                .transform(Transform::Relationship(vec![
                    RelationshipSelector::SourceId("rid".into()),
                ]))
                .transform(Transform::C14n(canonical)),
        )
        .key_info(true);
    let sign = |semantics| {
        let mut policy = SigningPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.transforms.relationship_target_mode_semantics = semantics;
        SignContext::new(&key)
            .policy(policy)
            .key_info_writer(&key_info)
            .external_resources(&resources)
            .sign_with_builder("<root/>", &builder)
    };
    let refused = sign(Specification);
    assert!(refused.is_err(), "{refused:?}");
    let signed = sign(Libxmlsec1).unwrap().output;

    let resolver = DefaultKeyResolver::default();
    let verify = |semantics| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.uris.references = UriTypeSet::ALL;
        policy.transforms.relationship_target_mode_semantics = semantics;
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .external_resources(&resources)
            .store_pre_digest(true)
            .verify(&signed)
    };
    let accepted = verify(Libxmlsec1).unwrap();
    assert_eq!(accepted.status, DsigStatus::Valid);
    let pre_digest = std::str::from_utf8(
        accepted.signed_info_references[0]
            .pre_digest_data
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        pre_digest,
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"External\" Type=\"urn:t\"></Relationship></Relationships>"
        )
    );
    let refused = verify(Specification);
    assert!(
        !matches!(&refused, Ok(result) if result.status == DsigStatus::Valid),
        "{refused:?}"
    );
}

#[test]
#[cfg(feature = "xmlenc")]
fn relationship_target_mode_policy_reaches_cipher_reference() {
    // A CipherReference's Relationship transform reads TargetMode under the
    // decryption policy, as signing and verification do.
    use xml_sec::policy::RelationshipTargetModeSemantics::{Libxmlsec1, Specification};
    let xml = format!(
        "<CipherReference xmlns=\"http://www.w3.org/2001/04/xmlenc#\" URI=\"part.rels\"><Transforms><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"{URI}\"><RelationshipReference xmlns=\"{PARAM}\" SourceId=\"rid\"/></ds:Transform><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms></CipherReference>"
    );
    let document = Document::parse(&xml).unwrap();
    let resources = std::collections::BTreeMap::from([(
        "part.rels".to_owned(),
        qualified_target_mode_part().into_bytes(),
    )]);
    let resolve = |semantics| {
        let mut policy = xml_sec::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.transforms.relationship_target_mode_semantics = semantics;
        xml_sec::xmlenc::CipherReferenceContext::new(
            &policy,
            Some(&resources),
            xml_sec::XmlBackend::default(),
            &[],
        )
        .unwrap()
        .resolve(document.root_element())
    };
    let refused = resolve(Specification);
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(
        resolve(Libxmlsec1).unwrap(),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"External\" Type=\"urn:t\"></Relationship></Relationships>"
        )
        .as_bytes()
    );
}

#[test]
#[cfg(feature = "xmlenc")]
fn the_compatible_decryption_profile_reads_target_mode_as_libxmlsec1() {
    // The C library and the xmlsec1 command decrypt under the compatible
    // profile's decryption policy, so a CipherReference's Relationship
    // transform reads rel:TargetMode there as libxmlsec1 does.
    let compiled = xml_sec::policy::PolicyCompiler::new(
        xml_sec::policy::PolicyProfile::XmlSecCompatible,
        &xml_sec::provider::RustCryptoProvider,
        None,
    )
    .unwrap();
    let mut policy = compiled.policies().decryption.clone().unwrap();
    policy.uris.references = UriTypeSet::ALL;
    let xml = format!(
        "<CipherReference xmlns=\"http://www.w3.org/2001/04/xmlenc#\" URI=\"part.rels\"><Transforms><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"{URI}\"><RelationshipReference xmlns=\"{PARAM}\" SourceId=\"rid\"/></ds:Transform><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms></CipherReference>"
    );
    let document = Document::parse(&xml).unwrap();
    let resources = std::collections::BTreeMap::from([(
        "part.rels".to_owned(),
        qualified_target_mode_part().into_bytes(),
    )]);
    let resolved = xml_sec::xmlenc::CipherReferenceContext::new(
        &policy,
        Some(&resources),
        xml_sec::XmlBackend::default(),
        &[],
    )
    .unwrap()
    .resolve(document.root_element());
    assert_eq!(
        resolved.unwrap(),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"External\" Type=\"urn:t\"></Relationship></Relationships>"
        )
        .as_bytes()
    );
}

/// The libxmlsec1 relationship vector `name` with the part it references,
/// verified cryptographically under `policy` (all reference URIs admitted).
fn verify_upstream_relationship(
    name: &str,
    part: &str,
    mut policy: VerificationPolicy,
) -> Result<DsigStatus, String> {
    let root = "tools/xmlsec1/tests/fixtures/upstream/aleksey-xmldsig-01/";
    let signed = std::fs::read_to_string(format!(
        "{root}enveloping-sha256-rsa-sha256-relationship-{name}.xml"
    ))
    .unwrap();
    let resources = std::collections::BTreeMap::from([(
        format!("relationship/{part}"),
        std::fs::read(format!("{root}relationship/{part}")).unwrap(),
    )]);
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.uris.references = UriTypeSet::ALL;
    let resolver = DefaultKeyResolver::default();
    VerifyContext::new()
        .policy(policy)
        .key_resolver(&resolver)
        .external_resources(&resources)
        .verify(&signed)
        .map(|result| result.status)
        .map_err(|error| error.to_string())
}

/// The verification policy of the libxmlsec1-compatible profile.
fn compatible_verification() -> VerificationPolicy {
    xml_sec::policy::PolicyCompiler::new(
        xml_sec::policy::PolicyProfile::XmlSecCompatible,
        &xml_sec::provider::RustCryptoProvider,
        None,
    )
    .unwrap()
    .policies()
    .verification
    .clone()
    .unwrap()
}

#[test]
fn libxmlsec1_historical_vectors_verify_under_the_selected_edition() {
    // libxmlsec1 master signed these with --relationship-legacy: each
    // verifies under the historical edition the compatible profile lets a
    // request select. Under the 2012 edition the parts whose two outputs
    // differ fail; the TargetMode part reads the same there, as the profile
    // reads a Relationships-namespace TargetMode as libxmlsec1 does.
    let historical = || {
        let mut policy = compatible_verification();
        policy
            .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
            .unwrap();
        policy
    };
    for (name, differs) in [
        ("whitespace", true),
        ("cdata", true),
        ("ns", true),
        ("targetmode", false),
    ] {
        let vector = format!("{name}-legacy");
        let part = format!("{name}-input.xml");
        assert_eq!(
            verify_upstream_relationship(&vector, &part, historical()),
            Ok(DsigStatus::Valid),
            "{name}"
        );
        let mut ecma = historical();
        ecma.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
        assert_eq!(
            verify_upstream_relationship(&vector, &part, ecma) == Ok(DsigStatus::Valid),
            !differs,
            "{name}"
        );
    }
}

#[test]
fn a_historical_chain_without_canonicalization_gives_libxmlsec1_s_raw_octets() {
    // libxmlsec1 requires nothing after its historical output and passes it
    // on raw where nothing canonicalizes it: attributes as written, the
    // default TargetMode last. The ISO editions keep requiring C14N.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Type=\"urn:t\" Target=\"a\" Id=\"x\"/></Relationships>"
    );
    let run = |policy: &VerificationPolicy| {
        let document = Document::parse("<Signature/>").unwrap();
        xml_sec::xmldsig::execute_transforms_with_policy(
            document.root_element(),
            TransformData::Binary(input.clone().into_bytes()),
            &[Transform::Relationship(vec![
                RelationshipSelector::SourceId("x".into()),
            ])],
            policy,
        )
    };
    let mut historical = compatible_verification();
    historical
        .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
        .unwrap();
    assert_eq!(
        String::from_utf8(run(&historical).expect("a raw historical output")).unwrap(),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Type=\"urn:t\" Target=\"a\" Id=\"x\" TargetMode=\"Internal\"></Relationship></Relationships>"
        )
    );
    assert!(run(&VerificationPolicy::default()).is_err());
}

#[test]
fn a_tab_in_a_relationship_iri_is_refused_in_every_profile() {
    // libxmlsec1's vector signs a part whose Type and Target hold a TAB (and
    // a CR), which no IRI contains (RFC 3987 section 2.2); the transform
    // refuses the reference in the compatible profile too, where libxmlsec1
    // escapes the TAB and verifies. The only attributes it writes that could
    // hold a TAB are these, so refusing them leaves nothing to escape.
    for policy in [compatible_verification(), VerificationPolicy::default()] {
        assert_eq!(
            verify_upstream_relationship("attr-escape-tab", "attr-escape-tab-input.xml", policy),
            Ok(DsigStatus::Invalid(
                xml_sec::xmldsig::FailureReason::ReferenceProcessingFailure { ref_index: 0 }
            ))
        );
    }
}

#[test]
fn the_compatible_profile_caps_relationship_source_ids_as_libxmlsec1() {
    // libxmlsec1 collects at most 100 SourceId selectors per transform
    // (XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS): its vector with 100 verifies and
    // the one with 101, signed validly, is refused. The canonical policy
    // bounds the selection by its work budget instead and verifies both.
    let compatible = compatible_verification();
    assert_eq!(
        compatible.resources.max_relationship_source_ids, 100,
        "the libxmlsec1 limit"
    );
    assert_eq!(
        verify_upstream_relationship("max-refs", "whitespace-input.xml", compatible.clone()),
        Ok(DsigStatus::Valid)
    );
    let refused = verify_upstream_relationship("too-many-refs", "whitespace-input.xml", compatible)
        .unwrap_err();
    assert!(
        refused.contains("relationship SourceId selectors exceeds policy maximum 100: got 101"),
        "{refused}"
    );
    assert_eq!(
        verify_upstream_relationship(
            "too-many-refs",
            "whitespace-input.xml",
            VerificationPolicy::default()
        ),
        Ok(DsigStatus::Valid)
    );
}

#[path = "common/xmlsec1.rs"]
mod xmlsec1;

fn normalize(input: &str, selectors: &str) -> Result<Vec<u8>, String> {
    let parameters = format!(
        "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><Transform Algorithm=\"{URI}\">{selectors}</Transform><Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms>"
    );
    let parameters = Document::parse(&parameters).unwrap();
    let transforms = parse_transforms(parameters.root_element()).map_err(|e| e.to_string())?;
    let document = Document::parse(input).unwrap();
    execute_transforms(
        document.root_element(),
        TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap()),
        &transforms,
    )
    .map_err(|e| e.to_string())
}

#[test]
fn relationship_transform_selects_groups_and_normalizes() {
    // SourceType selects every matching relationship, then case-sensitive Id
    // sorting and TargetMode defaulting precede the mandatory C14N step.
    let input = format!(
        "<r:Relationships xmlns:r=\"{REL}\"><r:Relationship Id=\"z\" Type=\"urn:test\" Target=\"z&amp;x\"/><r:Relationship Id=\"A\" Type=\"urn:test\" Target=\"a\"/><r:Relationship Id=\"other\" Type=\"urn:other\" Target=\"b\"/></r:Relationships>"
    );
    let selectors = format!(
        "<RelationshipsGroupReference xmlns=\"{PARAM}\" SourceType=\"URN:TEST\">metadata &amp; <![CDATA[value]]></RelationshipsGroupReference>"
    );
    let expected = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"A\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:test\"></Relationship><Relationship Id=\"z\" Target=\"z&amp;x\" TargetMode=\"Internal\" Type=\"urn:test\"></Relationship></Relationships>"
    );
    assert_eq!(normalize(&input, &selectors).unwrap(), expected.as_bytes());
}

#[test]
fn relationship_transform_2021_matches_ids_without_collapsing_them() {
    // ASCII-insensitive selection does not change xsd:ID uniqueness or ordering.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rId\" Type=\"urn:t\" Target=\"a\"/><Relationship Id=\"RID\" Type=\"urn:t\" Target=\"b\"/></Relationships>"
    );
    let selectors = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"rid\"/>");
    let output = String::from_utf8(normalize(&input, &selectors).unwrap()).unwrap();
    assert_eq!(output.matches("<Relationship ").count(), 2);
    assert!(output.find("Id=\"RID\"").unwrap() < output.find("Id=\"rId\"").unwrap());
}

#[test]
fn selectors_form_a_union_without_unicode_case_folding() {
    // 2021 folds ASCII only; repeated selectors must not duplicate a row.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"Å\" Type=\"urn:t\" Target=\"a\"/><Relationship Id=\"å\" Type=\"urn:t\" Target=\"b\"/></Relationships>"
    );
    let selectors = format!(
        "<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"Å\"/><RelationshipReference xmlns=\"{PARAM}\" SourceId=\"Å\"/>"
    );
    let expected = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"Å\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
    );
    assert_eq!(normalize(&input, &selectors).unwrap(), expected.as_bytes());
}

#[test]
fn malformed_parameters_and_canonicalization_chains_fail_before_execution() {
    // Mandatory selector syntax and C14N ordering are parse-time requirements.
    let canonical = "<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>";
    for (selectors, tail) in [
        (String::new(), canonical.to_owned()),
        (
            format!("<RelationshipReference xmlns=\"{PARAM}\"/>"),
            canonical.to_owned(),
        ),
        (
            format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\" Extra=\"y\"/>"),
            canonical.to_owned(),
        ),
        (
            format!(
                "<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"><child/></RelationshipReference>"
            ),
            canonical.to_owned(),
        ),
        (
            "<RelationshipReference SourceId=\"x\"/>".to_owned(),
            canonical.to_owned(),
        ),
        (
            format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"/>"),
            String::new(),
        ),
        (
            format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"/>"),
            "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>".to_owned(),
        ),
    ] {
        let xml = format!(
            "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><Transform Algorithm=\"{URI}\">{selectors}</Transform>{tail}</Transforms>"
        );
        let document = Document::parse(&xml).unwrap();
        assert!(
            parse_transforms(document.root_element()).is_err(),
            "accepted {xml}"
        );
    }
}

#[test]
fn external_relationship_targets_follow_selected_edition() {
    // External syntax is mandatory even when the relationship is unselected;
    // 2012 permits URI fragments, whereas 2021 specifies absolute-IRI.
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        for selected in [false, true] {
            for (target, valid) in [
                ("%ZZ", false),
                ("https://example.com/%GG", false),
                ("a b", false),
                ("//[broken]/x", false),
                ("https://host:port/x", false),
                ("1bad:x", false),
                ("a#b#c", false),
                ("a%20b", true),
                ("../a#fragment", true),
                ("//example.com/a", true),
                ("https://例え.example/役割", true),
                ("urn:part:a", true),
                ("http://[::1]:80/a", true),
                (
                    "https://example.com/a#fragment",
                    edition == OpcRelationshipEdition::Ecma2012,
                ),
            ] {
                let input = format!(
                    "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"{target}\" TargetMode=\"External\"/></Relationships>"
                );
                let document = Document::parse(&input).unwrap();
                let chain = [
                    Transform::Relationship(vec![RelationshipSelector::SourceId(
                        if selected { "x" } else { "absent" }.into(),
                    )]),
                    Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
                ];
                let mut policy = VerificationPolicy::default();
                policy.transforms.opc_relationship_edition = edition;
                let result = xml_sec::xmldsig::execute_transforms_with_policy(
                    document.root_element(),
                    TransformData::NodeSet(
                        NodeSet::entire_document_with_comments(&document).unwrap(),
                    ),
                    &chain,
                    &policy,
                );
                assert_eq!(
                    result.is_ok(),
                    valid,
                    "{edition:?} {target} selected={selected}: {result:?}"
                );
                if valid {
                    let expected = if selected {
                        format!(
                            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Target=\"{target}\" TargetMode=\"External\" Type=\"urn:t\"></Relationship></Relationships>"
                        )
                    } else {
                        format!("<Relationships xmlns=\"{REL}\"></Relationships>")
                    };
                    assert_eq!(result.unwrap(), expected.as_bytes());
                }
            }
        }
    }
}

#[test]
fn internal_relationship_target_syntax_is_not_package_resolution() {
    // ECMA-376 Part 2 §6.5.3.4 requires Internal targets to be relative;
    // selection must not hide invalid unselected relationships.
    let selectors = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"absent\"/>");
    for target in [
        "https://example.com/a",
        "urn:part:a",
        "file:/a",
        " HTTP://example.com/a ",
    ] {
        for mode in ["", " TargetMode=\"Internal\""] {
            let input = format!(
                "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"{target}\"{mode}/></Relationships>"
            );
            assert!(normalize(&input, &selectors).is_err(), "{target} {mode}");
        }
    }
    // RFC 3986 §§4.2, 5.2.2: an authority is allowed in a relative reference.
    // The encoded pack authority can equal the base's authority; only a
    // package validator with that base can decide package membership.
    for target in [
        "a",
        "../a",
        "/a",
        "//http%3a,,example.com,package/a",
        "a/b:c",
        "a%3Ab",
    ] {
        let input = format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"{target}\"/></Relationships>"
        );
        assert!(normalize(&input, &selectors).is_ok(), "{target}");
    }
    for target in ["https://example.com/a", "//example.com/a"] {
        let external = format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"{target}\" TargetMode=\"External\"/></Relationships>"
        );
        assert!(normalize(&external, &selectors).is_ok());
    }
}

#[test]
fn builder_enforces_parameter_budget_before_template_generation() {
    // A denied parameter budget must stop before copying the selector chain.
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let canonical = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .transform(Transform::Relationship(vec![
                    RelationshipSelector::SourceId("rid".into()),
                ]))
                .transform(Transform::C14n(canonical)),
        );
    let mut policy = SigningPolicy::default();
    policy.resources.max_opc_parameter_bytes = 0;
    let result = SignContext::new(&key)
        .policy(policy)
        .sign_with_builder("<root/>", &builder);
    assert!(format!("{result:?}").contains("OPC parameter bytes"));
}

#[test]
fn relationship_digest_authenticates_selected_rows_only() {
    // Editing a discarded row is allowed; editing a selected target is not.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/><Relationship Id=\"other\" Type=\"urn:t\" Target=\"b\"/></Relationships>"
    );
    let (signed, mut resources) = signed_external_part(OpcRelationshipEdition::Ecma2021, &input);
    let resolver = DefaultKeyResolver::default();
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.uris.references = UriTypeSet::ALL;
    for (old, new, expected) in [
        ("Target=\"b\"", "Target=\"c\"", DsigStatus::Valid),
        (
            "Target=\"a\"",
            "Target=\"c\"",
            DsigStatus::Invalid(xml_sec::xmldsig::FailureReason::ReferenceDigestMismatch {
                ref_index: 0,
            }),
        ),
    ] {
        resources.insert("_rels/.rels".into(), input.replace(old, new).into_bytes());
        let result = VerifyContext::new()
            .policy(policy.clone())
            .key_resolver(&resolver)
            .external_resources(&resources)
            .verify(&signed)
            .unwrap();
        assert_eq!(result.status, expected);
    }
}

#[test]
#[cfg(feature = "xmlenc")]
fn cipher_reference_uses_typed_edition_and_selected_backend_for_encoded_input() {
    // The XMLEnc adapter must share edition policy and octet decoding, not
    // silently use its own default transform configuration.
    let source = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"RID\" Type=\"urn:t\" Target=\"a\">metadata &amp; <![CDATA[данные]]></Relationship></Relationships>"
    );
    let utf16 = std::iter::once(0xfeffu16)
        .chain(source.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let xml = format!(
        "<CipherReference xmlns=\"http://www.w3.org/2001/04/xmlenc#\" URI=\"part.rels\"><Transforms><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"{URI}\"><RelationshipReference xmlns=\"{PARAM}\" SourceId=\"rid\"/></ds:Transform><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms></CipherReference>"
    );
    for backend in xml_sec::XmlBackend::available() {
        let document = Document::parse_with_backend(&xml, backend).unwrap();
        for bytes in [source.as_bytes().to_vec(), utf16.clone()] {
            let resources = std::collections::BTreeMap::from([("part.rels".into(), bytes)]);
            for edition in [
                OpcRelationshipEdition::Ecma2012,
                OpcRelationshipEdition::Ecma2021,
            ] {
                let mut policy = xml_sec::policy::DecryptionPolicy::default();
                policy.uris.references = UriTypeSet::ALL;
                policy.transforms.opc_relationship_edition = edition;
                let context = xml_sec::xmlenc::CipherReferenceContext::new(
                    &policy,
                    Some(&resources),
                    backend,
                    &[],
                )
                .unwrap();
                let output = context.resolve(document.root_element()).unwrap();
                let expected = if edition == OpcRelationshipEdition::Ecma2012 {
                    format!("<Relationships xmlns=\"{REL}\"></Relationships>")
                } else {
                    format!(
                        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"RID\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
                    )
                };
                assert_eq!(output, expected.as_bytes(), "{backend:?} {edition:?}");
            }
        }
    }
}

#[test]
fn authenticated_manifest_uses_the_same_relationship_contract() {
    // Digest filling inside an authenticated Manifest must precede its parent
    // SignedInfo digest and use the operation's edition without another knob.
    use xml_sec::policy::ManifestProcessing;
    use xml_sec::xmldsig::{SigningKey, SigningPublicKeyInfo, VerificationKey};
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let SigningPublicKeyInfo::Rsa { spki_der, .. } = key.public_key_info().unwrap() else {
        panic!("RSA fixture")
    };
    let verification_key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: spki_der,
        certificate_der: None,
        name: None,
    };
    let template = format!(
        "<root><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#manifest\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><ds:Manifest Id=\"manifest\"><ds:Reference URI=\"part.rels\"><ds:Transforms><ds:Transform Algorithm=\"{URI}\"><RelationshipReference xmlns=\"{PARAM}\" SourceId=\"rid\"/></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"
    );
    let part = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"RID\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let resources = std::collections::BTreeMap::from([("part.rels".into(), part.into_bytes())]);
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        let mut signing = SigningPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..SigningPolicy::default()
        };
        signing.uris.references = UriTypeSet::ALL;
        signing.transforms.opc_relationship_edition = edition;
        let signed = SignContext::new(&key)
            .policy(signing)
            .external_resources(&resources)
            .sign_template(&template)
            .unwrap()
            .output;
        let mut verification = VerificationPolicy {
            manifest_processing: ManifestProcessing::Process,
            ..VerificationPolicy::default()
        };
        verification.uris.references = UriTypeSet::ALL;
        verification.transforms.opc_relationship_edition = edition;
        let result = VerifyContext::new()
            .policy(verification)
            .key(&verification_key)
            .external_resources(&resources)
            .verify(&signed)
            .unwrap();
        assert_eq!(result.status, DsigStatus::Valid);
        assert_eq!(result.manifest_references.len(), 1);
        assert_eq!(result.manifest_references[0].status, DsigStatus::Valid);
        // The audit records the Manifest processing and its caller-supplied part.
        for decision in [
            xml_sec::policy::PolicyDecision::Manifests(ManifestProcessing::Process),
            xml_sec::policy::PolicyDecision::Uri {
                role: xml_sec::policy::UriRole::ManifestReference,
                class: xml_sec::xmldsig::UriClass::External,
            },
        ] {
            assert!(result.policy.decisions.contains(&decision), "{decision:?}");
        }
    }
}

#[test]
fn mce_depth_boundaries_keep_one_semantic_contract() {
    // Attacker-controlled depth must not change MCE selection semantics.
    let selector = format!("<RelationshipsGroupReference xmlns=\"{PARAM}\" SourceType=\"urn:t\"/>");
    for depth in [126, 127, 128, 129, 130] {
        let input = format!(
            "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:extension\" mc:Ignorable=\"u\" mc:ProcessContent=\"u:wrapper\">{}<Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/>{}</Relationships>",
            "<u:wrapper>".repeat(depth),
            "</u:wrapper>".repeat(depth)
        );
        let expected = format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
        );
        assert_eq!(
            normalize(&input, &selector).unwrap(),
            expected.as_bytes(),
            "depth {depth}"
        );
    }
}

#[test]
fn relationship_transform_rejects_duplicate_ids_even_when_unselected() {
    // Schema validation covers the complete post-MCE part, not just selected rows.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/><Relationship Id=\"x\" Type=\"urn:t\" Target=\"b\"/></Relationships>"
    );
    let selectors = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"absent\"/>");
    assert!(
        normalize(&input, &selectors)
            .unwrap_err()
            .contains("duplicate")
    );
}

#[test]
fn relationship_transform_preserves_processing_instructions() {
    // Part 2 §10.6 removes text and comments, not processing instructions.
    let input = format!(
        "<?before test?><Relationships xmlns=\"{REL}\"><?inside test?><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"><?child test?></Relationship></Relationships><?after test?>"
    );
    let selectors = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"/>");
    let output = String::from_utf8(normalize(&input, &selectors).unwrap()).unwrap();
    assert!(output.starts_with("<?before test?>\n<Relationships"));
    assert!(output.contains("<?inside test?>"));
    assert!(output.contains("<?child test?>"));
    assert!(output.ends_with("</Relationships>\n<?after test?>"));
}

#[test]
fn relationship_transform_processes_mce_selected_and_ignored_branches() {
    // MustUnderstand in discarded branches must not affect processing.
    let input = format!(
        "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:unknown\" xmlns:r=\"{REL}\" mc:Ignorable=\"u\"><u:ignored mc:MustUnderstand=\"u\"><invalid/></u:ignored><mc:AlternateContent><mc:Choice Requires=\"u\" mc:MustUnderstand=\"u\"><invalid/></mc:Choice><mc:Choice Requires=\"r\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/></mc:Choice><mc:Fallback><invalid/></mc:Fallback></mc:AlternateContent></Relationships>"
    );
    let selectors = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"/>");
    let output = String::from_utf8(normalize(&input, &selectors).unwrap()).unwrap();
    assert!(output.contains("Id=\"x\""));
    assert!(!output.contains("mc:"));
}

fn signed_external_part(
    edition: OpcRelationshipEdition,
    input: &str,
) -> (String, std::collections::BTreeMap<String, Vec<u8>>) {
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let key_info = X509CertificateKeyInfoWriter::from_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-cert.pem").unwrap(),
    )
    .unwrap();
    let resources =
        std::collections::BTreeMap::from([("_rels/.rels".to_owned(), input.as_bytes().to_vec())]);
    let canonical = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("_rels/.rels")
                .transform(Transform::Relationship(vec![
                    RelationshipSelector::SourceId("rid".into()),
                ]))
                .transform(Transform::C14n(canonical)),
        )
        .key_info(true);
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.transforms.opc_relationship_edition = edition;
    let signed = SignContext::new(&key)
        .policy(policy)
        .key_info_writer(&key_info)
        .external_resources(&resources)
        .sign_with_builder("<root/>", &builder)
        .unwrap()
        .output;
    (signed, resources)
}

#[test]
fn typed_edition_policy_reaches_signing_and_verification_without_fallback() {
    // A trusted edition choice affects the digest; verification must not retry
    // another edition to make a mismatched signature appear valid.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"RID\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let resolver = DefaultKeyResolver::default();
    for edition in [
        OpcRelationshipEdition::Ecma2012,
        OpcRelationshipEdition::Ecma2021,
    ] {
        let (signed, resources) = signed_external_part(edition, &input);
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.uris.references = UriTypeSet::ALL;
        policy.transforms.opc_relationship_edition = edition;
        let result = VerifyContext::new()
            .policy(policy.clone())
            .key_resolver(&resolver)
            .external_resources(&resources)
            .store_pre_digest(true)
            .verify(&signed)
            .unwrap();
        assert_eq!(result.status, DsigStatus::Valid);
        let pre_digest = std::str::from_utf8(
            result.signed_info_references[0]
                .pre_digest_data
                .as_ref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            pre_digest.contains("Id=\"RID\""),
            edition == OpcRelationshipEdition::Ecma2021
        );
        policy.transforms.opc_relationship_edition = match edition {
            OpcRelationshipEdition::Ecma2012 => OpcRelationshipEdition::Ecma2021,
            OpcRelationshipEdition::Ecma2021 => OpcRelationshipEdition::Ecma2012,
            OpcRelationshipEdition::XmlSecHistorical => unreachable!("only the ECMA editions"),
        };
        let mismatch = VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .external_resources(&resources)
            .verify(&signed)
            .unwrap();
        assert_ne!(mismatch.status, DsigStatus::Valid);
    }
}

#[test]
fn opc_workspace_limit_is_enforced_in_public_verification() {
    // Zero workspace must stop normalization before any digest computation.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let (signed, resources) = signed_external_part(OpcRelationshipEdition::Ecma2021, &input);
    let resolver = DefaultKeyResolver::default();
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_opc_workspace_bytes = 0;
    let result = VerifyContext::new()
        .policy(policy)
        .key_resolver(&resolver)
        .external_resources(&resources)
        .verify(&signed);
    assert!(format!("{result:?}").contains("OPC workspace bytes"));
}

#[test]
fn invalid_relationship_shapes_and_mce_are_rejected() {
    // Schema/MCE failures must remain failures even when no selector matches.
    let selector = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"none\"/>");
    for content in [
        "<Relationship Id=\"x\" Target=\"a\"/>",
        "<Relationship Id=\"x\" Type=\"relative/type\" Target=\"a\"/>",
        "<Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\" TargetMode=\"invalid\"/>",
        "<Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\" Extra=\"value\"/>",
        "<Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"><Relationship/></Relationship>",
        "<mc:AlternateContent><mc:Fallback/></mc:AlternateContent>",
        "<mc:AlternateContent><mc:Choice Requires=\"unbound\"/></mc:AlternateContent>",
        "<Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\" mc:MustUnderstand=\"u\"/>",
    ] {
        let input = format!(
            "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:unknown\">{content}</Relationships>"
        );
        assert!(normalize(&input, &selector).is_err(), "accepted {content}");
    }
}

#[test]
fn mce_process_content_resolves_prefixes_at_declaration_scope() {
    // A descendant prefix rebind must not change an inherited ProcessContent rule.
    let input = format!(
        "<Relationships xmlns=\"{REL}\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" xmlns:u=\"urn:extension\" mc:Ignorable=\"u\" mc:ProcessContent=\"u:wrapper\"><u:wrapper xmlns:u=\"urn:other\" xmlns:e=\"urn:extension\"><invalid/></u:wrapper><e:wrapper xmlns:e=\"urn:extension\"><Relationship Id=\"x\" Type=\"urn:t\" Target=\"a\"/></e:wrapper></Relationships>"
    );
    // The rebound u:wrapper is not ignorable: it must be rejected, rather than
    // inheriting the declaration's lexical prefix as if it identified a URI.
    let selector = format!("<RelationshipReference xmlns=\"{PARAM}\" SourceId=\"x\"/>");
    assert!(normalize(&input, &selector).is_err());
    let valid = input.replace(
        "<u:wrapper xmlns:u=\"urn:other\" xmlns:e=\"urn:extension\"><invalid/></u:wrapper>",
        "",
    );
    assert!(
        String::from_utf8(normalize(&valid, &selector).unwrap())
            .unwrap()
            .contains("Id=\"x\"")
    );
}

#[test]
fn relationship_signatures_interoperate_reciprocally_with_xmlsec1() {
    // Use the shared 2012 contract; SourceType and 2021 selection are separately
    // proven against the specification, since libxmlsec1 omits SourceType.
    if !xmlsec1::is_available() {
        eprintln!("{}", xmlsec1::skip_reason());
        return;
    }
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/><Relationship Id=\"other\" Type=\"urn:t\" Target=\"b\"/></Relationships>"
    );
    let (signed, resources) = signed_external_part(OpcRelationshipEdition::Ecma2012, &input);
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("_rels")).unwrap();
    std::fs::write(directory.path().join("_rels/.rels"), input).unwrap();
    std::fs::write(directory.path().join("signed.xml"), signed).unwrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let certificate = root.join("tests/fixtures/keys/rsa/rsa-2048-cert.pem");
    let key = root.join("tests/fixtures/keys/rsa/rsa-2048-key.pem");
    // xmlsec1 refuses a Reference to another file unless its URI kinds are
    // enabled; the donor's own relationship recipes enable them all.
    let verified = xmlsec1::command()
        .current_dir(directory.path())
        .args([
            "--verify",
            "--lax-key-search",
            "--enabled-reference-uris",
            "any",
        ])
        .arg("--pubkey-cert-pem")
        .arg(&certificate)
        .arg("signed.xml")
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let signed_by_oracle = xmlsec1::command()
        .current_dir(directory.path())
        .args([
            "--sign",
            "--lax-key-search",
            "--enabled-reference-uris",
            "any",
        ])
        .arg("--privkey-pem")
        .arg(format!("{},{}", key.display(), certificate.display()))
        .args(["--output", "oracle.xml", "signed.xml"])
        .output()
        .unwrap();
    assert!(
        signed_by_oracle.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_by_oracle.stderr)
    );
    let oracle_xml = std::fs::read_to_string(directory.path().join("oracle.xml")).unwrap();
    let resolver = DefaultKeyResolver::default();
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.uris.references = UriTypeSet::ALL;
    policy.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
    assert_eq!(
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .external_resources(&resources)
            .verify(&oracle_xml)
            .unwrap()
            .status,
        DsigStatus::Valid
    );
}

#[test]
fn upstream_office_relationship_fixture_signs_and_verifies() {
    // This exact upstream Office-shaped vector exercises template signing and
    // original relative resource identity, rather than a hand-picked row copy.
    let root = "tools/xmlsec1/tests/fixtures/upstream/aleksey-xmldsig-01/";
    let template = std::fs::read_to_string(format!(
        "{root}enveloping-sha256-rsa-sha256-relationship.tmpl"
    ))
    .unwrap();
    let part = std::fs::read(format!("{root}relationship/xml-base-input.xml")).unwrap();
    let resources =
        std::collections::BTreeMap::from([("relationship/xml-base-input.xml".to_owned(), part)]);
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let key_info = X509CertificateKeyInfoWriter::from_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-cert.pem").unwrap(),
    )
    .unwrap();
    let mut signing = SigningPolicy::default();
    signing.uris.references = UriTypeSet::ALL;
    signing.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
    let signed = SignContext::new(&key)
        .policy(signing)
        .key_info_writer(&key_info)
        .external_resources(&resources)
        .sign_template(&template)
        .unwrap()
        .output;
    let resolver = DefaultKeyResolver::default();
    let mut verification = VerificationPolicy::default();
    verification.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    verification.uris.references = UriTypeSet::ALL;
    verification.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
    let result = VerifyContext::new()
        .policy(verification)
        .key_resolver(&resolver)
        .external_resources(&resources)
        .store_pre_digest(true)
        .verify(&signed)
        .unwrap();
    assert_eq!(result.status, DsigStatus::Valid);
    let bytes = result.signed_info_references[0]
        .pre_digest_data
        .as_ref()
        .unwrap();
    let xml = std::str::from_utf8(bytes).unwrap();
    assert_eq!(xml.matches("<Relationship ").count(), 1);
    assert!(xml.contains("Id=\"rId1\""));
}
