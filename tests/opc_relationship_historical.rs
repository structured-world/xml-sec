//! libxmlsec1's historical OPC Relationship output through the public
//! operations: a request selects it only where the policy lists it.

#![cfg(all(feature = "xmldsig-sign", feature = "c14n"))]

#[path = "common/xmlsec1.rs"]
mod xmlsec1;

use xml_sec::Document;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{
    OpcRelationshipEdition, PolicyViolation, RequestSelections, SigningPolicy, VerificationPolicy,
    VerificationTrustMode,
};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigStatus, NodeSet, ReferenceBuilder,
    RelationshipSelector, RsaSigningKey, SignContext, SignatureAlgorithm, SignatureBuilder,
    Transform, TransformData, UriTypeSet, VerifyContext, X509CertificateKeyInfoWriter,
};

const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

/// A part whose historical output differs from the normalized one in every
/// way libxmlsec1 release and master write alike: white space, a comment,
/// an instruction, a foreign first declaration and a foreign element.
fn part() -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns:foo=\"urn:f\" xmlns=\"{REL}\">\n  <!-- c -->\n  <?pi data?>\n  <foo:x/>\n  <Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/>\n  <Relationship Id=\"other\" Type=\"urn:t\" Target=\"b\"/>\n</Relationships>\n"
    )
}

fn listing<P>(policy: &mut P, list: impl FnOnce(&mut P)) -> &mut P {
    list(policy);
    policy
}

fn historical_verification() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.request_selections.opc_relationship_editions =
        std::collections::BTreeSet::from([OpcRelationshipEdition::XmlSecHistorical]);
    policy
        .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
        .unwrap();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.uris.references = UriTypeSet::ALL;
    policy
}

fn sign_part(edition: OpcRelationshipEdition, input: &str) -> String {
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
    listing(&mut policy, |policy| {
        policy.request_selections = RequestSelections::libxmlsec1();
    })
    .select_opc_relationship_edition(edition)
    .unwrap();
    SignContext::new(&key)
        .policy(policy)
        .key_info_writer(&key_info)
        .external_resources(&resources)
        .sign_with_builder("<root/>", &builder)
        .unwrap()
        .output
}

fn verify(signed: &str, input: &str, policy: VerificationPolicy) -> DsigStatus {
    let resources =
        std::collections::BTreeMap::from([("_rels/.rels".to_owned(), input.as_bytes().to_vec())]);
    let resolver = DefaultKeyResolver::default();
    VerifyContext::new()
        .policy(policy)
        .key_resolver(&resolver)
        .external_resources(&resources)
        .verify(signed)
        .unwrap()
        .status
}

#[test]
fn a_request_selects_the_historical_edition_only_where_the_policy_lists_it() {
    // The default policies list no selection: a request asking for the
    // historical output is refused with the typed violation, in every
    // operation. The libxmlsec1-compatible profile lists it.
    let refused = |result: Result<(), PolicyViolation>| {
        matches!(
            result,
            Err(PolicyViolation::RequestSelection {
                setting: "opc_relationship_edition"
            })
        )
    };
    let historical = OpcRelationshipEdition::XmlSecHistorical;
    assert!(refused(
        VerificationPolicy::default().select_opc_relationship_edition(historical)
    ));
    assert!(refused(
        SigningPolicy::default().select_opc_relationship_edition(historical)
    ));
    #[cfg(feature = "xmlenc")]
    assert!(refused(
        xml_sec::policy::DecryptionPolicy::default().select_opc_relationship_edition(historical)
    ));
    let compiled = xml_sec::policy::PolicyCompiler::new(
        xml_sec::policy::PolicyProfile::XmlSecCompatible,
        &xml_sec::provider::RustCryptoProvider,
        None,
    )
    .unwrap();
    let policies = compiled.policies();
    let mut verification = policies.verification.clone().unwrap();
    verification
        .select_opc_relationship_edition(historical)
        .unwrap();
    assert_eq!(verification.transforms.opc_relationship_edition, historical);
    policies
        .signing
        .clone()
        .unwrap()
        .select_opc_relationship_edition(historical)
        .unwrap();
    #[cfg(feature = "xmlenc")]
    policies
        .decryption
        .clone()
        .unwrap()
        .select_opc_relationship_edition(historical)
        .unwrap();
    // A strict profile does not list it either.
    let strict = xml_sec::policy::PolicyCompiler::new(
        xml_sec::policy::PolicyProfile::Modern,
        &xml_sec::provider::RustCryptoProvider,
        None,
    )
    .unwrap();
    assert!(refused(
        strict
            .policies()
            .verification
            .clone()
            .unwrap()
            .select_opc_relationship_edition(historical)
    ));
}

#[test]
fn signing_digests_the_historical_output_it_selected() {
    // A signature made under the historical edition verifies under it and
    // not under the 2012 edition.
    let input = part();
    let signed = sign_part(OpcRelationshipEdition::XmlSecHistorical, &input);
    assert_eq!(
        verify(&signed, &input, historical_verification()),
        DsigStatus::Valid
    );
    let mut ecma = historical_verification();
    ecma.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
    assert_ne!(verify(&signed, &input, ecma), DsigStatus::Valid);
}

#[test]
fn a_node_set_input_is_the_whole_document_as_written() {
    // libxmlsec1 serializes the whole document it is given, so a node set
    // reaches the historical output unconverted, comments included, and only
    // as a whole document.
    let input = part();
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceId("rid".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    let policy = historical_verification();
    let from_octets = {
        let signature = Document::parse("<Signature/>").unwrap();
        xml_sec::xmldsig::execute_transforms_with_policy(
            signature.root_element(),
            TransformData::Binary(input.clone().into_bytes()),
            &chain,
            &policy,
        )
        .unwrap()
    };
    let document = Document::parse(&input).unwrap();
    let whole = NodeSet::entire_document_without_comments(&document).unwrap();
    let from_nodes = xml_sec::xmldsig::execute_transforms_with_policy(
        document.root_element(),
        TransformData::NodeSet(whole),
        &chain,
        &policy,
    )
    .unwrap();
    assert_eq!(from_nodes, from_octets);
    assert!(
        String::from_utf8(from_nodes.clone())
            .unwrap()
            .contains("<comment></comment>")
    );
    let part = NodeSet::subtree(document.root_element()).unwrap();
    let refused = xml_sec::xmldsig::execute_transforms_with_policy(
        document.root_element(),
        TransformData::NodeSet(part),
        &chain,
        &policy,
    );
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.to_string().contains("whole document")),
        "{refused:?}"
    );
}

#[test]
fn a_prefixed_foreign_attribute_survives_the_canonicalization() {
    // The output never declares an attribute's prefix; libxmlsec1's parser
    // keeps such an attribute by its qualified name, so the chain's
    // canonicalization writes it rather than refusing the part.
    let input = format!(
        "<Relationships xmlns:f=\"urn:f\" xmlns=\"{REL}\"><f:x f:a=\"1\"/><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let signature = Document::parse("<Signature/>").unwrap();
    let output = xml_sec::xmldsig::execute_transforms_with_policy(
        signature.root_element(),
        TransformData::Binary(input.into_bytes()),
        &[
            Transform::Relationship(vec![RelationshipSelector::SourceId("rid".into())]),
            Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
        ],
        &historical_verification(),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "<Relationships xmlns=\"urn:f\"><x f:a=\"1\"></x><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
    );
}

#[test]
fn the_output_is_charged_once_to_the_canonicalization_limit() {
    // The historical output is the canonicalization's output: a limit of
    // exactly its length admits it, one byte less refuses it.
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceId("rid".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    let signature = Document::parse("<Signature/>").unwrap();
    let run = |limit: usize| {
        let mut policy = historical_verification();
        policy.resources.max_canonicalized_bytes = limit;
        xml_sec::xmldsig::execute_transforms_with_policy(
            signature.root_element(),
            TransformData::Binary(input.clone().into_bytes()),
            &chain,
            &policy,
        )
    };
    let length = run(1 << 20).unwrap().len();
    assert_eq!(run(length).unwrap().len(), length);
    assert!(run(length - 1).is_err());
}

#[test]
fn keeping_the_signing_input_charges_nothing_more() {
    // The output was charged as canonical output while written: the least
    // canonicalization limit that computes a signing's Reference inputs also
    // computes them when the operation keeps them.
    let input = part();
    let template = sign_part(OpcRelationshipEdition::XmlSecHistorical, &input);
    let resources =
        std::collections::BTreeMap::from([("_rels/.rels".to_owned(), input.as_bytes().to_vec())]);
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let computes = |limit: usize, kept: xml_sec::xmldsig::KeptInputs| {
        let mut policy = SigningPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.request_selections = RequestSelections::libxmlsec1();
        policy
            .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
            .unwrap();
        policy.resources.max_canonicalized_bytes = limit;
        let mut document = xml_sec::XmlDocument::parse(&template).unwrap();
        SignContext::new(&key)
            .policy(policy)
            .external_resources(&resources)
            .reference_inputs(&mut document, kept)
            .is_ok()
    };
    let none = xml_sec::xmldsig::KeptInputs::NONE;
    let (mut low, mut high) = (0, 1 << 20);
    while low < high {
        let middle = low + (high - low) / 2;
        if computes(middle, none) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    assert!(
        computes(low, none.with_signed_info_references()),
        "least limit {low}"
    );
}

#[test]
#[cfg(feature = "xmlenc")]
fn a_cipher_reference_reaches_the_historical_output_through_its_selection() {
    // The decryption policy of the compatible profile lists the selection, so
    // a CipherReference's Relationship transform writes the historical output.
    let compiled = xml_sec::policy::PolicyCompiler::new(
        xml_sec::policy::PolicyProfile::XmlSecCompatible,
        &xml_sec::provider::RustCryptoProvider,
        None,
    )
    .unwrap();
    let mut policy = compiled.policies().decryption.clone().unwrap();
    policy.uris.references = UriTypeSet::ALL;
    policy
        .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
        .unwrap();
    let xml = "<CipherReference xmlns=\"http://www.w3.org/2001/04/xmlenc#\" URI=\"part.rels\"><Transforms><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://schemas.openxmlformats.org/package/2006/RelationshipTransform\"><RelationshipReference xmlns=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" SourceId=\"rid\"/></ds:Transform><ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms></CipherReference>";
    let document = Document::parse(xml).unwrap();
    let input = format!(
        "<Relationships xmlns=\"{REL}\"><!--c--><Relationship Id=\"rid\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let resources =
        std::collections::BTreeMap::from([("part.rels".to_owned(), input.into_bytes())]);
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
            "<Relationships xmlns=\"{REL}\"><comment></comment><Relationship Id=\"rid\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
        )
        .as_bytes()
    );
}

#[test]
fn historical_signatures_interoperate_reciprocally_with_xmlsec1() {
    // libxmlsec1 verifies our historical signature with --relationship-legacy
    // and not without it, and we verify the one it makes.
    if !xmlsec1::is_available() {
        eprintln!("{}", xmlsec1::skip_reason());
        return;
    }
    let input = part();
    let signed = sign_part(OpcRelationshipEdition::XmlSecHistorical, &input);
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("_rels")).unwrap();
    std::fs::write(directory.path().join("_rels/.rels"), &input).unwrap();
    std::fs::write(directory.path().join("signed.xml"), &signed).unwrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let certificate = root.join("tests/fixtures/keys/rsa/rsa-2048-cert.pem");
    let key = root.join("tests/fixtures/keys/rsa/rsa-2048-key.pem");
    let oracle_verifies = |historical: bool| {
        let mut command = xmlsec1::command();
        command.current_dir(directory.path()).args([
            "--verify",
            "--lax-key-search",
            "--enabled-reference-uris",
            "any",
        ]);
        if historical {
            command.arg("--relationship-legacy");
        }
        command
            .arg("--pubkey-cert-pem")
            .arg(&certificate)
            .arg("signed.xml")
            .output()
            .unwrap()
    };
    let verified = oracle_verifies(true);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(!oracle_verifies(false).status.success());
    let signed_by_oracle = xmlsec1::command()
        .current_dir(directory.path())
        .args([
            "--sign",
            "--relationship-legacy",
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
    assert_eq!(
        verify(&oracle_xml, &input, historical_verification()),
        DsigStatus::Valid
    );
}
