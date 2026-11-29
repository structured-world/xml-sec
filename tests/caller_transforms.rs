//! Caller transforms run as steps of a Reference chain: resolved by algorithm
//! and element, admitted by the operation's policy, fed the implicit C14N of a
//! node set, and failing the operation with their own error.
#![cfg(all(feature = "xmldsig", feature = "xmldsig-sign", feature = "rustcrypto"))]

use xml_sec::policy::VerificationPolicy;
use xml_sec::xmldsig::caller::{
    CallerAllowance, CallerData, CallerDataKind, CallerElement, CallerInput, CallerTransform,
    CallerTransformError, CallerTransformShape, CallerTransforms,
};
use xml_sec::xmldsig::{
    DigestAlgorithm, DsigStatus, HmacSigningKey, HmacVerificationKey, SignContext,
    SignatureAlgorithm, SigningKey as _, VerifyContext, compute_digest,
};

const REVERSE: &str = "urn:test:reverse";
const SECRET: [u8; 32] = [0x61; 32];

/// Reverses its octets, or fails when told to.
struct Reverse {
    fail: bool,
}

impl CallerTransform for Reverse {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        if self.fail {
            return Err(CallerTransformError {
                algorithm: REVERSE.to_owned(),
                reason: "refused by the test".to_owned(),
            });
        }
        let CallerInput::Octets(bytes) = input else {
            panic!("the step declared octet input");
        };
        Ok(CallerData::Octets(bytes.iter().rev().copied().collect()))
    }
}

/// One registered algorithm; `resolves` says whether an element finds it.
struct Registry {
    reverse: Reverse,
    resolves: bool,
}

impl Registry {
    fn new() -> Self {
        Self {
            reverse: Reverse { fail: false },
            resolves: true,
        }
    }
}

impl CallerTransforms for Registry {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        vec![(
            REVERSE.to_owned(),
            CallerTransformShape {
                input: CallerDataKind::Octets,
                output: CallerDataKind::Octets,
            },
        )]
    }

    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform> {
        // The element the step was read from, which holds its parameters.
        assert_eq!(transform.node.tag_name().name(), "Transform");
        assert_eq!(transform.node.attribute("Algorithm"), Some(REVERSE));
        (self.resolves && algorithm == REVERSE).then_some(&self.reverse as &dyn CallerTransform)
    }
}

/// A document whose one Reference names `#d` through the reverse step,
/// signed with HMAC-SHA256; `digested` is what the digest covers.
fn signed(digested: &[u8]) -> String {
    let digest = encode(&compute_digest(DigestAlgorithm::Sha256, digested));
    let signed_info = format!(
        concat!(
            r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"></SignatureMethod>"#,
            r##"<Reference URI="#d"><Transforms><Transform Algorithm="{REVERSE}"></Transform></Transforms>"##,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>"#,
            r#"<DigestValue>{digest}</DigestValue></Reference></SignedInfo>"#
        ),
        REVERSE = REVERSE,
        digest = digest
    );
    // Exclusive C14N writes SignedInfo in the document as written here.
    let value = HmacSigningKey::new(SECRET.to_vec())
        .expect("test key")
        .sign(SignatureAlgorithm::HmacSha256, signed_info.as_bytes())
        .expect("HMAC");
    let in_document = signed_info.replace(r#" xmlns="http://www.w3.org/2000/09/xmldsig#""#, "");
    format!(
        concat!(
            r#"<root><data Id="d">hello</data>"#,
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">{signed_info}"#,
            r#"<SignatureValue>{value}</SignatureValue></Signature></root>"#
        ),
        signed_info = in_document,
        value = encode(&value)
    )
}

fn encode(bytes: &[u8]) -> String {
    structured_base64::STANDARD
        .encode(bytes)
        .expect("test encoding")
}

/// The reversed inclusive C14N of the referenced element.
fn reversed_element() -> Vec<u8> {
    br#"<data Id="d">hello</data>"#.iter().rev().copied().collect()
}

fn verify(
    xml: &str,
    registry: Option<&Registry>,
    policy: VerificationPolicy,
) -> Result<DsigStatus, String> {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let mut context = VerifyContext::new().policy(policy).key(&key);
    if let Some(registry) = registry {
        context = context.caller_transforms(registry);
    }
    context
        .verify(xml)
        .map(|result| result.status)
        .map_err(|error| error.to_string())
}

/// The step runs over the implicit C14N of the node set and its output is
/// what the digest covers: the signature verifies.
#[test]
fn a_caller_step_digests_its_output() {
    let registry = Registry::new();
    assert_eq!(
        verify(
            &signed(&reversed_element()),
            Some(&registry),
            VerificationPolicy::default()
        ),
        Ok(DsigStatus::Valid)
    );
}

/// The digest of the untransformed element no longer matches once the step
/// runs, so the step's output, not its input, is digested.
#[test]
fn a_digest_of_the_input_does_not_match() {
    let registry = Registry::new();
    let status = verify(
        &signed(br#"<data Id="d">hello</data>"#),
        Some(&registry),
        VerificationPolicy::default(),
    )
    .expect("verification completes");
    assert!(matches!(status, DsigStatus::Invalid(_)), "{status:?}");
}

/// Without caller transforms the algorithm stays unknown to the core.
#[test]
fn an_unregistered_algorithm_is_unsupported() {
    let result = verify(
        &signed(&reversed_element()),
        None,
        VerificationPolicy::default(),
    );
    let message = format!("{result:?}");
    assert!(message.contains(REVERSE), "{message}");
    assert_ne!(result, Ok(DsigStatus::Valid));
}

/// A policy that does not admit the algorithm refuses it, registered or not.
#[test]
fn the_policy_decides_admission() {
    let registry = Registry::new();
    let mut policy = VerificationPolicy::default();
    policy.transforms.allowed_algorithms = Some(
        ["http://www.w3.org/2001/10/xml-exc-c14n#".to_owned()]
            .into_iter()
            .collect(),
    );
    let result = verify(&signed(&reversed_element()), Some(&registry), policy);
    assert_ne!(result, Ok(DsigStatus::Valid));
    assert!(format!("{result:?}").contains(REVERSE), "{result:?}");
}

/// A failing step fails the operation with its own reason, and an element
/// the registry does not resolve is refused as unavailable.
#[test]
fn step_failures_are_typed() {
    let failing = Registry {
        reverse: Reverse { fail: true },
        resolves: true,
    };
    let result = verify(
        &signed(&reversed_element()),
        Some(&failing),
        VerificationPolicy::default(),
    );
    assert_ne!(result, Ok(DsigStatus::Valid));
    assert!(
        format!("{result:?}").contains("refused by the test"),
        "{result:?}"
    );
    let unresolved = Registry {
        reverse: Reverse { fail: false },
        resolves: false,
    };
    let result = verify(
        &signed(&reversed_element()),
        Some(&unresolved),
        VerificationPolicy::default(),
    );
    assert_ne!(result, Ok(DsigStatus::Valid));
    assert!(
        format!("{result:?}").contains("not available"),
        "{result:?}"
    );
}

/// Signing runs the step as verification does: the digest written covers the
/// step's output, and the signature verifies through the same registry.
#[test]
fn signing_digests_the_step_output() {
    let template = concat!(
        r#"<root><data Id="d">hello</data>"#,
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#d"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"##,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
    );
    let registry = Registry::new();
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let document = SignContext::new(&signer)
        .caller_transforms(&registry)
        .sign_template(template)
        .expect("signing runs the caller step")
        .output;
    let digest = encode(&compute_digest(
        DigestAlgorithm::Sha256,
        &reversed_element(),
    ));
    assert!(
        document.contains(&format!("<DigestValue>{digest}</DigestValue>")),
        "{document}"
    );
    assert_eq!(
        verify(&document, Some(&registry), VerificationPolicy::default()),
        Ok(DsigStatus::Valid)
    );
    // Without the registry the template's algorithm is unknown.
    assert!(SignContext::new(&signer).sign_template(template).is_err());
}

/// Hands its node set on unchanged.
struct PassNodes;

impl CallerTransform for PassNodes {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        let CallerInput::NodeSet(nodes) = input else {
            panic!("the step declared node-set input");
        };
        Ok(CallerData::NodeSet(Box::new(nodes.to_vec())))
    }
}

/// One node-set algorithm, `urn:test:reverse` in the documents above.
struct NodeSetRegistry(PassNodes);

impl CallerTransforms for NodeSetRegistry {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        vec![(
            REVERSE.to_owned(),
            CallerTransformShape {
                input: CallerDataKind::NodeSet,
                output: CallerDataKind::NodeSet,
            },
        )]
    }

    fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        Some(&self.0)
    }
}

/// A node set crosses as nodes of the caller's tree: a parsed document has
/// none, so a node-set step is refused rather than handed other nodes.
#[test]
fn a_node_set_step_needs_a_tree_backed_document() {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let registry = NodeSetRegistry(PassNodes);
    let result = VerifyContext::new()
        .key(&key)
        .caller_transforms(&registry)
        .verify(&signed(&reversed_element()));
    let message = format!("{result:?}");
    assert!(result.is_err(), "{message}");
    assert!(message.contains("CallerNodeSetUnavailable"), "{message}");
}

/// A `CipherReference` chain runs the step too: the resource holds the
/// ciphertext reversed, and the step restores it before decryption.
#[cfg(feature = "xmlenc")]
#[test]
fn a_cipher_reference_runs_the_step() {
    use std::collections::BTreeMap;
    use xml_sec::policy::DecryptionPolicy;
    use xml_sec::xmldsig::UriTypeSet;
    use xml_sec::xmlenc::{
        DataEncryptionAlgorithm, DecryptContext, DecryptedContent, EncryptedDataBuilder,
        SymmetricKeyDecryptor,
    };

    let key = [0x31; 16];
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(key)
        .encrypt_binary(b"reversed ciphertext")
        .expect("encryption");
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data(&encrypted.encrypted_data_xml).expect("parse");
    let encoded = parsed.cipher_data.inline_value().expect("inline value");
    let ciphertext = structured_base64::STANDARD
        .decode(encoded.as_bytes())
        .expect("base64");
    let xml = encrypted.encrypted_data_xml.replace(
        &format!("<xenc:CipherValue>{encoded}</xenc:CipherValue>"),
        concat!(
            r#"<xenc:CipherReference URI="urn:cipher"><xenc:Transforms>"#,
            r#"<ds:Transform xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="urn:test:reverse"/>"#,
            r#"</xenc:Transforms></xenc:CipherReference>"#
        ),
    );
    let resources = BTreeMap::from([(
        "urn:cipher".to_owned(),
        ciphertext.iter().rev().copied().collect::<Vec<u8>>(),
    )]);
    let mut policy = DecryptionPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let resolver = SymmetricKeyDecryptor::new(key);
    let registry = Registry::new();
    let decrypted = DecryptContext::new(&resolver)
        .policy(policy.clone())
        .external_resources(&resources)
        .caller_transforms(&registry)
        .decrypt(&xml)
        .expect("decryption runs the caller step");
    assert_eq!(
        decrypted.output,
        DecryptedContent::Bytes(b"reversed ciphertext".to_vec())
    );
    // Without the registry the algorithm is unknown to the core.
    assert!(
        DecryptContext::new(&resolver)
            .policy(policy)
            .external_resources(&resources)
            .decrypt(&xml)
            .is_err()
    );
}
