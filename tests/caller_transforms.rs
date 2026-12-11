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

/// Reverses its octets, or fails when told to, for running out of
/// `exceeded` when that is set.
struct Reverse {
    fail: bool,
    exceeded: Option<xml_sec::xmldsig::caller::CallerLimit>,
}

impl CallerTransform for Reverse {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        if self.fail {
            return Err(CallerTransformError {
                algorithm: REVERSE.to_owned(),
                reason: "refused by the test".to_owned(),
                exceeded: self.exceeded,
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
            reverse: Reverse {
                fail: false,
                exceeded: None,
            },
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
        reverse: Reverse {
            fail: true,
            exceeded: None,
        },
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
        reverse: Reverse {
            fail: false,
            exceeded: None,
        },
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

/// A step that runs out of its allowance spends the operation's budget: the
/// operation fails with that budget's typed resource limit, as a built-in
/// step's would, not with the caller's own failure.
#[test]
fn a_step_out_of_its_allowance_fails_with_the_resource_limit() {
    use xml_sec::xmldsig::caller::CallerLimit;
    // The resource names a PolicyViolation::ResourceLimit carries.
    for (limit, resource) in [
        (CallerLimit::Octets, "canonicalized bytes"),
        (CallerLimit::NodeTests, "node-set filter work"),
        (CallerLimit::Nodes, "node-set entries"),
    ] {
        let spent = Registry {
            reverse: Reverse {
                fail: true,
                exceeded: Some(limit),
            },
            resolves: true,
        };
        let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
        let error = VerifyContext::new()
            .key(&key)
            .caller_transforms(&spent)
            .verify(&signed(&reversed_element()))
            .expect_err("a spent budget fails the operation");
        let described = format!("{error:?}");
        assert!(
            described.contains("ResourceLimit")
                && described.contains(&format!("{resource:?}"))
                && !described.contains("refused by the test"),
            "{described}"
        );
    }
}

/// A Manifest Reference's caller step that fails fails the operation, as a
/// `SignedInfo` Reference's does, rather than becoming an invalid Reference.
#[test]
fn a_manifest_caller_failure_fails_the_operation() {
    let template = concat!(
        r##"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><data Id="d">hello</data>"##,
        r##"<ds:Signature><ds:SignedInfo>"##,
        r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"##,
        r##"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"##,
        r##"<ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r##"<ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>"##,
        r##"<ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#d">"##,
        r##"<ds:Transforms><ds:Transform Algorithm="urn:test:reverse"/></ds:Transforms>"##,
        r##"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r##"<ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
    );
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy.manifest_processing = xml_sec::policy::ManifestProcessing::Process;
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let output = SignContext::new(&signer)
        .policy(policy)
        .caller_transforms(&Registry::new())
        .sign_template(template)
        .expect("signed")
        .output;
    let failing = Registry {
        reverse: Reverse {
            fail: true,
            exceeded: None,
        },
        resolves: true,
    };
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let result = VerifyContext::new()
        .key(&key)
        .process_manifests(true)
        .caller_transforms(&failing)
        .verify(&output);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| format!("{error:?}").contains("refused by the test")),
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

/// The octets a caller step returns are charged once to the canonicalized
/// output, whether or not signing keeps them: keeping a Reference's input
/// under the smallest limit that admits the signature still signs.
#[test]
fn kept_caller_octets_are_charged_once() {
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
    let sign = |limit: usize, kept: xml_sec::xmldsig::KeptInputs| {
        let mut policy = xml_sec::policy::SigningPolicy::default();
        policy.resources.max_canonicalized_bytes = limit;
        let mut document = xml_sec::XmlDocument::parse(template.to_owned()).expect("template");
        SignContext::new(&signer)
            .policy(policy)
            .caller_transforms(&registry)
            .sign_document_keeping(&mut document, kept)
            .map(|_| ())
    };
    let nothing = xml_sec::xmldsig::KeptInputs::NONE;
    let smallest = (1..=4096)
        .find(|&limit| sign(limit, nothing).is_ok())
        .expect("some limit admits the signature");
    let kept = sign(smallest, nothing.with_signed_info_references());
    assert!(kept.is_ok(), "{kept:?}");
}

/// A replayed chain converts a node set for an octet step on the replay's
/// own account: a large element is refused by a small one before the step
/// runs, as a built-in canonicalization would be.
#[test]
fn replay_charges_the_conversion_for_an_octet_step() {
    use std::sync::Arc;
    use structured_asn1::memory::{Memory, MemoryAccount};
    use xml_sec::xmldsig::{
        DsigError, ReplayError, ReplayMode, VerificationRequest, with_verified_request,
    };
    let template = format!(
        concat!(
            r##"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><target Id="target">{payload}</target>"##,
            r##"<ds:Signature><ds:SignedInfo>"##,
            r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"##,
            r##"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"##,
            r##"<ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
            r##"<ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>"##,
            r##"<ds:Object><ds:Manifest Id="manifest"><ds:Reference Id="inside" URI="#target">"##,
            r##"<ds:Transforms><ds:Transform Algorithm="urn:test:reverse"/></ds:Transforms>"##,
            r##"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
            r##"<ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>"##,
            r##"</ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
        ),
        payload = "x".repeat(65536)
    );
    let registry = Registry::new();
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let output = SignContext::new(&signer)
        .caller_transforms(&registry)
        .sign_template(&template)
        .expect("signing")
        .output;
    let document = xml_sec::XmlDocument::parse(output).expect("signed document");
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let context = VerifyContext::new()
        .key(&key)
        .process_manifests(true)
        .caller_transforms(&registry);
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 22, 1 << 28)));
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account,
        |session| {
            let current = Memory::new(Arc::new(MemoryAccount::new(4096, 1 << 24)));
            session
                .with_query(
                    session.evidence().signatures()[0].identity(),
                    &current,
                    |selected| {
                        let result = selected.replay_reference(
                            session
                                .view()
                                .node_for_id("inside", &[])
                                .expect("reference"),
                            ReplayMode::ReferenceOutput,
                            &mut |_: &[u8]| Ok::<_, ()>(()),
                        );
                        assert!(
                            matches!(
                                result,
                                Err(ReplayError::Processing(DsigError::SharedExecution(
                                    structured_asn1::memory::MemoryError::LimitExceeded
                                )))
                            ),
                            "{result:?}"
                        );
                        Ok::<_, ()>(())
                    },
                )
                .expect("query");
            Ok(())
        },
    )
    .expect("session");
}

/// Gives the first `DigestValue` of another `Reference` as it reads it when
/// resolved: a step that reaches outside its input through its element.
struct Peek {
    seen: std::cell::RefCell<Vec<u8>>,
}

impl CallerTransform for Peek {
    fn execute<'a>(
        &self,
        _input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        Ok(CallerData::Octets(self.seen.borrow().clone()))
    }
}

impl CallerTransforms for Peek {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        vec![(
            "urn:test:peek".to_owned(),
            CallerTransformShape {
                input: CallerDataKind::Octets,
                output: CallerDataKind::Octets,
            },
        )]
    }

    fn resolve(&self, _: &str, transform: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        let own = transform
            .node
            .ancestors()
            .find(|node| node.tag_name().name() == "Reference");
        let value = transform
            .node
            .document()
            .descendants()
            .find(|node| node.tag_name().name() == "DigestValue" && node.parent() != own)
            .and_then(xml_sec::Node::text)
            .unwrap_or("");
        *self.seen.borrow_mut() = value.as_bytes().to_vec();
        Some(self)
    }
}

/// A step that reads another reference's `DigestValue` is digested after
/// that value is filled, so the signature verifies.
#[test]
fn a_caller_step_waits_for_the_values_it_can_read() {
    let template = concat!(
        r#"<root><data Id="d">hello</data><other Id="e">x</other>"#,
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#d"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r#"<DigestValue/></Reference>"#,
        r##"<Reference URI="#e"><Transforms><Transform Algorithm="urn:test:peek"/></Transforms>"##,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
    );
    let peek = Peek {
        seen: std::cell::RefCell::new(Vec::new()),
    };
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let document = SignContext::new(&signer)
        .caller_transforms(&peek)
        .sign_template(template)
        .expect("signing")
        .output;
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let status = VerifyContext::new()
        .key(&key)
        .caller_transforms(&peek)
        .verify(&document)
        .map(|result| result.status);
    assert!(
        matches!(status, Ok(DsigStatus::Valid)),
        "{status:?}\n{document}"
    );
}

/// The order holds for a caller step that comes first in `SignedInfo` and
/// follows an explicit C14N, which leaves the chain no tracked node: the
/// step can still reach the other `DigestValue`, so it waits for it.
#[test]
fn a_caller_step_after_c14n_waits_for_a_later_reference() {
    let template = concat!(
        r#"<root><data Id="d">hello</data><other Id="e">x</other>"#,
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#e"><Transforms>"##,
        r#"<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<Transform Algorithm="urn:test:peek"/></Transforms>"#,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue/></Reference>"#,
        r##"<Reference URI="#d"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
    );
    let peek = Peek {
        seen: std::cell::RefCell::new(Vec::new()),
    };
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let document = SignContext::new(&signer)
        .caller_transforms(&peek)
        .sign_template(template)
        .expect("signing")
        .output;
    let digest = encode(&compute_digest(
        DigestAlgorithm::Sha256,
        b"<data Id=\"d\">hello</data>",
    ));
    assert!(
        document.contains(&format!("<DigestValue>{digest}</DigestValue>")),
        "{document}"
    );
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let status = VerifyContext::new()
        .key(&key)
        .caller_transforms(&peek)
        .verify(&document)
        .map(|result| result.status);
    assert!(
        matches!(status, Ok(DsigStatus::Valid)),
        "{status:?}\n{document}"
    );
    // The step read the filled value, not the template's empty one.
    assert_eq!(&*peek.seen.borrow(), digest.as_bytes());
}

/// A Manifest Reference running a caller step is signed before the
/// `SignedInfo` Reference that covers the Manifest: ordering it after the
/// other References never reverses an order the chains already impose.
#[test]
fn a_manifest_caller_step_keeps_the_manifest_order() {
    let template = concat!(
        r##"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><data Id="d">hello</data>"##,
        r##"<ds:Signature><ds:SignedInfo>"##,
        r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"##,
        r##"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"##,
        r##"<ds:Reference URI="#manifest"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r##"<ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>"##,
        r##"<ds:Object><ds:Manifest Id="manifest"><ds:Reference URI="#d">"##,
        r##"<ds:Transforms><ds:Transform Algorithm="urn:test:reverse"/></ds:Transforms>"##,
        r##"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r##"<ds:DigestValue/></ds:Reference></ds:Manifest></ds:Object></ds:Signature></root>"##
    );
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy.manifest_processing = xml_sec::policy::ManifestProcessing::Process;
    let registry = Registry::new();
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let output = SignContext::new(&signer)
        .policy(policy)
        .caller_transforms(&registry)
        .sign_template(template);
    assert!(output.is_ok(), "{output:?}");
    let output = output.expect("signed").output;
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let result = VerifyContext::new()
        .key(&key)
        .process_manifests(true)
        .caller_transforms(&registry)
        .verify(&output)
        .expect("verification completes");
    assert!(result.status == DsigStatus::Valid, "{result:?}\n{output}");
    assert_eq!(result.manifest_references.len(), 1, "{result:?}");
    assert!(
        result.manifest_references[0].status == DsigStatus::Valid,
        "{result:?}"
    );
}

/// The reverse step, declared as taking octets or node sets.
struct EitherRegistry(Registry);

impl CallerTransforms for EitherRegistry {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        vec![(
            REVERSE.to_owned(),
            CallerTransformShape {
                input: CallerDataKind::Either,
                output: CallerDataKind::Octets,
            },
        )]
    }

    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform> {
        self.0.resolve(algorithm, transform)
    }
}

/// A step taking either data receives a parsed document's node set as its
/// implicit C14N, and the audit names that conversion as it names every
/// transform the operation ran.
#[test]
fn the_audit_names_the_conversion_a_step_taking_either_runs() {
    use xml_sec::policy::{AlgorithmRole, PolicyDecision};
    use xml_sec::xmldsig::DEFAULT_IMPLICIT_C14N_URI;
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let registry = EitherRegistry(Registry::new());
    let result = VerifyContext::new()
        .key(&key)
        .caller_transforms(&registry)
        .verify(&signed(&reversed_element()))
        .expect("verification completes");
    assert!(result.status == DsigStatus::Valid, "{result:?}");
    assert!(
        result.policy.decisions.iter().any(|decision| matches!(
            decision,
            PolicyDecision::Algorithm { role: AlgorithmRole::Transform, uri }
                if uri == DEFAULT_IMPLICIT_C14N_URI
        )),
        "{:?}",
        result.policy
    );
}

/// A denial withdraws the transform it names and nothing else: a profile
/// admitting every transform keeps admitting the caller's after an unrelated
/// built-in one is denied, and denying the caller's algorithm refuses it.
#[test]
fn a_denial_withdraws_only_what_it_names() {
    use xml_sec::policy::{Denials, PolicyCompileContext, PolicyCompiler, PolicyProfile};
    use xml_sec::provider::RustCryptoProvider;
    let verification = |denied: &str| {
        let denials = Denials {
            transforms: [denied.to_owned()].into(),
            ..Denials::default()
        };
        PolicyCompiler::new(PolicyProfile::XmlSecCompatible, &RustCryptoProvider, None)
            .expect("profile")
            .deny(&denials)
            .expect("denial")
            .compile(&PolicyCompileContext {
                external_resources: false,
                target_evidence: false,
            })
            .expect("compiled")
            .verification()
            .expect("verification enabled")
            .clone()
    };
    let registry = Registry::new();
    let document = signed(&reversed_element());
    assert_eq!(
        verify(
            &document,
            Some(&registry),
            verification("http://www.w3.org/2002/06/xmldsig-filter2")
        ),
        Ok(DsigStatus::Valid)
    );
    let refused = verify(&document, Some(&registry), verification(REVERSE));
    assert!(
        refused
            .as_ref()
            .is_err_and(|message| message.contains(REVERSE)),
        "{refused:?}"
    );
}

/// Appends to its input the `KeyName` of the document its element is in, as
/// it reads it when resolved for a run.
struct ReadsKeyName {
    name: std::cell::RefCell<String>,
}

impl CallerTransform for ReadsKeyName {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        let CallerInput::Octets(bytes) = input else {
            panic!("the step declared octet input");
        };
        let mut output = bytes.to_vec();
        output.extend_from_slice(self.name.borrow().as_bytes());
        Ok(CallerData::Octets(output))
    }
}

impl CallerTransforms for ReadsKeyName {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        Registry::new().algorithms()
    }

    fn resolve(&self, _: &str, transform: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        let name = transform
            .node
            .document()
            .root_element()
            .descendants()
            .find(|node| node.tag_name().name() == "KeyName")
            .and_then(xml_sec::Node::text)
            .unwrap_or_default();
        *self.name.borrow_mut() = name.to_owned();
        Some(self)
    }
}

/// Writes a `KeyName` into the template's empty `KeyInfo`.
struct NameWriter;

impl xml_sec::xmldsig::KeyInfoWriter for NameWriter {
    fn write_key_info(
        &self,
        _: &dyn xml_sec::xmldsig::SigningKey,
    ) -> Result<String, xml_sec::xmldsig::KeyInfoWriteError> {
        // No declaration of its own: the KeyInfo it joins is in the
        // signature namespace already, so the splice is inert.
        Ok("<KeyName>signer</KeyName>".to_owned())
    }
}

/// A caller's step reaches the whole document through its element, so the
/// `KeyInfo` a writer generates is in the document before the step runs, as
/// verification reads it.
#[test]
fn a_caller_step_reads_the_generated_key_info() {
    use std::collections::BTreeMap;
    use xml_sec::xmldsig::UriTypeSet;
    // Both a same-document and an independent payload, whose input holds
    // nothing of the Signature.
    for uri in ["#d", "urn:payload"] {
        let template = format!(
            concat!(
                r#"<root><data Id="d">hello</data>"#,
                r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
                r#"<Reference URI="{uri}"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"#,
                r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue/></Reference></SignedInfo><SignatureValue/><KeyInfo/></Signature></root>"#
            ),
            uri = uri
        );
        let resources = BTreeMap::from([("urn:payload".to_owned(), b"payload".to_vec())]);
        let registry = ReadsKeyName {
            name: std::cell::RefCell::new(String::new()),
        };
        let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
        let mut signing = xml_sec::policy::SigningPolicy::default();
        signing.uris.references = UriTypeSet::ALL;
        let output = SignContext::new(&signer)
            .policy(signing)
            .external_resources(&resources)
            .key_info_writer(&NameWriter)
            .caller_transforms(&registry)
            .sign_template(&template)
            .expect("signed")
            .output;
        let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
        let mut verification = VerificationPolicy::default();
        verification.uris.references = UriTypeSet::ALL;
        let result = VerifyContext::new()
            .key(&key)
            .policy(verification)
            .external_resources(&resources)
            .caller_transforms(&registry)
            .verify(&output)
            .expect("verification completes");
        assert!(
            result.status == DsigStatus::Valid,
            "{uri}: {result:?}\n{output}"
        );
        assert_eq!(registry.name.borrow().as_str(), "signer");
    }
}

/// Counts its runs over the reverse step.
struct Counted {
    registry: Registry,
    runs: std::cell::Cell<usize>,
}

impl CallerTransform for Counted {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        self.runs.set(self.runs.get() + 1);
        self.registry.reverse.execute(input, allowance)
    }
}

impl CallerTransforms for Counted {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        self.registry.algorithms()
    }

    fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        Some(self)
    }
}

/// A signing runs a caller's step once per Reference, as libxmlsec1 runs a
/// chain once: the dependency analysis does not run it.
#[test]
fn signing_runs_a_caller_step_once() {
    let template = concat!(
        r#"<root><data Id="d">hello</data>"#,
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#d"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"##,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
    );
    let counted = Counted {
        registry: Registry::new(),
        runs: std::cell::Cell::new(0),
    };
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let result = SignContext::new(&signer)
        .caller_transforms(&counted)
        .sign_template(template);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(counted.runs.get(), 1);
}

/// Reverses its octets, spending `spends` membership tests and recording
/// the tests each run was given.
struct Spending {
    spends: usize,
    given: std::cell::RefCell<Vec<usize>>,
}

impl CallerTransform for Spending {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        self.given.borrow_mut().push(allowance.node_tests);
        allowance.node_tests -= self.spends;
        Registry::new().reverse.execute(input, allowance)
    }
}

impl CallerTransforms for Spending {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        Registry::new().algorithms()
    }

    fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        Some(self)
    }
}

/// The membership tests a step spends are the operation's node-set filter
/// work: a later Reference of the same operation is given only what is left,
/// not the same allowance again.
#[test]
fn a_step_spends_the_operations_filter_work() {
    let reference = concat!(
        r##"<Reference URI="#d"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"##,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"#
    );
    let template = format!(
        concat!(
            r#"<root><data Id="d">hello</data>"#,
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
            r#"{reference}{reference}</SignedInfo><SignatureValue/></Signature></root>"#
        ),
        reference = reference
    );
    let step = Spending {
        spends: 10,
        given: std::cell::RefCell::new(Vec::new()),
    };
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let output = SignContext::new(&signer)
        .caller_transforms(&step)
        .sign_template(&template)
        .expect("signed")
        .output;
    step.given.borrow_mut().clear();
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let result = VerifyContext::new()
        .key(&key)
        .caller_transforms(&step)
        .verify(&output)
        .expect("verification completes");
    assert_eq!(result.status, DsigStatus::Valid);
    let given = step.given.borrow();
    assert_eq!(given.len(), 2, "{given:?}");
    assert!(given[1] + 10 <= given[0], "{given:?}");
}

/// Reports one membership test more than it was given.
struct Overreporting;

impl CallerTransform for Overreporting {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        allowance.node_tests += 1;
        Registry::new().reverse.execute(input, allowance)
    }
}

impl CallerTransforms for Overreporting {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        Registry::new().algorithms()
    }

    fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        Some(self)
    }
}

/// A step cannot add to the operation's filter work by reporting more tests
/// left than it was given: the operation fails with the caller's own error.
#[test]
fn a_step_reporting_more_tests_than_given_fails() {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let error = VerifyContext::new()
        .key(&key)
        .caller_transforms(&Overreporting)
        .verify(&signed(&reversed_element()))
        .expect_err("an impossible account fails the operation");
    let described = format!("{error:?}");
    assert!(
        described.contains("more membership tests than it was given")
            && described.contains(REVERSE),
        "{described}"
    );
}

/// Lists its algorithm on the first read only.
struct OnceListed {
    registry: Registry,
    reads: std::cell::Cell<usize>,
}

impl CallerTransforms for OnceListed {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        self.reads.set(self.reads.get() + 1);
        if self.reads.get() == 1 {
            self.registry.algorithms()
        } else {
            Vec::new()
        }
    }

    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform> {
        self.registry.resolve(algorithm, transform)
    }
}

/// A signing reads the caller's algorithms once: every stage of it sees the
/// list it admitted, whatever a later read would return.
#[test]
fn signing_reads_the_algorithms_once() {
    let template = concat!(
        r#"<root><data Id="d">hello</data>"#,
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#d"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"##,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
    );
    let registry = OnceListed {
        registry: Registry::new(),
        reads: std::cell::Cell::new(0),
    };
    let signer = HmacSigningKey::new(SECRET.to_vec()).expect("test key");
    let result = SignContext::new(&signer)
        .caller_transforms(&registry)
        .sign_template(template);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(registry.reads.get(), 1);
}

/// Hands its node set on unchanged.
#[cfg(feature = "external-tree")]
struct PassNodes;

#[cfg(feature = "external-tree")]
impl CallerTransform for PassNodes {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        let CallerInput::NodeSet(nodes) = input else {
            panic!("the step declared node-set input");
        };
        Ok(CallerData::NodeSet(Box::new(
            xml_sec::xmldsig::caller::SelectedNodeSet::from(nodes),
        )))
    }
}

/// One node-set algorithm, `urn:test:reverse` in the documents above.
#[cfg(feature = "external-tree")]
struct NodeSetRegistry(PassNodes);

#[cfg(feature = "external-tree")]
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
#[cfg(feature = "external-tree")]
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

/// On a tree-backed document a node-set step receives the Reference's nodes
/// as the caller's own and gives a node set back by membership: what it gives
/// reaches the digest as its implicit C14N, and each element it is resolved
/// for names its node of the caller's tree.
#[cfg(all(feature = "external-tree", feature = "owned-tree"))]
#[test]
fn a_node_set_step_runs_over_the_callers_tree() {
    struct Named(NodeSetRegistry);
    impl CallerTransforms for Named {
        fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
            self.0.algorithms()
        }
        fn resolve(
            &self,
            algorithm: &str,
            transform: &CallerElement<'_>,
        ) -> Option<&dyn CallerTransform> {
            assert!(
                transform.external().is_some(),
                "a node of the caller's tree"
            );
            self.0.resolve(algorithm, transform)
        }
    }
    let registry = Named(NodeSetRegistry(PassNodes));
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let policy = VerificationPolicy::default();
    for (digested, valid) in [
        (&br#"<data Id="d">hello</data>"#[..], true),
        (&reversed_element()[..], false),
    ] {
        let tree =
            xml_sec::document::owned_tree::OwnedTree::parse_with_policy(&signed(digested), &policy)
                .expect("the document parses");
        let document = xml_sec::XmlDocument::from_external_tree(Box::new(tree), &policy)
            .expect("the tree projects");
        let status = VerifyContext::new()
            .key(&key)
            .caller_transforms(&registry)
            .verify_document(&document)
            .expect("verification completes")
            .status;
        assert_eq!(status == DsigStatus::Valid, valid, "{status:?}");
    }
}

/// Counts its runs and gives back a node set of the caller's tree: the set it
/// is handed, or an empty one when it takes octets.
#[cfg(feature = "external-tree")]
struct CountingNodes {
    input: CallerDataKind,
    runs: std::cell::Cell<usize>,
}

#[cfg(feature = "external-tree")]
impl CallerTransform for CountingNodes {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        self.runs.set(self.runs.get() + 1);
        let set = match input {
            CallerInput::NodeSet(nodes) => xml_sec::xmldsig::caller::SelectedNodeSet::from(nodes),
            CallerInput::Octets(_) => xml_sec::xmldsig::caller::SelectedNodeSet::default(),
        };
        Ok(CallerData::NodeSet(Box::new(set)))
    }
}

#[cfg(feature = "external-tree")]
impl CallerTransforms for CountingNodes {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        vec![(
            REVERSE.to_owned(),
            CallerTransformShape {
                input: self.input,
                output: CallerDataKind::NodeSet,
            },
        )]
    }

    fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        Some(self)
    }
}

/// A document whose one Reference names `uri` through `transforms` and the
/// caller step, signed with HMAC-SHA256 over a digest of `digested`; the
/// `Signature` carries `Id="s"`.
#[cfg(feature = "external-tree")]
fn signed_through(uri: &str, transforms: &str, digested: &[u8]) -> String {
    let digest = encode(&compute_digest(DigestAlgorithm::Sha256, digested));
    let signed_info = format!(
        concat!(
            r#"<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"></SignatureMethod>"#,
            r#"<Reference URI="{uri}"><Transforms>{transforms}<Transform Algorithm="{REVERSE}"></Transform></Transforms>"#,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>"#,
            r#"<DigestValue>{digest}</DigestValue></Reference></SignedInfo>"#
        ),
        uri = uri,
        transforms = transforms,
        REVERSE = REVERSE,
        digest = digest
    );
    let value = HmacSigningKey::new(SECRET.to_vec())
        .expect("test key")
        .sign(SignatureAlgorithm::HmacSha256, signed_info.as_bytes())
        .expect("HMAC");
    let in_document = signed_info.replace(r#" xmlns="http://www.w3.org/2000/09/xmldsig#""#, "");
    format!(
        concat!(
            r#"<root><data Id="d">hello</data>"#,
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="s">{signed_info}"#,
            r#"<SignatureValue>{value}</SignatureValue></Signature></root>"#
        ),
        signed_info = in_document,
        value = encode(&value)
    )
}

/// The status of verifying `xml` with `registry`, over the caller's tree
/// when `tree_backed`, else over the parsed text.
#[cfg(all(feature = "external-tree", feature = "owned-tree"))]
fn verify_on(
    xml: &str,
    registry: &dyn CallerTransforms,
    tree_backed: bool,
) -> Result<DsigStatus, String> {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let context = VerifyContext::new().key(&key).caller_transforms(registry);
    let result = if tree_backed {
        let policy = VerificationPolicy::default();
        let tree = xml_sec::document::owned_tree::OwnedTree::parse_with_policy(xml, &policy)
            .expect("the document parses");
        let document = xml_sec::XmlDocument::from_external_tree(Box::new(tree), &policy)
            .expect("the tree projects");
        context.verify_document(&document)
    } else {
        context.verify(xml)
    };
    result
        .map(|result| result.status)
        .map_err(|error| format!("{error:?}"))
}

/// A Reference to its own Signature through Enveloped Signature hands a
/// node-set step the empty set: on parsed text, which has no node of the
/// caller's tree, the step is refused before it runs, as for any other set;
/// over the caller's tree the empty set runs and digests nothing.
#[cfg(all(feature = "external-tree", feature = "owned-tree"))]
#[test]
fn an_empty_node_set_needs_the_callers_tree() {
    let xml = signed_through(
        "#s",
        r#"<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>"#,
        b"",
    );
    let registry = CountingNodes {
        input: CallerDataKind::NodeSet,
        runs: std::cell::Cell::new(0),
    };
    let refused = verify_on(&xml, &registry, false);
    assert!(
        refused
            .as_ref()
            .is_err_and(|message| message.contains("CallerNodeSetUnavailable")),
        "{refused:?}"
    );
    assert_eq!(registry.runs.get(), 0, "the step never ran");
    assert_eq!(verify_on(&xml, &registry, true), Ok(DsigStatus::Valid));
    assert_eq!(registry.runs.get(), 1);
}

/// A step taking octets and giving a node set, after an explicit C14N made
/// the chain's data octets: over the caller's tree its set lands on that
/// tree; on parsed text there is no tree for it and the step is refused.
#[cfg(all(feature = "external-tree", feature = "owned-tree"))]
#[test]
fn a_node_set_after_octets_lands_on_the_callers_tree() {
    let xml = signed_through(
        "#d",
        r#"<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>"#,
        b"",
    );
    let registry = CountingNodes {
        input: CallerDataKind::Octets,
        runs: std::cell::Cell::new(0),
    };
    assert_eq!(verify_on(&xml, &registry, true), Ok(DsigStatus::Valid));
    let refused = verify_on(&xml, &registry, false);
    assert!(
        refused
            .as_ref()
            .is_err_and(|message| message.contains("CallerNodeSetUnavailable")),
        "{refused:?}"
    );
}

/// Three caller steps around an explicit C14N: `urn:test:record` keeps the
/// nodes of the set it is handed and passes it on, `urn:test:restore` takes
/// octets and gives those nodes back, and `urn:test:reverse` passes on
/// whichever kind it receives.
#[cfg(feature = "external-tree")]
#[derive(Default)]
struct Restoring {
    recorded: std::cell::RefCell<Vec<xml_sec::document::external::ExternalNode>>,
}

#[cfg(feature = "external-tree")]
const RECORD: &str = "urn:test:record";
#[cfg(feature = "external-tree")]
const RESTORE: &str = "urn:test:restore";

#[cfg(feature = "external-tree")]
struct RestoringStep<'r>(&'r Restoring, &'static str);

#[cfg(feature = "external-tree")]
impl CallerTransform for RestoringStep<'_> {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        _allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        use xml_sec::xmldsig::caller::SelectedNodeSet;
        use xml_sec::xmldsig::select::SelectedNode;
        Ok(match (self.1, input) {
            (RECORD, CallerInput::NodeSet(nodes)) => {
                *self.0.recorded.borrow_mut() = nodes
                    .iter()
                    .filter_map(|node| match node {
                        SelectedNode::Node(node) => Some(*node),
                        _ => None,
                    })
                    .collect();
                CallerData::NodeSet(Box::new(SelectedNodeSet::from(nodes)))
            }
            (RESTORE, CallerInput::Octets(_)) => {
                let nodes: Vec<_> = self
                    .0
                    .recorded
                    .borrow()
                    .iter()
                    .map(|node| SelectedNode::Node(*node))
                    .collect();
                CallerData::NodeSet(Box::new(SelectedNodeSet::from(nodes)))
            }
            (_, CallerInput::NodeSet(nodes)) => {
                CallerData::NodeSet(Box::new(SelectedNodeSet::from(nodes)))
            }
            (_, CallerInput::Octets(bytes)) => CallerData::Octets(bytes.to_vec()),
        })
    }
}

#[cfg(feature = "external-tree")]
struct RestoringRegistry {
    steps: [RestoringStep<'static>; 3],
}

#[cfg(feature = "external-tree")]
impl CallerTransforms for RestoringRegistry {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        let shape = |input, output| CallerTransformShape { input, output };
        vec![
            (
                RECORD.to_owned(),
                shape(CallerDataKind::NodeSet, CallerDataKind::NodeSet),
            ),
            (
                RESTORE.to_owned(),
                shape(CallerDataKind::Octets, CallerDataKind::NodeSet),
            ),
            (
                REVERSE.to_owned(),
                shape(CallerDataKind::Either, CallerDataKind::Either),
            ),
        ]
    }

    fn resolve(&self, algorithm: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
        self.steps
            .iter()
            .find(|step| step.1 == algorithm)
            .map(|step| step as &dyn CallerTransform)
    }
}

/// A node set a step gives after octets is the caller's tree again: a later
/// step giving the kind it receives is read as giving a node set, as it runs,
/// and the digest covers the nodes given back, so changing their text no
/// longer verifies.
#[cfg(all(feature = "external-tree", feature = "owned-tree"))]
#[test]
fn a_chain_restored_to_the_callers_tree_reads_as_it_runs() {
    let restoring: &'static Restoring = Box::leak(Box::default());
    let registry = RestoringRegistry {
        steps: [
            RestoringStep(restoring, RECORD),
            RestoringStep(restoring, RESTORE),
            RestoringStep(restoring, REVERSE),
        ],
    };
    let transforms = concat!(
        r#"<Transform Algorithm="urn:test:record"></Transform>"#,
        r#"<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>"#,
        r#"<Transform Algorithm="urn:test:restore"></Transform>"#,
    );
    // The element and its text, without the Id attribute the set does not
    // hold, as the implicit C14N writes them.
    let xml = signed_through("#d", transforms, b"<data>hello</data>");
    assert_eq!(verify_on(&xml, &registry, true), Ok(DsigStatus::Valid));
    let changed = xml.replace(">hello<", ">jello<");
    let status = verify_on(&changed, &registry, true);
    assert!(
        matches!(status, Ok(ref status) if *status != DsigStatus::Valid),
        "{status:?}"
    );
}

/// A list of nodes answers membership whatever its order and repeats: each
/// node, attribute and namespace node it lists is found, by name for the
/// latter two, and nothing else is.
#[cfg(feature = "external-tree")]
#[test]
fn a_selected_node_set_answers_by_member() {
    use xml_sec::document::external::ExternalNode;
    use xml_sec::xmldsig::caller::{CallerNodeSet as _, SelectedNodeSet};
    use xml_sec::xmldsig::select::SelectedNode;
    let owner = ExternalNode(2);
    let set = SelectedNodeSet::from(vec![
        SelectedNode::Namespace {
            owner,
            prefix: Some("a"),
            uri: "urn:a",
        },
        SelectedNode::Node(ExternalNode(9)),
        SelectedNode::Attribute {
            owner,
            namespace: None,
            local_name: "id",
        },
        SelectedNode::Node(owner),
        SelectedNode::Node(ExternalNode(9)),
    ]);
    assert!(set.contains_node(owner));
    assert!(set.contains_node(ExternalNode(9)));
    assert!(!set.contains_node(ExternalNode(3)));
    assert!(set.contains_attribute(owner, None, "id"));
    assert!(!set.contains_attribute(owner, Some("urn:a"), "id"));
    assert!(!set.contains_attribute(ExternalNode(9), None, "id"));
    assert!(set.contains_namespace(owner, Some("a"), "urn:a"));
    assert!(!set.contains_namespace(owner, Some("a"), "urn:b"));
    assert!(!set.contains_namespace(owner, None, "urn:a"));
}

/// What a step returns names its kind and keeps a node set opaque.
#[test]
fn caller_data_describes_its_kind() {
    assert_eq!(
        format!("{:?}", CallerData::Octets(vec![1, 2])),
        "Octets([1, 2])"
    );
    #[cfg(feature = "external-tree")]
    {
        let nodes = xml_sec::xmldsig::caller::SelectedNodeSet::default();
        assert_eq!(
            format!("{:?}", CallerData::NodeSet(Box::new(nodes))),
            "NodeSet(..)"
        );
    }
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
    // The decryption reads the algorithms once: a registry listing them on
    // the first read only still has its step run.
    let once = OnceListed {
        registry: Registry::new(),
        reads: std::cell::Cell::new(0),
    };
    let decrypted = DecryptContext::new(&resolver)
        .policy(policy.clone())
        .external_resources(&resources)
        .caller_transforms(&once)
        .decrypt(&xml)
        .expect("the admitted list serves every chain of the decryption");
    assert_eq!(
        decrypted.output,
        DecryptedContent::Bytes(b"reversed ciphertext".to_vec())
    );
    assert_eq!(once.reads.get(), 1);
    // Without the registry the algorithm is unknown to the core.
    assert!(
        DecryptContext::new(&resolver)
            .policy(policy)
            .external_resources(&resources)
            .decrypt(&xml)
            .is_err()
    );
}

/// A Manifest Reference whose step is a registered caller transform is one
/// verification runs, so its external resource is listed for the caller to
/// supply; without the registry the step is unknown and nothing is listed.
/// The registry is read once for the whole listing, so a registry listing
/// its algorithms on the first read only still lists every such Reference.
#[test]
fn a_manifest_reference_through_a_caller_step_is_listed() {
    use xml_sec::xmldsig::UriTypeSet;
    let xml = concat!(
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
        r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
        r##"<Reference URI="#m"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"##,
        r#"<DigestValue>AAAA</DigestValue></Reference></SignedInfo>"#,
        r#"<SignatureValue>AAAA</SignatureValue><Object Id="m"><Manifest>"#,
        r#"<Reference URI="part.xml"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"#,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue>AAAA</DigestValue></Reference>"#,
        r#"<Reference URI="other.xml"><Transforms><Transform Algorithm="urn:test:reverse"/></Transforms>"#,
        r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
        r#"<DigestValue>AAAA</DigestValue></Reference></Manifest></Object></Signature>"#
    );
    let document = xml_sec::XmlDocument::parse(xml).unwrap();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let once = OnceListed {
        registry: Registry::new(),
        reads: std::cell::Cell::new(0),
    };
    let listed = VerifyContext::new()
        .policy(policy.clone())
        .process_manifests(true)
        .caller_transforms(&once)
        .reference_resource_keys(&document)
        .unwrap();
    assert_eq!(listed, ["other.xml", "part.xml"]);
    assert_eq!(once.reads.get(), 1);
    let unknown = VerifyContext::new()
        .policy(policy)
        .process_manifests(true)
        .reference_resource_keys(&document)
        .unwrap();
    assert_eq!(unknown, Vec::<String>::new());
}
