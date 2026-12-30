//! An application that transforms XML and signs what a stylesheet makes of it:
//! the `XMLDSig` XSLT transform digests the bytes the engine writes.

mod engine;

use engine::{OUTPUT, SOURCE, STYLESHEET};
use std::sync::Arc;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{PolicyViolation, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::{
    DigestAlgorithm, DsigError, DsigStatus, HmacSigningKey, HmacVerificationKey, ReferenceBuilder,
    SignContext, SignatureAlgorithm, SignatureBuilder, StylesheetResource,
    StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources, Transform,
    UriTypeSet, VerifyContext, VerifyResult, XsltStylesheet,
};

/// SHA-256 of `OUTPUT`, computed with OpenSSL.
const DIGEST: &str = "s0BDe2/DdOP3qVcfOlB2mV6l4B4r09NhCEccQ50C2jw=";

/// The resources the engine is granted, for the signature operation.
struct Granted;

impl StylesheetResources for Granted {
    fn read(
        &self,
        uri: &str,
        _: StylesheetResourcePurpose,
        _: usize,
    ) -> Result<StylesheetResource, StylesheetResourceRefused> {
        match engine::resource(uri) {
            Some(text) => Ok(StylesheetResource::Found(text.as_bytes().to_vec())),
            None => Err(StylesheetResourceRefused { read: 0 }),
        }
    }
}

fn verify(
    signed: &str,
    resources: Option<&Arc<dyn StylesheetResources>>,
    max_output: usize,
) -> Result<VerifyResult, DsigError> {
    let key = HmacVerificationKey::new(vec![7; 32]).expect("the key is long enough");
    let mut policy = VerificationPolicy::default();
    policy.uris.stylesheet_resources = UriTypeSet::NONE.with_external_locations(true, false);
    policy.resources.max_xslt_output_bytes = max_output;
    let context = VerifyContext::new()
        .key(&key)
        .policy(policy)
        .store_pre_digest(true);
    match resources {
        Some(resources) => context.stylesheet_resources(resources).verify(signed),
        None => context.verify(signed),
    }
}

fn main() {
    engine::check();

    let resources: Arc<dyn StylesheetResources> = Arc::new(Granted);
    let key = HmacSigningKey::new(vec![7; 32]).expect("the key is long enough");
    let stylesheet = XsltStylesheet::new(STYLESHEET.to_owned()).expect("the stylesheet is markup");
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::HmacSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped)
            .transform(Transform::Xslt(stylesheet)),
    );
    let mut policy = SigningPolicy::default();
    policy.uris.stylesheet_resources = UriTypeSet::NONE.with_external_locations(true, false);
    let signed = SignContext::new(&key)
        .policy(policy)
        .stylesheet_resources(&resources)
        .sign_with_builder(SOURCE, &builder)
        .expect("the document signs")
        .output;
    assert!(signed.contains(DIGEST), "{signed}");

    let result = verify(&signed, Some(&resources), OUTPUT.len()).expect("verification runs");
    assert_eq!(result.status, DsigStatus::Valid);
    assert_eq!(
        result.signed_info_references[0].pre_digest_data.as_deref(),
        Some(OUTPUT.as_bytes())
    );

    let limit = OUTPUT.len() - 1;
    let refused = verify(&signed, Some(&resources), limit).expect_err("one byte too long");
    assert!(
        matches!(
            refused,
            DsigError::Policy(PolicyViolation::ResourceLimit {
                resource: "XSLT output bytes",
                maximum,
                ..
            }) if maximum == limit
        ),
        "{refused:?}"
    );

    let result = verify(&signed, None, OUTPUT.len()).expect("verification runs");
    assert!(
        matches!(result.status, DsigStatus::Invalid(_)),
        "{:?}",
        result.status
    );
    println!("the engine beside xml-sec: the signature covers the engine's output");
}
