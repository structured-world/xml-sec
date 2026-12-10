//! A key-source policy that skips the sources it does not permit reads them
//! as absent, unread, as libxmlsec1 reads only the key data it enables.

#![cfg(all(feature = "xmldsig-sign", feature = "c14n"))]

use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{KeySourceKind, VerificationPolicy, VerificationTrustMode};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigStatus, ReferenceBuilder, RsaSigningKey, SignContext,
    SignatureAlgorithm, SignatureBuilder, Transform, VerifyContext, X509CertificateKeyInfoWriter,
};

/// A signed document whose `KeyInfo` starts with a malformed `KeyValue`,
/// ahead of the `X509Data` that names the signing key; `KeyInfo` is not
/// signed.
fn signed_with_broken_key_value() -> String {
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let key_info = X509CertificateKeyInfoWriter::from_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-cert.pem").unwrap(),
    )
    .unwrap();
    let canonical = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let builder = SignatureBuilder::new(canonical, SignatureAlgorithm::RsaSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("")
                .transform(Transform::Enveloped),
        )
        .key_info(true);
    let signed = SignContext::new(&key)
        .key_info_writer(&key_info)
        .sign_with_builder("<root/>", &builder)
        .unwrap()
        .output;
    // The KeyValue goes first inside KeyInfo, in the namespace and with the
    // prefix the writer gave KeyInfo.
    let name = signed.find("KeyInfo").expect("a KeyInfo");
    let open = signed[..name].rfind('<').unwrap();
    // `ds:` or nothing, between the tag's `<` and its local name.
    let prefix = &signed[open + 1..name];
    let open_end = name + signed[name..].find('>').unwrap() + 1;
    format!(
        "{}<{prefix}KeyValue><{prefix}RSAKeyValue><{prefix}Modulus>!not base64!</{prefix}Modulus><{prefix}Exponent>AQAB</{prefix}Exponent></{prefix}RSAKeyValue></{prefix}KeyValue>{}",
        &signed[..open_end],
        &signed[open_end..]
    )
}

#[test]
fn a_skipped_source_is_not_read_so_its_malformation_does_not_matter() {
    // With KeyValue disabled and skipped, the malformed KeyValue is never
    // parsed and the X509Data supplies the key; refusing instead of skipping
    // refuses the operation on the disabled source, as before.
    let signed = signed_with_broken_key_value();
    let resolver = DefaultKeyResolver::default();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_sources.remove(KeySourceKind::KeyValue);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .verify(&signed)
    };
    assert_eq!(verify(true).unwrap().status, DsigStatus::Valid);
    assert!(
        verify(false).map_or(true, |result| result.status != DsigStatus::Valid),
        "a refusing policy does not verify through the disabled source"
    );
}
