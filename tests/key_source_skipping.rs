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
    signed_with_first_key_info_child(|prefix| {
        format!(
            "<{prefix}KeyValue><{prefix}RSAKeyValue><{prefix}Modulus>!not base64!</{prefix}Modulus><{prefix}Exponent>AQAB</{prefix}Exponent></{prefix}RSAKeyValue></{prefix}KeyValue>"
        )
    })
}

/// A signed document whose `KeyInfo` starts with the child `child` writes
/// under the `KeyInfo` element's prefix, ahead of the `X509Data` that names
/// the signing key; `KeyInfo` is not signed.
fn signed_with_first_key_info_child(child: impl Fn(&str) -> String) -> String {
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
    // The child goes first inside KeyInfo, in the namespace and with the
    // prefix the writer gave KeyInfo.
    let name = signed.find("KeyInfo").expect("a KeyInfo");
    let open = signed[..name].rfind('<').unwrap();
    // `ds:` or nothing, between the tag's `<` and its local name.
    let prefix = &signed[open + 1..name];
    let open_end = name + signed[name..].find('>').unwrap() + 1;
    format!(
        "{}{}{}",
        &signed[..open_end],
        child(prefix),
        &signed[open_end..]
    )
}

#[test]
fn a_skipped_retrieval_method_is_not_read() {
    // A RetrievalMethod without a URI ahead of the X509Data: with the source
    // disabled and skipped it is absent, so the X509Data verifies; with it
    // disabled and refused, the operation is refused before it is followed.
    let signed = signed_with_first_key_info_child(|prefix| format!("<{prefix}RetrievalMethod/>"));
    let resolver = DefaultKeyResolver::default();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_sources.remove(KeySourceKind::RetrievalMethod);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .verify(&signed)
    };
    assert_eq!(verify(true).unwrap().status, DsigStatus::Valid);
    assert!(
        verify(false).map_or(true, |result| result.status != DsigStatus::Valid),
        "a refusing policy does not pass over the disabled source"
    );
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

#[test]
fn a_skipped_key_info_reference_hides_no_mechanism_from_an_explicit_key() {
    // The signature's KeyInfo holds only a KeyInfoReference to a KeyInfo
    // carrying an ML-KEM EncryptedKey. With an explicit key and the source
    // skipped, the reference is absent for the mechanism probe too, so the
    // operation goes on with the key; read, it names a mechanism the
    // explicit key does not supply, which is refused.
    let fixture = std::fs::read_to_string(
        "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml",
    )
    .unwrap();
    let open = fixture.find("<enc:EncryptedKey").unwrap();
    let close = fixture.find("</enc:EncryptedKey>").unwrap() + "</enc:EncryptedKey>".len();
    let encrypted_key = &fixture[open..close];
    let document = format!(
        "{}<dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#ki\"/>{}<Object><KeyInfo Id=\"ki\">{encrypted_key}</KeyInfo></Object></Signature>\n",
        &fixture[..open],
        fixture[close..]
            .trim_end()
            .strip_suffix("</Signature>")
            .unwrap(),
    );
    let key = xml_sec::xmldsig::HmacVerificationKey::new(vec![0x31; 32]).unwrap();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_sources.remove(KeySourceKind::KeyInfoReference);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key(&key)
            .verify(&document)
    };
    let skipped = verify(true);
    assert!(skipped.is_ok(), "{skipped:?}");
    let mut policy = VerificationPolicy::default();
    policy.key_sources.insert(KeySourceKind::KeyInfoReference);
    assert!(
        VerifyContext::new()
            .policy(policy)
            .key(&key)
            .verify(&document)
            .is_err(),
        "a read reference names the mechanism"
    );
}
