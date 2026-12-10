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

#[test]
fn key_info_metadata_inspection_skips_as_verification_does() {
    // The metadata read a command makes before verifying passes over the
    // skipped KeyValue too, so the malformed source does not stop it; with
    // the source permitted it is read and refused as malformed.
    use xml_sec::xmldsig::parse::find_signature_node;
    use xml_sec::xmldsig::uri::UriReferenceResolver;
    let signed = signed_with_broken_key_value();
    let document = xml_sec::Document::parse(&signed).unwrap();
    let signature = find_signature_node(&document).unwrap();
    let key_info = signature
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap();
    let inspect = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        if skip {
            policy.key_sources.remove(KeySourceKind::KeyValue);
            policy.key_sources.set_skip_disabled(true);
        }
        xml_sec::xmldsig::inspect_verification_key_info(
            key_info,
            UriReferenceResolver::new(&document),
            &policy,
            xml_sec::provider::default_provider(),
            xml_sec::XmlBackend::default(),
        )
    };
    if let Err(error) = inspect(true) {
        panic!("a skipped source stopped the inspection: {error}");
    }
    assert!(inspect(false).is_err());
}

#[test]
fn a_skipped_x509_data_s_digest_selector_is_not_checked() {
    // An X509Digest without its Algorithm inside a disabled, skipped
    // X509Data ahead of the KeyValue that carries the signing key: the
    // selector is neither read nor checked, so the KeyValue verifies.
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Inclusive1_0, false),
        SignatureAlgorithm::RsaSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    let signed = SignContext::new(&key)
        .sign_with_builder("<root/>", &builder)
        .unwrap()
        .output;
    // The signing key's SubjectPublicKeyInfo, as DEREncodedKeyValue carries it.
    let spki: String = std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-pubkey.pem")
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    // A KeyInfo right after SignatureValue, under the prefix the signer used.
    let value_end = signed.find("SignatureValue>").and_then(|_| {
        signed
            .rfind("SignatureValue>")
            .map(|at| at + "SignatureValue>".len())
    });
    let value_end = value_end.expect("a SignatureValue end tag");
    let close = signed[..value_end].rfind("</").unwrap();
    let prefix = &signed[close + 2..value_end - "SignatureValue>".len()];
    let broken = format!(
        "{}<{prefix}KeyInfo><{prefix}X509Data><dsig11:X509Digest xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">AA==</dsig11:X509Digest></{prefix}X509Data><dsig11:DEREncodedKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">{spki}</dsig11:DEREncodedKeyValue></{prefix}KeyInfo>{}",
        &signed[..value_end],
        &signed[value_end..]
    );
    let resolver = DefaultKeyResolver::default();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_sources.remove(KeySourceKind::X509Data);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .verify(&broken)
    };
    assert_eq!(verify(true).unwrap().status, DsigStatus::Valid);
    assert!(verify(false).map_or(true, |result| result.status != DsigStatus::Valid));
}

#[test]
fn a_recipient_key_info_s_skipped_source_is_not_read() {
    // The ML-KEM mechanism's recipient KeyInfo holds an empty KeyValue ahead
    // of its KeyName: with KeyValue skipped, metadata inspection passes over
    // it; with KeyValue permitted, the malformed KeyValue is refused.
    use xml_sec::xmldsig::parse::find_signature_node;
    use xml_sec::xmldsig::uri::UriReferenceResolver;
    let fixture = std::fs::read_to_string(
        "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml",
    )
    .unwrap()
    .replacen(
        "<KeyName>TestKeyName-ml-kem-512",
        "<KeyValue/><KeyName>TestKeyName-ml-kem-512",
        1,
    );
    let document = xml_sec::Document::parse(&fixture).unwrap();
    let signature = find_signature_node(&document).unwrap();
    let key_info = signature
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap();
    let inspect = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(xml_sec::provider::KeyEncapsulationAlgorithm::MlKem512);
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        if skip {
            policy.key_sources.remove(KeySourceKind::KeyValue);
            policy.key_sources.set_skip_disabled(true);
        }
        xml_sec::xmldsig::inspect_verification_key_info(
            key_info,
            UriReferenceResolver::new(&document),
            &policy,
            xml_sec::provider::default_provider(),
            xml_sec::XmlBackend::default(),
        )
    };
    if let Err(error) = inspect(true) {
        panic!("a skipped recipient source stopped the inspection: {error}");
    }
    assert!(inspect(false).is_err());
}

/// A document signed with the RSA test key under no `KeyInfo`, given a
/// `KeyInfo` holding `children` (under the signer's prefix, as `{p}`)
/// followed by the signing key's `DEREncodedKeyValue`, and `objects` after it.
fn signed_with_key_info(children: &str, objects: &str) -> String {
    let key = RsaSigningKey::from_pkcs8_pem(
        &std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-key.pem").unwrap(),
    )
    .unwrap();
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Inclusive1_0, false),
        SignatureAlgorithm::RsaSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    let signed = SignContext::new(&key)
        .sign_with_builder("<root/>", &builder)
        .unwrap()
        .output;
    let spki: String = std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-pubkey.pem")
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let value_end = signed.rfind("SignatureValue>").unwrap() + "SignatureValue>".len();
    let close = signed[..value_end].rfind("</").unwrap();
    let prefix = &signed[close + 2..value_end - "SignatureValue>".len()];
    format!(
        "{}<{prefix}KeyInfo>{}<dsig11:DEREncodedKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">{spki}</dsig11:DEREncodedKeyValue></{prefix}KeyInfo>{}{}",
        &signed[..value_end],
        children.replace("{p}", prefix),
        objects.replace("{p}", prefix),
        &signed[value_end..]
    )
}

/// The refusal of a verification with a disabled key source, `reason`.
fn refused_for(
    result: &Result<xml_sec::xmldsig::VerifyResult, xml_sec::xmldsig::DsigError>,
    reason: &str,
) -> bool {
    matches!(
        result,
        Err(xml_sec::xmldsig::DsigError::Policy(
            xml_sec::policy::PolicyViolation::KeyTrust { reason: actual }
        )) if *actual == reason
    )
}

#[test]
fn a_retrieved_x509_data_is_skipped_with_x509_data() {
    // A permitted RetrievalMethod names an X509Data in the document: with
    // X509Data skipped it is not read, and the DEREncodedKeyValue verifies;
    // with X509Data refused instead, the operation refuses the source.
    let certificate: String = std::fs::read_to_string("tests/fixtures/keys/rsa/rsa-2048-cert.pem")
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let signed = signed_with_key_info(
        "<{p}RetrievalMethod URI=\"#bad\" Type=\"http://www.w3.org/2000/09/xmldsig#X509Data\"/>",
        &format!(
            "<{{p}}Object><{{p}}X509Data Id=\"bad\"><{{p}}X509Certificate>{certificate}</{{p}}X509Certificate></{{p}}X509Data></{{p}}Object>"
        ),
    );
    let resolver = DefaultKeyResolver::default();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_sources.remove(KeySourceKind::X509Data);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .verify(&signed)
    };
    let skipped = verify(true);
    assert!(
        skipped
            .as_ref()
            .is_ok_and(|result| result.status == DsigStatus::Valid),
        "{skipped:?}"
    );
    let refused = verify(false);
    assert!(
        refused_for(&refused, "X509Data key sources are disabled"),
        "{refused:?}"
    );
}

#[test]
fn a_key_value_of_a_disabled_type_is_skipped() {
    // KeyValue is permitted but not its RSA kind: the RSAKeyValue is passed
    // over unread and the DEREncodedKeyValue verifies; refusing instead of
    // skipping refuses the disabled key type.
    let signed = signed_with_key_info(
        "<{p}KeyValue><{p}RSAKeyValue><{p}Modulus>wQ==</{p}Modulus><{p}Exponent>AQAB</{p}Exponent></{p}RSAKeyValue></{p}KeyValue>",
        "",
    );
    let resolver = DefaultKeyResolver::default();
    let verify = |skip: bool| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_sources.remove(KeySourceKind::RsaKeyValue);
        policy.key_sources.set_skip_disabled(skip);
        VerifyContext::new()
            .policy(policy)
            .key_resolver(&resolver)
            .verify(&signed)
    };
    let skipped = verify(true);
    assert!(
        skipped
            .as_ref()
            .is_ok_and(|result| result.status == DsigStatus::Valid),
        "{skipped:?}"
    );
    let refused = verify(false);
    assert!(
        refused_for(&refused, "this KeyValue key type is disabled"),
        "{refused:?}"
    );
}

#[test]
fn an_unsupported_key_value_of_a_disabled_type_is_refused() {
    // An ECKeyValue with explicit parameters is read as unsupported, but it
    // is still an EC key value: with that kind disabled and no skipping,
    // the source is refused rather than passed over for the
    // DEREncodedKeyValue.
    let signed = signed_with_key_info(
        "<{p}KeyValue><dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\"><dsig11:ECParameters/></dsig11:ECKeyValue></{p}KeyValue>",
        "",
    );
    let resolver = DefaultKeyResolver::default();
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy.key_sources.remove(KeySourceKind::EcKeyValue);
    let refused = VerifyContext::new()
        .policy(policy)
        .key_resolver(&resolver)
        .verify(&signed);
    assert!(
        refused_for(&refused, "this KeyValue key type is disabled"),
        "{refused:?}"
    );
}
