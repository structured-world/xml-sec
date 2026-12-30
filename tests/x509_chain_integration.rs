#![cfg(feature = "xmldsig")]

use std::{fs, path::Path};

use der::{Decode as _, Encode as _, asn1::BitString};
use rcgen::SigningKey as _;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CrlIssuingDistributionPoint, CrlScope, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SerialNumber, date_time_ymd,
};
use structured_base64::STANDARD;
use xml_sec::XmlDomDocument as Document;
use xml_sec::policy::Instant;
use xml_sec::xmldsig::{
    KeyInfoSource, X509ChainError, X509ChainOptions, X509DataInfo, parse_key_info,
    verify_x509_certificate_chain,
};

const VERIFICATION_TIME: i64 = 1_773_964_800; // 2026-03-20T00:00:00Z

#[test]
fn default_path_validation_preflights_every_evidence_source() {
    // The convenience API must enforce the same admission as its explicit
    // overload, including unused malformed evidence before path processing.
    let limits = xml_sec::policy::ResourcePolicy::default();
    for source in 0..3 {
        let mut info = X509DataInfo::default();
        let mut anchors = Vec::new();
        let bytes = vec![0; limits.max_external_resource_bytes + 1];
        match source {
            0 => info.certificates.push(bytes),
            1 => info.crls.push(bytes),
            _ => anchors.push(bytes),
        }
        let result = verify_x509_certificate_chain(&info, &options(&anchors, false));
        assert!(
            matches!(result, Err(X509ChainError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimitExceeded {
                resource: "external resource bytes", maximum
            }
        )) if maximum == limits.max_external_resource_bytes),
            "source {source}: {result:?}"
        );
    }
}

#[test]
fn default_path_validation_counts_combined_evidence_bytes() {
    // Each item fits, but all inputs must share the default aggregate ceiling.
    let limits = xml_sec::policy::ResourcePolicy::default();
    let mut info = X509DataInfo::default();
    let count = limits.max_external_resource_total_bytes / limits.max_external_resource_bytes;
    for _ in 0..count {
        info.crls.push(vec![0; limits.max_external_resource_bytes]);
    }
    let anchors = [vec![0; 1]];
    let result = verify_x509_certificate_chain(&info, &options(&anchors, false));
    assert!(
        matches!(result, Err(X509ChainError::Policy(
        xml_sec::policy::PolicyViolation::ResourceLimitExceeded {
            resource: "aggregate external resource bytes", maximum
        }
    )) if maximum == limits.max_external_resource_total_bytes),
        "{result:?}"
    );
}

#[test]
fn direct_path_validation_preflights_every_evidence_source() {
    // Oversized borrowed DER must fail admission even if the path is empty or
    // CRL checking is disabled; malformed DER must never hide that refusal.
    for source in 0..3 {
        let mut info = X509DataInfo::default();
        let mut anchors = Vec::new();
        match source {
            0 => info.certificates.push(vec![0; 2]),
            1 => info.crls.push(vec![0; 2]),
            _ => anchors.push(vec![0; 2]),
        }
        let resources = xml_sec::policy::ResourcePolicy {
            max_external_resource_bytes: 1,
            ..Default::default()
        };
        let result = xml_sec::xmldsig::verify_x509_certificate_chain_with_resources(
            &info,
            &options(&anchors, false),
            &resources,
            xml_sec::provider::default_provider(),
        );
        assert!(
            matches!(
                result,
                Err(X509ChainError::Policy(
                    xml_sec::policy::PolicyViolation::ResourceLimitExceeded {
                        resource: "external resource bytes",
                        maximum: 1
                    }
                ))
            ),
            "source {source}: {result:?}"
        );
    }
}

#[test]
fn direct_path_validation_counts_combined_evidence_bytes() {
    // Certificate, CRL and anchor inputs share one total, not three independent
    // allowances. Exact admission still proceeds to the ordinary path error.
    let mut info = X509DataInfo::default();
    info.certificates.push(vec![0]);
    info.crls.push(vec![0]);
    let anchors = [vec![0]];
    for maximum in [2, 3] {
        let resources = xml_sec::policy::ResourcePolicy {
            max_external_resource_bytes: 1,
            max_external_resource_total_bytes: maximum,
            ..Default::default()
        };
        let result = xml_sec::xmldsig::verify_x509_certificate_chain_with_resources(
            &info,
            &options(&anchors, false),
            &resources,
            xml_sec::provider::default_provider(),
        );
        if maximum == 2 {
            assert!(
                matches!(
                    result,
                    Err(X509ChainError::Policy(
                        xml_sec::policy::PolicyViolation::ResourceLimitExceeded {
                            resource: "aggregate external resource bytes",
                            maximum: 2
                        }
                    ))
                ),
                "{result:?}"
            );
        } else {
            assert_eq!(result, Err(X509ChainError::UntrustedRoot));
        }
    }
}

#[test]
fn direct_path_validation_uses_explicit_policy_limits() {
    // The direct API must not restore default work/workspace allowances.
    let info = parsed_chain("rsa/rsa-2048-cert.pem", None);
    let anchors = [info.certificates.last().unwrap().clone()];
    for memory in [false, true] {
        let mut policy = xml_sec::policy::VerificationPolicy::default();
        if memory {
            policy.resources.max_x509_workspace_bytes = 1;
        } else {
            policy.resources.max_x509_work = 1;
        }
        let result = xml_sec::xmldsig::verify_x509_certificate_chain_with_resources(
            &info,
            &options(&anchors, false),
            &policy.resources,
            xml_sec::provider::default_provider(),
        );
        assert!(
            matches!(result, Err(X509ChainError::Policy(_))),
            "{result:?}"
        );
    }
}

fn pem_der(path: impl AsRef<Path>) -> Vec<u8> {
    let pem = fs::read_to_string(path).expect("fixture PEM should be readable");
    let mut inside_pem = false;
    let payload = pem
        .lines()
        .filter(|line| {
            if line.starts_with("-----BEGIN ") {
                inside_pem = true;
                return false;
            }
            if line.starts_with("-----END ") {
                inside_pem = false;
                return false;
            }
            inside_pem
        })
        .collect::<String>();
    STANDARD
        .decode(payload.as_bytes())
        .expect("fixture PEM should contain base64 DER")
}

fn fixture(path: &str) -> Vec<u8> {
    pem_der(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/keys")
            .join(path),
    )
}

/// A supplied path of these DER certificates, target first, in this order.
fn supplied_path(certificates: Vec<Vec<u8>>) -> X509DataInfo {
    let mut info = X509DataInfo::default();
    info.certificate_chain = (0..certificates.len()).collect();
    info.certificates = certificates;
    info
}

#[test]
fn an_over_depth_anchored_path_fails_before_its_intermediates_are_read() {
    // A supplied path that ends at a configured anchor is refused for its
    // length alone; a malformed intermediate it carries is never decoded.
    let root = fixture("cacert.pem");
    let info = supplied_path(vec![
        fixture("rsa/rsa-2048-cert.pem"),
        vec![0x30, 0x00],
        root.clone(),
    ]);
    let anchors = [root];
    let options = X509ChainOptions {
        max_chain_depth: 2,
        ..options(&anchors, false)
    };
    assert_eq!(
        verify_x509_certificate_chain(&info, &options),
        Err(X509ChainError::DepthExceeded(2))
    );
}

#[test]
fn an_over_depth_path_an_anchor_completes_fails_before_its_intermediates_are_read() {
    // The anchor appended to the supplied path counts toward its depth, so a
    // completed path that is too long is refused before a malformed
    // intermediate is decoded.
    let info = supplied_path(vec![
        fixture("rsa/rsa-2048-cert.pem"),
        vec![0x30, 0x00],
        fixture("ca2cert.pem"),
    ]);
    let anchors = [fixture("cacert.pem")];
    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::DepthExceeded(3))
    );
}

#[test]
fn an_unanchored_path_no_anchor_completes_is_untrusted_before_its_target_is_read() {
    // Without an anchor that can complete the path from its last
    // certificate, the path is untrusted; the earlier target is not decoded.
    let info = supplied_path(vec![vec![0x30, 0x00], fixture("ca2cert.pem")]);
    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&[], false)),
        Err(X509ChainError::UntrustedRoot)
    );
}

#[test]
fn an_expired_target_fails_its_time_gate_before_later_entries_are_read() {
    // RFC 5280 section 6.1.3(a)(2): the target outside its validity window
    // is reported as such, before a malformed later entry is decoded.
    let root = fixture("cacert.pem");
    let info = supplied_path(vec![
        fixture("rsa/rsa-2048-cert.pem"),
        vec![0x30, 0x00],
        root.clone(),
    ]);
    let anchors = [root];
    let options = X509ChainOptions {
        verification_time: Instant::new(7_258_118_400, 0).unwrap(), // 2200-01-01
        ..options(&anchors, false)
    };
    assert_eq!(
        verify_x509_certificate_chain(&info, &options),
        Err(X509ChainError::CertificateNotValid(0))
    );
}

fn parsed_chain(leaf_path: &str, crl: Option<Vec<u8>>) -> X509DataInfo {
    let leaf = structured_base64::STANDARD
        .encode(&fixture(leaf_path))
        .expect("test encoding");
    let intermediate = structured_base64::STANDARD
        .encode(&fixture("ca2cert.pem"))
        .expect("test encoding");
    let root = structured_base64::STANDARD
        .encode(&fixture("cacert.pem"))
        .expect("test encoding");
    let crl = crl
        .map(|der| {
            format!(
                "<X509CRL>{}</X509CRL>",
                STANDARD.encode(&der).expect("test encoding")
            )
        })
        .unwrap_or_default();
    let xml = format!(
        r#"<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>
            <X509Certificate>{root}</X509Certificate>
            <X509Certificate>{leaf}</X509Certificate>
            <X509Certificate>{intermediate}</X509Certificate>
            {crl}
        </X509Data></KeyInfo>"#
    );
    let document = Document::parse(&xml).expect("fixture XML should parse");
    let key_info = parse_key_info(document.root_element()).expect("fixture KeyInfo should parse");
    match key_info
        .sources
        .into_iter()
        .next()
        .expect("X509Data source should exist")
    {
        KeyInfoSource::X509Data(info) => info,
        other => panic!("expected X509Data, got {other:?}"),
    }
}

fn options(trusted_certs: &[Vec<u8>], check_crls: bool) -> X509ChainOptions<'_> {
    X509ChainOptions {
        // Explicit synthetic UTC coverage belongs to this test request, never
        // to the library's defaults or a hidden network/clock lookup.
        utc_facts: Some(
            structured_pkix::temporal::LeapTable::new(-2_208_988_800, 4_102_444_800, &[])
                .expect("test UTC facts"),
        ),
        trusted_certs,
        verification_time: Instant::new(VERIFICATION_TIME, 0).unwrap(),
        max_chain_depth: 3,
        check_crls,
        allowed_extended_key_usages: None,
        rsa_keys: xml_sec::policy::RsaKeyPolicy::default(),
        dsa_keys: xml_sec::policy::DsaKeyPolicy::default(),
        certificate_signature_algorithms: None,
        validity_model: xml_sec::policy::CertificateValidityModel::Shell,
        crl_issuer_anchor: xml_sec::policy::CrlIssuerAnchor::SameAsTarget,
    }
}

fn generated_chain(
    root_constraints: BasicConstraints,
    intermediate_is_ca: IsCa,
    intermediate_key_usages: Vec<KeyUsagePurpose>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "root");
    root_params.is_ca = IsCa::Ca(root_constraints);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Every edge of the chain is signed with ecdsa-with-SHA256, the
    // algorithm the tests' certificate allowlists name.
    let root = rcgen::CertifiedIssuer::self_signed(
        root_params,
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
    )
    .unwrap();

    let mut intermediate_params = CertificateParams::new(Vec::new()).unwrap();
    intermediate_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "intermediate");
    intermediate_params.is_ca = intermediate_is_ca;
    intermediate_params.key_usages = intermediate_key_usages;
    let intermediate = rcgen::CertifiedIssuer::signed_by(
        intermediate_params,
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        &root,
    )
    .unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &intermediate)
        .unwrap();

    (
        leaf.der().to_vec(),
        intermediate.der().to_vec(),
        root.der().to_vec(),
    )
}

fn generated_info(certificates: Vec<Vec<u8>>) -> X509DataInfo {
    let mut info = X509DataInfo::default();
    info.certificate_chain = (0..certificates.len()).collect();
    info.certificates = certificates;
    info
}

#[test]
#[cfg(all(feature = "experimental-pq", feature = "xmldsig-sign"))]
fn pq_issuer_path_requires_the_independent_certificate_allowlist() {
    use der::asn1::{Any, ObjectIdentifier};
    use xml_sec::provider::X509SignatureAlgorithm;
    use xml_sec::xmldsig::{
        DigestAlgorithm, PostQuantumSigningKey, PqAlgorithm, SignatureAlgorithm, SignatureContext,
        SigningKey,
    };
    // A classical XML signature can use a PQ-authenticated certificate path;
    // certificate permission is independent and must survive public validation.
    let (leaf, intermediate, root) = generated_chain(
        BasicConstraints::Unconstrained,
        IsCa::Ca(BasicConstraints::Unconstrained),
        vec![KeyUsagePurpose::KeyCertSign],
    );
    let parameter = PqAlgorithm::MlDsa44;
    let key = PostQuantumSigningKey::from_pkcs8_der(
        parameter,
        include_bytes!("fixtures/xmldsig/keys/ml-dsa/ml-dsa-44-key.der"),
    )
    .unwrap();
    let mut root = Vec::<Any>::from_der(&root).unwrap();
    let mut root_tbs = Vec::<Any>::from_der(&root[0].to_der().unwrap()).unwrap();
    root_tbs[6] = Any::from_der(key.public_key_info().unwrap().spki_der().unwrap()).unwrap();
    root[0] = Any::from_der(&root_tbs.to_der().unwrap()).unwrap();
    let root = root.to_der().unwrap();
    let mut intermediate = Vec::<Any>::from_der(&intermediate).unwrap();
    let mut tbs = Vec::<Any>::from_der(&intermediate[0].to_der().unwrap()).unwrap();
    let identifier = Any::from_der(
        &vec![Any::encode_from(&parameter.oid().parse::<ObjectIdentifier>().unwrap()).unwrap()]
            .to_der()
            .unwrap(),
    )
    .unwrap();
    tbs[2] = identifier.clone();
    intermediate[1] = identifier;
    let tbs_der = tbs.to_der().unwrap();
    let signature = xml_sec::provider::default_provider()
        .sign_with_context(
            &key,
            SignatureAlgorithm::PostQuantum(parameter),
            &SignatureContext::default(),
            &tbs_der,
        )
        .unwrap();
    intermediate[0] = Any::from_der(&tbs_der).unwrap();
    intermediate[2] = Any::encode_from(&BitString::from_bytes(&signature).unwrap()).unwrap();
    let info = generated_info(vec![leaf, intermediate.to_der().unwrap(), root.clone()]);
    let anchors = [root];
    let mut options = options(&anchors, false);
    assert!(matches!(
        verify_x509_certificate_chain(&info, &options),
        Err(X509ChainError::Policy(_))
    ));
    let policy = xml_sec::policy::KeyTrustPolicy {
        certificate_signature_algorithms: Some(
            xml_sec::policy::CertificateSignatureAlgorithms::Allowlist(
                [
                    X509SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
                    X509SignatureAlgorithm::PostQuantum(parameter),
                ]
                .into(),
            ),
        ),
        ..Default::default()
    };
    options.certificate_signature_algorithms = policy.certificate_signature_algorithms.as_ref();
    verify_x509_certificate_chain(&info, &options).unwrap();
    let restricted = xml_sec::policy::KeyTrustPolicy {
        certificate_signature_algorithms: Some(
            xml_sec::policy::CertificateSignatureAlgorithms::Allowlist(
                [X509SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)].into(),
            ),
        ),
        ..Default::default()
    };
    options.certificate_signature_algorithms = restricted.certificate_signature_algorithms.as_ref();
    assert!(matches!(
        verify_x509_certificate_chain(&info, &options),
        Err(X509ChainError::Policy(_))
    ));
}

#[test]
fn validates_unordered_chain_against_explicit_anchor() {
    let info = parsed_chain("rsa/rsa-2048-cert.pem", None);
    let anchors = [fixture("cacert.pem")];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn validates_chain_completed_by_external_anchor() {
    let (leaf, intermediate, root) = generated_chain(
        BasicConstraints::Unconstrained,
        IsCa::Ca(BasicConstraints::Unconstrained),
        vec![KeyUsagePurpose::KeyCertSign],
    );
    let info = generated_info(vec![leaf, intermediate]);
    let anchors = [root];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn rejects_malformed_configured_anchor_even_when_another_anchor_matches() {
    let info = parsed_chain("rsa/rsa-2048-cert.pem", None);
    let anchors = [vec![1, 2, 3], fixture("cacert.pem")];

    assert!(matches!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::InvalidDer {
            kind: "certificate",
            ..
        })
    ));
}

#[test]
fn selects_signature_verifying_anchor_when_subjects_match() {
    let mut first_params = CertificateParams::new(Vec::new()).unwrap();
    first_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    first_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    first_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let first =
        rcgen::CertifiedIssuer::self_signed(first_params, KeyPair::generate().unwrap()).unwrap();

    let mut second_params = CertificateParams::new(Vec::new()).unwrap();
    second_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    second_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    second_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let second =
        rcgen::CertifiedIssuer::self_signed(second_params, KeyPair::generate().unwrap()).unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &second)
        .unwrap();
    let info = generated_info(vec![leaf.der().to_vec()]);
    let anchors = [first.der().to_vec(), second.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn selects_fully_valid_anchor_when_signing_keys_match() {
    let anchor_key = KeyPair::generate().unwrap();
    let anchor_key_der = anchor_key.serialize_der();

    let mut expired_params = CertificateParams::new(Vec::new()).unwrap();
    expired_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    expired_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    expired_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    expired_params.not_before = date_time_ymd(2020, 1, 1);
    expired_params.not_after = date_time_ymd(2021, 1, 1);
    let expired = rcgen::CertifiedIssuer::self_signed(
        expired_params,
        KeyPair::try_from(anchor_key_der.as_slice()).unwrap(),
    )
    .unwrap();

    let mut valid_params = CertificateParams::new(Vec::new()).unwrap();
    valid_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    valid_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    valid_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let valid = rcgen::CertifiedIssuer::self_signed(valid_params, anchor_key).unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &valid)
        .unwrap();
    let info = generated_info(vec![leaf.der().to_vec()]);
    let anchors = [expired.der().to_vec(), valid.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn replaces_embedded_rollover_root_with_trusted_anchor() {
    let root_key = KeyPair::generate().unwrap();
    let root_key_der = root_key.serialize_der();

    let mut expired_params = CertificateParams::new(Vec::new()).unwrap();
    expired_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    expired_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    expired_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    expired_params.not_before = date_time_ymd(2020, 1, 1);
    expired_params.not_after = date_time_ymd(2021, 1, 1);
    let expired = rcgen::CertifiedIssuer::self_signed(expired_params, root_key).unwrap();

    let mut renewed_params = CertificateParams::new(Vec::new()).unwrap();
    renewed_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "shared root");
    renewed_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    renewed_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let renewed = rcgen::CertifiedIssuer::self_signed(
        renewed_params,
        KeyPair::try_from(root_key_der.as_slice()).unwrap(),
    )
    .unwrap();

    let mut intermediate_params = CertificateParams::new(Vec::new()).unwrap();
    intermediate_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "intermediate");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    intermediate_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let intermediate = rcgen::CertifiedIssuer::signed_by(
        intermediate_params,
        KeyPair::generate().unwrap(),
        &expired,
    )
    .unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &intermediate)
        .unwrap();
    let info = generated_info(vec![
        leaf.der().to_vec(),
        intermediate.der().to_vec(),
        expired.der().to_vec(),
    ]);
    let anchors = [renewed.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn rejects_unrelated_self_signed_certificate_at_path_tail() {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "trusted root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();

    let mut intermediate_params = CertificateParams::new(Vec::new()).unwrap();
    intermediate_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "intermediate");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    intermediate_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let intermediate =
        rcgen::CertifiedIssuer::signed_by(intermediate_params, KeyPair::generate().unwrap(), &root)
            .unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &intermediate)
        .unwrap();

    let mut unrelated_params = CertificateParams::new(Vec::new()).unwrap();
    unrelated_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "unrelated root");
    unrelated_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    unrelated_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let unrelated =
        rcgen::CertifiedIssuer::self_signed(unrelated_params, KeyPair::generate().unwrap())
            .unwrap();

    let info = generated_info(vec![
        leaf.der().to_vec(),
        intermediate.der().to_vec(),
        unrelated.der().to_vec(),
    ]);
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::UntrustedRoot)
    );
}

#[test]
fn rejects_leaf_without_signature_key_usage() {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let info = generated_info(vec![leaf.der().to_vec()]);
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::InvalidKeyUsage {
            position: 0,
            required: "digitalSignature or nonRepudiation",
        })
    );
}

#[test]
fn rejects_non_ca_issuer() {
    let (leaf, intermediate, root) = generated_chain(
        BasicConstraints::Unconstrained,
        IsCa::NoCa,
        vec![KeyUsagePurpose::KeyCertSign],
    );
    let info = generated_info(vec![leaf, intermediate, root.clone()]);
    let anchors = [root];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::IssuerNotCa(1))
    );
}

#[test]
fn rejects_ca_without_key_cert_sign_usage() {
    let (leaf, intermediate, root) = generated_chain(
        BasicConstraints::Unconstrained,
        IsCa::Ca(BasicConstraints::Unconstrained),
        vec![KeyUsagePurpose::DigitalSignature],
    );
    let info = generated_info(vec![leaf, intermediate, root.clone()]);
    let anchors = [root];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::InvalidKeyUsage {
            position: 1,
            required: "keyCertSign",
        })
    );
}

#[test]
fn rejects_path_length_constraint_violation() {
    let (leaf, intermediate, root) = generated_chain(
        BasicConstraints::Constrained(0),
        IsCa::Ca(BasicConstraints::Unconstrained),
        vec![KeyUsagePurpose::KeyCertSign],
    );
    let info = generated_info(vec![leaf, intermediate, root.clone()]);
    let anchors = [root];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::PathLengthExceeded {
            position: 2,
            limit: 0
        })
    );
}

#[test]
fn rejects_chain_without_matching_trust_anchor() {
    let info = parsed_chain("rsa/rsa-2048-cert.pem", None);

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&[], false)),
        Err(X509ChainError::UntrustedRoot)
    );
}

#[test]
fn rejects_expired_leaf_at_selected_verification_time() {
    let info = parsed_chain("rsa/rsa-expired-cert.pem", None);
    let anchors = [fixture("cacert.pem")];
    let mut expired_time = options(&anchors, false);
    expired_time.verification_time = Instant::new(493_008 * 3600, 0).unwrap();

    assert_eq!(
        verify_x509_certificate_chain(&info, &expired_time),
        Err(X509ChainError::CertificateNotValid(0))
    );
}

#[test]
fn rejects_path_longer_than_configured_depth() {
    let info = parsed_chain("rsa/rsa-2048-cert.pem", None);
    let anchors = [fixture("cacert.pem")];
    let mut limited = options(&anchors, false);
    limited.max_chain_depth = 2;

    assert_eq!(
        verify_x509_certificate_chain(&info, &limited),
        Err(X509ChainError::DepthExceeded(2))
    );
}

#[test]
fn rejects_certificate_with_tampered_signature() {
    let mut info = parsed_chain("rsa/rsa-2048-cert.pem", None);
    let leaf_index = info.certificate_chain[0];
    let last_byte = info.certificates[leaf_index]
        .last_mut()
        .expect("fixture certificate should not be empty");
    *last_byte ^= 1;
    let anchors = [fixture("cacert.pem")];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Err(X509ChainError::InvalidSignature(0))
    );
}

#[test]
fn rejects_legacy_crl_issuer_without_key_usage() {
    // RFC 10007 section 4 requires KeyUsage on the donor's v3 issuer even
    // though the CRL signature is valid and the leaf serial is listed as revoked.
    let crl = fixture("rsa/rsa-2048-cert-revoked-crl.pem");
    let info = parsed_chain("rsa/rsa-2048-cert.pem", Some(crl));
    let anchors = [fixture("cacert.pem")];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Err(X509ChainError::InvalidKeyUsage {
            position: 1,
            required: "cRLSign"
        })
    );
}

#[test]
fn ignores_supplied_crl_when_revocation_checking_is_disabled() {
    let crl = fixture("rsa/rsa-2048-cert-revoked-crl.pem");
    let info = parsed_chain("rsa/rsa-2048-cert.pem", Some(crl));
    let anchors = [fixture("cacert.pem")];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, false)),
        Ok(())
    );
}

#[test]
fn rejects_malformed_crl_when_revocation_checking_is_enabled() {
    let info = parsed_chain("rsa/rsa-2048-cert.pem", Some(vec![1, 2, 3]));
    let anchors = [fixture("cacert.pem")];

    let result = verify_x509_certificate_chain(&info, &options(&anchors, true));
    assert!(
        matches!(
            &result,
            Err(X509ChainError::Processing(error)) if error.code()
                == structured_pkix::ErrorCode::Encoding(structured_asn1::ErrorCode::UnexpectedEnd)
        ),
        "{result:?}"
    );
}

#[test]
fn crl_time_qualification_requires_explicit_covered_utc_facts() {
    // The public adapter must not silently invent UTC facts, round past an
    // expiry boundary, or treat a future-dated entry as already revoked.
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "UTC evidence issuer");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = rcgen::CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params.serial_number = Some(SerialNumber::from(42_u64));
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(42_u64),
            revocation_time: date_time_ymd(2026, 3, 16),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();
    let mut info = generated_info(vec![leaf.der().to_vec(), root.der().to_vec()]);
    info.crls.push(crl.der().to_vec());
    let anchors = [root.der().to_vec()];
    let mut inputs = options(&anchors, true);
    inputs.utc_facts = None;
    assert_eq!(
        verify_x509_certificate_chain(&info, &inputs),
        Err(X509ChainError::MissingUtcFacts)
    );
    let verification_second = VERIFICATION_TIME;
    inputs.utc_facts = Some(
        structured_pkix::temporal::LeapTable::new(
            verification_second - 1,
            verification_second + 1,
            &[],
        )
        .unwrap(),
    );
    assert_eq!(
        verify_x509_certificate_chain(&info, &inputs),
        Err(X509ChainError::CrlTimeUncertain {
            index: 0,
            reason: structured_pkix::temporal::Uncertainty::OutsideCoverage,
        })
    );
    inputs.utc_facts = options(&anchors, true).utc_facts;
    assert_eq!(
        verify_x509_certificate_chain(&info, &inputs),
        Err(X509ChainError::Revoked(0))
    );
    let at_date = |year, month, day| {
        Instant::new(date_time_ymd(year, month, day).unix_timestamp(), 0).unwrap()
    };
    inputs.verification_time = at_date(2026, 3, 15);
    assert_eq!(verify_x509_certificate_chain(&info, &inputs), Ok(()));
    inputs.verification_time = at_date(2026, 4, 15);
    assert_eq!(
        verify_x509_certificate_chain(&info, &inputs),
        Err(X509ChainError::Revoked(0))
    );
    inputs.verification_time = Instant::new(
        inputs.verification_time.seconds(),
        inputs.verification_time.nanos() + 1,
    )
    .unwrap();
    assert_eq!(
        verify_x509_certificate_chain(&info, &inputs),
        Err(X509ChainError::InvalidCrl(0))
    );
}

#[test]
fn rejects_crl_without_next_update() {
    // RFC 5280 conforming issuers always provide nextUpdate; accepting an
    // unbounded CRL would leave freshness undefined after thisUpdate.
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "missing nextUpdate root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();
    let leaf = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();

    let mut unsigned: x509_cert::crl::CertificateList =
        x509_cert::crl::CertificateList::from_der(crl.der()).unwrap();
    unsigned.tbs_cert_list.next_update = None;
    let signature = root
        .key()
        .sign(&unsigned.tbs_cert_list.to_der().unwrap())
        .unwrap();
    unsigned.signature = BitString::from_bytes(&signature).unwrap();

    let mut info = generated_info(vec![leaf.der().to_vec(), root.der().to_vec()]);
    info.crls.push(unsigned.to_der().unwrap());
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Err(X509ChainError::InvalidCrl(0))
    );
}

#[test]
fn crl_issuer_v3_requires_key_usage_and_crl_sign() {
    // RFC 10007 section 4 updates RFC 5280 6.3.3(f): v3 requires KeyUsage/cRLSign;
    // Exercise the public chain verifier with signed DER,
    // not a mocked certificate accessor, and keep signature/key identity unchanged.
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "CRL usage authority");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = rcgen::CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let leaf = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();
    for (usage, accepted) in [(None, false), (Some(false), false), (Some(true), true)] {
        use der::{Tagged as _, asn1::Any};
        let mut certificate = Vec::<Any>::from_der(root.der()).unwrap();
        let mut tbs = Vec::<Any>::from_der(&certificate[0].to_der().unwrap()).unwrap();
        {
            let field = tbs.last_mut().unwrap();
            let mut extensions = x509_cert::ext::Extensions::from_der(field.value()).unwrap();
            if usage.is_none() {
                extensions.retain(|extension| extension.extn_id.to_string() != "2.5.29.15");
            } else if usage == Some(false) {
                let extension = extensions
                    .iter_mut()
                    .find(|extension| extension.extn_id.to_string() == "2.5.29.15")
                    .unwrap();
                // DER BIT STRING containing keyCertSign only (bit 5), not cRLSign (bit 6).
                extension.extn_value =
                    der::asn1::OctetString::new([0x03, 0x02, 0x02, 0x04]).unwrap();
            }
            *field = Any::new(field.tag(), extensions.to_der().unwrap()).unwrap();
        }
        let tbs_der = tbs.to_der().unwrap();
        certificate[0] = Any::from_der(&tbs_der).unwrap();
        certificate[2] =
            Any::encode_from(&BitString::from_bytes(&root.key().sign(&tbs_der).unwrap()).unwrap())
                .unwrap();
        let issuer = certificate.to_der().unwrap();
        let anchors = [issuer.clone()];
        let mut info = generated_info(vec![leaf.der().to_vec(), issuer]);
        info.crls.push(crl.der().to_vec());
        let result = verify_x509_certificate_chain(&info, &options(&anchors, true));
        let expected = if accepted {
            Ok(())
        } else {
            Err(X509ChainError::InvalidKeyUsage {
                position: 1,
                required: "cRLSign",
            })
        };
        assert_eq!(result, expected, "v3 cRLSign={usage:?}");
        // The new rule must not affect operations where CRL checking is disabled.
        assert_eq!(
            verify_x509_certificate_chain(&info, &options(&anchors, false)),
            Ok(())
        );
    }
}

#[test]
fn ignores_authenticated_crl_outside_the_targets_distribution_scope() {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "scoped CRL root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();
    let leaf = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["https://example.test/root.crl".into()],
            },
            scope: Some(CrlScope::UserCertsOnly),
        }),
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();
    let mut info = generated_info(vec![leaf.der().to_vec(), root.der().to_vec()]);
    info.crls.push(crl.der().to_vec());
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Ok(())
    );
}

#[test]
fn explicit_crl_distribution_names_keep_encoded_identity() {
    // RFC 5280 §5.2.5 requires identical encoding for explicit DP/IDP names;
    // general URI host normalization must not make a different encoding applicable.
    // https://www.rfc-editor.org/rfc/rfc5280#section-5.2.5
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();
    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params.serial_number = Some(SerialNumber::from(42_u64));
    leaf_params.crl_distribution_points = vec![CrlDistributionPoint {
        uris: vec!["https://example.test/root.crl".into()],
    }];
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let anchors = [root.der().to_vec()];
    for (uri, expected) in [
        (
            "https://example.test/root.crl",
            Err(X509ChainError::Revoked(0)),
        ),
        ("https://EXAMPLE.test/root.crl", Ok(())),
    ] {
        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2026, 3, 15),
            next_update: date_time_ymd(2026, 4, 15),
            crl_number: SerialNumber::from(1_u64),
            issuing_distribution_point: Some(CrlIssuingDistributionPoint {
                distribution_point: CrlDistributionPoint {
                    uris: vec![uri.into()],
                },
                scope: Some(CrlScope::UserCertsOnly),
            }),
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(42_u64),
                revocation_time: date_time_ymd(2026, 3, 16),
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&root)
        .unwrap();
        let mut info = generated_info(vec![leaf.der().to_vec(), root.der().to_vec()]);
        info.crls.push(crl.der().to_vec());
        assert_eq!(
            verify_x509_certificate_chain(&info, &options(&anchors, true)),
            expected,
            "{uri}"
        );
    }
}

#[test]
fn partial_crl_absence_requires_complete_authenticated_reason_coverage() {
    // RFC 5280 §6.3.3(d),(l): absence is qualified only for covered reasons;
    // complementary authenticated complete lists may establish all reasons.
    use x509_cert::ext::pkix::crl::dp::{IssuingDistributionPoint, Reasons};
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = rcgen::CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let leaf = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &root)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();
    let base: x509_cert::crl::CertificateList =
        x509_cert::crl::CertificateList::from_der(crl.der()).unwrap();
    let scoped =
        |reason: Reasons| {
            let mut encoded = base.clone();
            let point = IssuingDistributionPoint {
                distribution_point: None,
                only_contains_user_certs: false,
                only_contains_ca_certs: false,
                only_some_reasons: Some(reason.into()),
                indirect_crl: false,
                only_contains_attribute_certs: false,
            };
            encoded.tbs_cert_list.crl_extensions.as_mut().unwrap().push(
                x509_cert::ext::Extension {
                    extn_id: der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28"),
                    critical: true,
                    extn_value: der::asn1::OctetString::new(point.to_der().unwrap()).unwrap(),
                },
            );
            let signature = root
                .key()
                .sign(&encoded.tbs_cert_list.to_der().unwrap())
                .unwrap();
            encoded.signature = BitString::from_bytes(&signature).unwrap();
            encoded.to_der().unwrap()
        };
    let anchors = [root.der().to_vec()];
    let mut info = generated_info(vec![leaf.der().to_vec(), root.der().to_vec()]);
    info.crls.push(scoped(Reasons::KeyCompromise));
    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Err(X509ChainError::IncompleteCrlCoverage(0))
    );
    for reason in [
        Reasons::CaCompromise,
        Reasons::AffiliationChanged,
        Reasons::Superseded,
        Reasons::CessationOfOperation,
        Reasons::CertificateHold,
        Reasons::PrivilegeWithdrawn,
        Reasons::AaCompromise,
    ] {
        info.crls.push(scoped(reason));
    }
    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Ok(())
    );
}

#[test]
fn ignores_unsupported_scope_on_unrelated_crl() {
    // Scope extensions are meaningful only after a CRL has been authenticated
    // against the issuer selected for the certificate path.
    let mut selected_root_params = CertificateParams::new(Vec::new()).unwrap();
    selected_root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "selected root");
    selected_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    selected_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let selected_root =
        rcgen::CertifiedIssuer::self_signed(selected_root_params, KeyPair::generate().unwrap())
            .unwrap();
    let leaf = CertificateParams::new(Vec::new())
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &selected_root)
        .unwrap();

    let mut unrelated_root_params = CertificateParams::new(Vec::new()).unwrap();
    unrelated_root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "unrelated root");
    unrelated_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    unrelated_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let unrelated_root =
        rcgen::CertifiedIssuer::self_signed(unrelated_root_params, KeyPair::generate().unwrap())
            .unwrap();
    let unrelated_crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["https://example.test/unrelated.crl".into()],
            },
            scope: Some(CrlScope::UserCertsOnly),
        }),
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&unrelated_root)
    .unwrap();
    let mut info = generated_info(vec![leaf.der().to_vec(), selected_root.der().to_vec()]);
    info.crls.push(unrelated_crl.der().to_vec());
    let anchors = [selected_root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Ok(())
    );
}

#[test]
fn rejects_crl_signed_by_certificate_without_crl_sign_usage() {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();

    let issuer_key = KeyPair::generate().unwrap();
    let mut cert_params = CertificateParams::new(Vec::new()).unwrap();
    cert_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "issuer");
    cert_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cert_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let issuer_cert = cert_params.signed_by(&issuer_key, &root).unwrap();

    let mut signing_params = CertificateParams::new(Vec::new()).unwrap();
    signing_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "issuer");
    signing_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    signing_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(signing_params, issuer_key);

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &issuer)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();
    let mut info = generated_info(vec![
        leaf.der().to_vec(),
        issuer_cert.der().to_vec(),
        root.der().to_vec(),
    ]);
    info.crls.push(crl.der().to_vec());
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Err(X509ChainError::InvalidKeyUsage {
            position: 1,
            required: "cRLSign",
        })
    );
}

#[test]
fn same_name_ca_rollover_skips_crl_from_the_previous_key() {
    // Issuer names are not key identities. A stale same-name CRL must not
    // prevent the selected issuer's CRL from revoking the target certificate.
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "rollover root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();

    let issuer_params = || {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rollover issuer");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    };
    let old_issuer = Issuer::new(issuer_params(), KeyPair::generate().unwrap());
    let current_key = KeyPair::generate().unwrap();
    let current_certificate = issuer_params().signed_by(&current_key, &root).unwrap();
    let current_issuer = Issuer::new(issuer_params(), current_key);

    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params.serial_number = Some(SerialNumber::from(42_u64));
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "rollover leaf");
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &current_issuer)
        .unwrap();
    let crl_params = |number, revoked_certs| CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let old_crl = crl_params(1_u64, Vec::new())
        .signed_by(&old_issuer)
        .unwrap();
    let current_crl = crl_params(
        2_u64,
        vec![RevokedCertParams {
            serial_number: SerialNumber::from(42_u64),
            revocation_time: date_time_ymd(2026, 3, 16),
            reason_code: None,
            invalidity_date: None,
        }],
    )
    .signed_by(&current_issuer)
    .unwrap();
    let mut info = generated_info(vec![
        leaf.der().to_vec(),
        current_certificate.der().to_vec(),
        root.der().to_vec(),
    ]);
    info.crls = vec![old_crl.der().to_vec(), current_crl.der().to_vec()];
    let anchors = [root.der().to_vec()];

    assert_eq!(
        verify_x509_certificate_chain(&info, &options(&anchors, true)),
        Err(X509ChainError::Revoked(0))
    );
}

/// How a leaf issued in 2024 validates in 2026 when its intermediate was
/// revoked for `reason` after issuing it, under `model`.
fn validate_after_issuer_revocation(
    reason: rcgen::RevocationReason,
    model: xml_sec::policy::CertificateValidityModel,
) -> Result<(), X509ChainError> {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "root");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root =
        rcgen::CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();
    let mut intermediate_params = CertificateParams::new(Vec::new()).unwrap();
    intermediate_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "intermediate");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    intermediate_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    intermediate_params.serial_number = Some(SerialNumber::from(42_u64));
    let intermediate =
        rcgen::CertifiedIssuer::signed_by(intermediate_params, KeyPair::generate().unwrap(), &root)
            .unwrap();
    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    leaf_params.not_before = date_time_ymd(2024, 1, 1);
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &intermediate)
        .unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(42_u64),
            revocation_time: date_time_ymd(2026, 3, 16),
            reason_code: Some(reason),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&root)
    .unwrap();
    let mut info = generated_info(vec![
        leaf.der().to_vec(),
        intermediate.der().to_vec(),
        root.der().to_vec(),
    ]);
    info.crls.push(crl.der().to_vec());
    let anchors = [root.der().to_vec()];
    verify_x509_certificate_chain(
        &info,
        &X509ChainOptions {
            validity_model: model,
            ..options(&anchors, true)
        },
    )
}

#[test]
fn the_chain_model_holds_the_anchor_to_its_issuance() {
    // A root valid 2020 to 2025 issued an intermediate in 2020 that issued a
    // leaf in 2024. In 2026 the shell model refuses the expired anchor; the
    // chain model holds the anchor, as every issuer, to the time it issued.
    use xml_sec::policy::CertificateValidityModel::{Chain, Shell};
    let authority = |name: &str, to: i32| {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(to, 1, 1);
        params
    };
    let root =
        rcgen::CertifiedIssuer::self_signed(authority("root", 2025), KeyPair::generate().unwrap())
            .unwrap();
    let intermediate = rcgen::CertifiedIssuer::signed_by(
        authority("intermediate", 2030),
        KeyPair::generate().unwrap(),
        &root,
    )
    .unwrap();
    let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    leaf_params.not_before = date_time_ymd(2024, 1, 1);
    leaf_params.not_after = date_time_ymd(2028, 1, 1);
    let leaf = leaf_params
        .signed_by(&KeyPair::generate().unwrap(), &intermediate)
        .unwrap();
    let info = generated_info(vec![leaf.der().to_vec(), intermediate.der().to_vec()]);
    let anchors = [root.der().to_vec()];
    let under = |validity_model| {
        verify_x509_certificate_chain(
            &info,
            &X509ChainOptions {
                validity_model,
                ..options(&anchors, false)
            },
        )
    };
    assert_eq!(under(Shell), Err(X509ChainError::CertificateNotValid(2)));
    assert_eq!(under(Chain), Ok(()));
}

#[test]
fn the_chain_model_keeps_an_issuance_before_a_non_compromise_revocation() {
    // Common PKI v2.0 Part 9 6, as ETSI EN 319 102-1 V1.4.1 5.2.6.4 step 4
    // invokes it: under the chain model an intermediate revoked after it
    // issued the leaf still issued it validly, unless the reason (here a key
    // compromise) puts that issuance in doubt. The shell model holds the
    // intermediate to the validation time whatever the reason.
    use rcgen::RevocationReason::{KeyCompromise, Superseded};
    use xml_sec::policy::CertificateValidityModel::{Chain, Shell};
    assert_eq!(validate_after_issuer_revocation(Superseded, Chain), Ok(()));
    assert_eq!(
        validate_after_issuer_revocation(KeyCompromise, Chain),
        Err(X509ChainError::Revoked(1))
    );
    assert_eq!(
        validate_after_issuer_revocation(Superseded, Shell),
        Err(X509ChainError::Revoked(1))
    );
}
