#![cfg(feature = "xmldsig")]
//! CRLs signed by another key of the certificate issuer: after a CA key
//! rollover, or by a CA that keeps a separate CRL signing key. RFC 5280
//! section 6.3.3(f) authenticates such a list through the CRL issuer's own
//! certification path, not through the certificate the target's path uses.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CertifiedIssuer, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
    SerialNumber, date_time_ymd,
};
use xml_sec::policy::{Instant, ResourcePolicy};
use xml_sec::xmldsig::{
    X509ChainError, X509ChainOptions, X509DataInfo, verify_x509_certificate,
    verify_x509_certificate_chain,
};

const VERIFICATION_TIME: i64 = 1_773_964_800; // 2026-03-20T00:00:00Z
const LEAF_SERIAL: u64 = 42;
const CA_NAME: &str = "rollover CA";

type Root = CertifiedIssuer<'static, KeyPair>;

fn ca_params(name: &str, usages: &[KeyUsagePurpose]) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = usages.to_vec();
    params
}

const CA_USAGES: &[KeyUsagePurpose] = &[KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

fn root(name: &str) -> Root {
    CertifiedIssuer::self_signed(ca_params(name, CA_USAGES), KeyPair::generate().unwrap()).unwrap()
}

/// One key of the CA with the certificate `root` issued for it.
struct CaKey {
    certificate: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

fn ca_key(params: CertificateParams, root: &Root) -> CaKey {
    let key = KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, root).unwrap();
    CaKey {
        certificate,
        issuer: Issuer::new(params, key),
    }
}

fn leaf(issuer: &Issuer<'_, KeyPair>) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    params.serial_number = Some(SerialNumber::from(LEAF_SERIAL));
    params
        .signed_by(&KeyPair::generate().unwrap(), issuer)
        .unwrap()
        .der()
        .to_vec()
}

/// A current CRL of `issuer`, listing the leaf when `revokes`.
fn crl(issuer: &Issuer<'_, KeyPair>, revokes: bool) -> Vec<u8> {
    let entry = RevokedCertParams {
        serial_number: SerialNumber::from(LEAF_SERIAL),
        revocation_time: date_time_ymd(2026, 3, 16),
        reason_code: None,
        invalidity_date: None,
    };
    CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 3, 15),
        next_update: date_time_ymd(2026, 4, 15),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: revokes.then_some(entry).into_iter().collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
    .der()
    .to_vec()
}

fn options(anchors: &[Vec<u8>]) -> X509ChainOptions<'_> {
    X509ChainOptions {
        utc_facts: Some(
            structured_pkix::temporal::LeapTable::new(-2_208_988_800, 4_102_444_800, &[])
                .expect("test UTC facts"),
        ),
        trusted_certs: anchors,
        verification_time: Instant::new(VERIFICATION_TIME, 0).unwrap(),
        max_chain_depth: 5,
        check_crls: true,
        allowed_extended_key_usages: None,
        rsa_keys: xml_sec::policy::RsaKeyPolicy::default(),
        dsa_keys: xml_sec::policy::DsaKeyPolicy::default(),
        certificate_signature_algorithms: None,
        validity_model: xml_sec::policy::CertificateValidityModel::Shell,
    }
}

/// The verdict on `path[0]` with `others` and `crl` supplied beside its path,
/// which the assembled-chain and the path-searching entry points must share.
fn verdict(
    path: &[Vec<u8>],
    others: &[Vec<u8>],
    crl: &[u8],
    anchors: &[Vec<u8>],
) -> Result<(), X509ChainError> {
    let mut info = X509DataInfo::default();
    info.certificate_chain = (0..path.len()).collect();
    info.certificates = path.iter().chain(others).cloned().collect();
    info.crls = vec![crl.to_vec()];
    let assembled = verify_x509_certificate_chain(&info, &options(anchors));

    let intermediates: Vec<&[u8]> = path[1..].iter().chain(others).map(Vec::as_slice).collect();
    let searched = verify_x509_certificate(
        &path[0],
        &intermediates,
        &[crl],
        &options(anchors),
        16,
        &ResourcePolicy::default(),
        xml_sec::provider::default_provider(),
    )
    .map(drop);
    assert_eq!(assembled, searched, "both entry points agree");
    assembled
}

/// A leaf of the CA's old key under one root.
struct Rollover {
    root: Root,
    path: Vec<Vec<u8>>,
}

impl Rollover {
    fn new(old_usages: &[KeyUsagePurpose]) -> Self {
        let root = root("root");
        let old = ca_key(ca_params(CA_NAME, old_usages), &root);
        let path = vec![leaf(&old.issuer), old.certificate.der().to_vec()];
        Self { root, path }
    }

    /// The verdict with `signer`'s certificate supplied and its CRL applied.
    fn under(&self, signer: &CaKey, revokes: bool) -> Result<(), X509ChainError> {
        verdict(
            &self.path,
            &[signer.certificate.der().to_vec()],
            &crl(&signer.issuer, revokes),
            &[self.root.der().to_vec()],
        )
    }
}

#[test]
fn a_list_signed_by_the_issuers_new_key_revokes() {
    // Skipping the list because the path uses the old key accepts a
    // certificate its issuer revoked.
    let ca = Rollover::new(CA_USAGES);
    let new = ca_key(ca_params(CA_NAME, CA_USAGES), &ca.root);
    assert_eq!(ca.under(&new, true), Err(X509ChainError::Revoked(0)));
    assert_eq!(ca.under(&new, false), Ok(()));
}

#[test]
fn a_separate_crl_signing_key_answers_for_an_issuer_without_crl_sign() {
    // The path's certificate cannot sign CRLs, which refuses the path only
    // while no certificate of that name can.
    let ca = Rollover::new(&[KeyUsagePurpose::KeyCertSign]);
    let signer = ca_key(ca_params(CA_NAME, &[KeyUsagePurpose::CrlSign]), &ca.root);
    assert_eq!(ca.under(&signer, true), Err(X509ChainError::Revoked(0)));
    assert_eq!(ca.under(&signer, false), Ok(()));
    let anchors = [ca.root.der().to_vec()];
    assert_eq!(
        verdict(&ca.path, &[], &crl(&signer.issuer, false), &anchors),
        Ok(()),
        "a list of an unknown key says nothing about the path"
    );
}

#[test]
fn a_new_key_no_anchor_certifies_does_not_revoke() {
    // Anyone can write a certificate with the CA's name into a document.
    let ca = Rollover::new(CA_USAGES);
    let forged = ca_key(ca_params(CA_NAME, CA_USAGES), &root("root"));
    assert_eq!(ca.under(&forged, true), Ok(()));
    let self_signed = root(CA_NAME);
    assert_eq!(
        verdict(
            &ca.path,
            &[self_signed.der().to_vec()],
            &crl(&self_signed, true),
            &[ca.root.der().to_vec()],
        ),
        Ok(())
    );
}

#[test]
fn a_new_key_under_an_anchor_of_another_name_does_not_revoke() {
    // RFC 5280 6.3.3(f): the CRL issuer's path ends at the target's trust
    // anchor, so one trusted CA cannot revoke in the namespace of another.
    let ca = Rollover::new(CA_USAGES);
    let other = root("other root");
    let new = ca_key(ca_params(CA_NAME, CA_USAGES), &other);
    assert_eq!(
        verdict(
            &ca.path,
            &[new.certificate.der().to_vec()],
            &crl(&new.issuer, true),
            &[ca.root.der().to_vec(), other.der().to_vec()],
        ),
        Ok(())
    );
}

#[test]
fn an_unsuitable_certificate_of_the_new_key_does_not_authenticate_its_list() {
    let ca = Rollover::new(CA_USAGES);
    let mut expired = ca_params(CA_NAME, CA_USAGES);
    expired.not_before = date_time_ymd(2020, 1, 1);
    expired.not_after = date_time_ymd(2025, 1, 1);
    assert_eq!(ca.under(&ca_key(expired, &ca.root), true), Ok(()));
    let mut no_crl_sign = ca_key(
        ca_params(CA_NAME, &[KeyUsagePurpose::KeyCertSign]),
        &ca.root,
    );
    // The key signs a list all the same; only its certificate forbids it.
    let key = KeyPair::generate().unwrap();
    no_crl_sign.certificate = ca_params(CA_NAME, &[KeyUsagePurpose::KeyCertSign])
        .signed_by(&key, &ca.root)
        .unwrap();
    no_crl_sign.issuer = Issuer::new(ca_params(CA_NAME, CA_USAGES), key);
    assert_eq!(ca.under(&no_crl_sign, true), Ok(()));
}

#[test]
fn an_unsuitable_certificate_does_not_hide_a_suitable_one() {
    // Both name the CA; the first cannot sign the list, the second did.
    let ca = Rollover::new(CA_USAGES);
    let unrelated = ca_key(ca_params(CA_NAME, CA_USAGES), &ca.root);
    let new = ca_key(ca_params(CA_NAME, CA_USAGES), &ca.root);
    assert_eq!(
        verdict(
            &ca.path,
            &[
                unrelated.certificate.der().to_vec(),
                new.certificate.der().to_vec(),
            ],
            &crl(&new.issuer, true),
            &[ca.root.der().to_vec()],
        ),
        Err(X509ChainError::Revoked(0))
    );
}

#[test]
fn a_rolled_over_trust_anchor_authenticates_its_list() {
    // The leaf's issuer is the old root itself; the caller trusts both keys.
    let old = root(CA_NAME);
    let new = root(CA_NAME);
    let path = [leaf(&old)];
    let trusted = [old.der().to_vec(), new.der().to_vec()];
    assert_eq!(
        verdict(&path, &[], &crl(&new, true), &trusted),
        Err(X509ChainError::Revoked(0))
    );
    assert_eq!(verdict(&path, &[], &crl(&new, false), &trusted), Ok(()));
    // The same certificate from the document is no anchor.
    assert_eq!(
        verdict(
            &path,
            &[new.der().to_vec()],
            &crl(&new, true),
            &trusted[..1]
        ),
        Ok(())
    );
}

#[test]
fn an_expired_trust_anchor_does_not_authenticate_a_list() {
    let old = root(CA_NAME);
    let mut params = ca_params(CA_NAME, CA_USAGES);
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2025, 1, 1);
    let expired = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    assert_eq!(
        verdict(
            &[leaf(&old)],
            &[],
            &crl(&expired, true),
            &[old.der().to_vec(), expired.der().to_vec()],
        ),
        Ok(())
    );
}

#[test]
fn a_crl_issuer_path_search_beyond_the_limit_refuses_the_list() {
    // The list's signature matches a certificate whose path could not be
    // searched, so ignoring the list could hide a revocation.
    let ca = Rollover::new(CA_USAGES);
    let issued = |name: &str, issuer: &Root| -> Root {
        CertifiedIssuer::signed_by(
            ca_params(name, CA_USAGES),
            KeyPair::generate().unwrap(),
            issuer,
        )
        .unwrap()
    };
    let upper = issued("upper", &ca.root);
    let lower = issued("lower", &upper);
    let new = ca_key(ca_params(CA_NAME, CA_USAGES), &lower);
    let anchors = [ca.root.der().to_vec()];
    let list = crl(&new.issuer, true);
    let supplied = [
        ca.path[1].as_slice(),
        new.certificate.der(),
        lower.der(),
        upper.der(),
    ];
    let within = |max_candidate_paths| {
        verify_x509_certificate(
            &ca.path[0],
            &supplied,
            &[&list],
            &options(&anchors),
            max_candidate_paths,
            &ResourcePolicy::default(),
            xml_sec::provider::default_provider(),
        )
        .map(drop)
    };
    assert_eq!(within(4), Err(X509ChainError::Revoked(0)));
    assert_eq!(within(3), Err(X509ChainError::InvalidCrl(0)));
}
