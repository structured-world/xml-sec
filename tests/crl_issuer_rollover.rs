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
use xml_sec::policy::{CrlIssuerAnchor, Instant, ResourcePolicy};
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

fn ca_key(params: CertificateParams, by: &Issuer<'_, KeyPair>) -> CaKey {
    let key = KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, by).unwrap();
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
    crl_until(issuer, revokes.then_some(LEAF_SERIAL).as_slice(), 2027)
}

/// A CRL of `issuer` listing `serials`, issued in 2026 with its next update
/// due at the start of `next_update`.
fn crl_until(issuer: &Issuer<'_, KeyPair>, serials: &[u64], next_update: i32) -> Vec<u8> {
    let revoked = |&serial: &u64| RevokedCertParams {
        serial_number: SerialNumber::from(serial),
        revocation_time: date_time_ymd(2026, 1, 2),
        reason_code: None,
        invalidity_date: None,
    };
    CertificateRevocationListParams {
        this_update: date_time_ymd(next_update - 1, 1, 1),
        next_update: date_time_ymd(next_update, 1, 1),
        crl_number: SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: serials.iter().map(revoked).collect(),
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
        crl_issuer_anchor: CrlIssuerAnchor::SameAsTarget,
    }
}

/// [`options`] taking a CRL issuer under any of `anchors`, as libxmlsec1 does.
fn any_trusted(anchors: &[Vec<u8>]) -> X509ChainOptions<'_> {
    X509ChainOptions {
        crl_issuer_anchor: CrlIssuerAnchor::AnyTrusted,
        ..options(anchors)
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
    verdict_under(path, others, &[crl], &options(anchors))
}

fn verdict_under(
    path: &[Vec<u8>],
    others: &[Vec<u8>],
    crls: &[&[u8]],
    options: &X509ChainOptions<'_>,
) -> Result<(), X509ChainError> {
    let mut info = X509DataInfo::default();
    info.certificate_chain = (0..path.len()).collect();
    info.certificates = path.iter().chain(others).cloned().collect();
    info.crls = crls.iter().map(|crl| crl.to_vec()).collect();
    let assembled = verify_x509_certificate_chain(&info, options);

    let intermediates: Vec<&[u8]> = path[1..].iter().chain(others).map(Vec::as_slice).collect();
    let searched = verify_x509_certificate(
        &path[0],
        &intermediates,
        crls,
        options,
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
    // The document's copy of the root is the same trust anchor.
    let root = ca.root.der().to_vec();
    let mut path = ca.path.clone();
    path.push(root.clone());
    assert_eq!(
        verdict(
            &path,
            &[new.certificate.der().to_vec()],
            &crl(&new.issuer, true),
            &[root],
        ),
        Err(X509ChainError::Revoked(0))
    );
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
fn a_new_key_under_another_anchor_revokes_only_where_the_policy_admits_it() {
    // RFC 5280 6.3.3(f): the CRL issuer's path ends at the target's trust
    // anchor, so one trusted CA cannot revoke in the namespace of another. An
    // unrelated CA may share the anchor's name (section 8), which does not
    // make it that anchor.
    let ca = Rollover::new(CA_USAGES);
    for name in ["other root", "root"] {
        let other = root(name);
        let new = ca_key(ca_params(CA_NAME, CA_USAGES), &other);
        let supplied = [new.certificate.der().to_vec()];
        let list = crl(&new.issuer, true);
        let anchors = [ca.root.der().to_vec(), other.der().to_vec()];
        let under = |options| verdict_under(&ca.path, &supplied, &[&list], &options);
        assert_eq!(under(options(&anchors)), Ok(()), "{name}");
        assert_eq!(
            under(any_trusted(&anchors)),
            Err(X509ChainError::Revoked(0)),
            "{name}"
        );
        // The policy chooses among the caller's anchors, it adds none.
        assert_eq!(under(any_trusted(&anchors[..1])), Ok(()), "{name}");
    }
}

/// CA parameters with a serial number a CRL can list.
fn numbered_ca_params(serial: u64) -> CertificateParams {
    let mut params = ca_params(CA_NAME, CA_USAGES);
    params.serial_number = Some(SerialNumber::from(serial));
    params
}

#[test]
fn a_revoked_new_key_does_not_revoke() {
    // RFC 5280 6.1.3(a)(3) holds for the CRL issuer's path as well: the root
    // revoked the new key, so its list no longer speaks for the CA.
    let ca = Rollover::new(CA_USAGES);
    let new = ca_key(numbered_ca_params(7), &ca.root);
    let list = crl(&new.issuer, true);
    let anchors = [ca.root.der().to_vec()];
    let supplied = [new.certificate.der().to_vec()];
    let under = |root_list: &[u8]| {
        verdict_under(&ca.path, &supplied, &[&list, root_list], &options(&anchors))
    };
    assert_eq!(under(&crl_until(&ca.root, &[7], 2027)), Ok(()));
    assert_eq!(
        under(&crl_until(&ca.root, &[8], 2027)),
        Err(X509ChainError::Revoked(0)),
        "a list of the root that spares the new key leaves its list in force"
    );
}

#[test]
fn new_keys_vouching_for_each_other_end_the_check() {
    // Both keys are certified by the CA's old key, so either's list speaks of
    // the other's certificate. A key's own list, or one resting on it, is no
    // evidence about that key.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let rolled_over = |serial| {
        let key = KeyPair::generate().unwrap();
        let params = numbered_ca_params(serial);
        CaKey {
            certificate: params.signed_by(&key, &old.issuer).unwrap(),
            issuer: Issuer::new(params, key),
        }
    };
    let (first, second) = (rolled_over(7), rolled_over(8));
    let supplied = [
        first.certificate.der().to_vec(),
        second.certificate.der().to_vec(),
    ];
    let anchors = [root.der().to_vec()];
    let under = |first_lists: &[u64], second_lists: &[u64]| {
        verdict_under(
            &path,
            &supplied,
            &[
                &crl_until(&first.issuer, first_lists, 2027),
                &crl_until(&second.issuer, second_lists, 2027),
            ],
            &options(&anchors),
        )
    };
    assert_eq!(under(&[], &[]), Ok(()));
    assert_eq!(under(&[LEAF_SERIAL], &[]), Err(X509ChainError::Revoked(0)));
    assert_eq!(
        under(&[LEAF_SERIAL], &[7]),
        Ok(()),
        "the second key revokes the first"
    );
    assert_eq!(
        under(&[LEAF_SERIAL, 7], &[]),
        Err(X509ChainError::Revoked(0)),
        "a list naming its own signer does not annul itself"
    );
}

#[test]
fn another_certificate_of_a_new_key_does_not_annul_its_list() {
    // The list names every certificate of the key that signed it. Were one of
    // them to authenticate it against another, each would count as revoked,
    // the list would be passed over and the revoked leaf accepted.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let key = KeyPair::generate().unwrap();
    let certified = |serial| {
        numbered_ca_params(serial)
            .signed_by(&key, &old.issuer)
            .unwrap()
            .der()
            .to_vec()
    };
    let (first, renewed) = (certified(7), certified(8));
    let signer = Issuer::new(ca_params(CA_NAME, CA_USAGES), key);
    let list = crl_until(&signer, &[LEAF_SERIAL, 7, 8], 2027);
    let anchors = [root.der().to_vec()];
    for (supplied, case) in [
        (vec![first.clone()], "one certificate"),
        (vec![first.clone(), first.clone()], "the same one twice"),
        (vec![first, renewed], "one renewed for the same key"),
    ] {
        assert_eq!(
            verdict(&path, &supplied, &list, &anchors),
            Err(X509ChainError::Revoked(0)),
            "{case}"
        );
    }
}

#[test]
fn new_keys_revoking_each_other_leave_neither_list_ignored() {
    // Whichever list is believed voids the other, so no evidence says which
    // key still speaks for the CA. Taking both as revoked would accept a leaf
    // one of them lists.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let keys: Vec<CaKey> = [7, 8, 9]
        .into_iter()
        .map(|serial| ca_key(numbered_ca_params(serial), &old.issuer))
        .collect();
    let anchors = [root.der().to_vec()];
    let under = |lists: &[&[u64]]| {
        let supplied: Vec<Vec<u8>> = keys[..lists.len()]
            .iter()
            .map(|key| key.certificate.der().to_vec())
            .collect();
        let lists: Vec<Vec<u8>> = keys
            .iter()
            .zip(lists)
            .map(|(key, serials)| crl_until(&key.issuer, serials, 2027))
            .collect();
        let lists: Vec<&[u8]> = lists.iter().map(Vec::as_slice).collect();
        verdict_under(&path, &supplied, &lists, &options(&anchors))
    };
    assert_eq!(
        under(&[&[LEAF_SERIAL, 8], &[7]]),
        Err(X509ChainError::InvalidCrl(0))
    );
    assert_eq!(
        under(&[&[8], &[LEAF_SERIAL, 7]]),
        Err(X509ChainError::InvalidCrl(1))
    );
    assert_eq!(
        under(&[&[LEAF_SERIAL, 8], &[9], &[7]]),
        Err(X509ChainError::InvalidCrl(0)),
        "a circle of three"
    );
    assert_eq!(under(&[&[8], &[7]]), Ok(()), "neither lists the leaf");
    // Without a circle the evidence is conclusive.
    assert_eq!(
        under(&[&[LEAF_SERIAL, 8], &[]]),
        Err(X509ChainError::Revoked(0))
    );
    assert_eq!(under(&[&[8], &[LEAF_SERIAL]]), Ok(()));
}

#[test]
fn an_unsettled_certificate_above_a_revoked_crl_issuer_does_not_restore_it() {
    // The intermediate CA revoked the CRL signer. Whether the intermediate is
    // itself revoked cannot be told, but the signer is void either way: its
    // own list must not refuse the leaf.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let numbered = |name, serial: u64, by: &Issuer<'_, KeyPair>| {
        let mut params = ca_params(name, CA_USAGES);
        params.serial_number = Some(SerialNumber::from(serial));
        ca_key(params, by)
    };
    let top = numbered("top", 5, &root);
    let upper = numbered("upper", 6, &top.issuer);
    let signer = numbered(CA_NAME, 7, &upper.issuer);
    // Two further keys of the top CA revoke each other, so neither's list
    // settles anything.
    let [first, second] = [8, 9].map(|serial| numbered("top", serial, &top.issuer));
    let supplied: Vec<Vec<u8>> = [&top, &upper, &signer, &first, &second]
        .map(|key| key.certificate.der().to_vec())
        .to_vec();
    let anchors = [root.der().to_vec()];
    let under = |signer_lists: &[u64], upper_list: &[u8], about_upper: &[&[u8]]| {
        let list = crl_until(&signer.issuer, signer_lists, 2027);
        let lists: Vec<&[u8]> = [&list, upper_list]
            .into_iter()
            .chain(about_upper.iter().copied())
            .collect();
        verdict_under(&path, &supplied, &lists, &options(&anchors))
    };
    let revoking = crl_until(&upper.issuer, &[7], 2027);
    let sparing = crl_until(&upper.issuer, &[], 2027);
    let stale = crl_until(&upper.issuer, &[], 2026);

    let naming_upper = crl_until(&first.issuer, &[6, 9], 2027);
    let naming_first = crl_until(&second.issuer, &[8], 2027);
    let disputed: &[&[u8]] = &[&naming_upper, &naming_first];
    assert_eq!(under(&[LEAF_SERIAL], &revoking, disputed), Ok(()));
    for unsettled in [&sparing, &stale] {
        assert_eq!(
            under(&[LEAF_SERIAL], unsettled, disputed),
            Err(X509ChainError::InvalidCrl(0)),
            "the signer may still speak for the CA"
        );
        assert_eq!(under(&[], unsettled, disputed), Ok(()));
    }

    // An outdated list leaves the intermediate's standing open as well.
    let outdated = crl_until(&top.issuer, &[], 2026);
    assert_eq!(under(&[LEAF_SERIAL], &revoking, &[&outdated]), Ok(()));
    assert_eq!(
        under(&[LEAF_SERIAL], &sparing, &[&outdated]),
        Err(X509ChainError::InvalidCrl(0))
    );
}

#[test]
fn a_key_certified_by_the_key_it_revokes_does_not_annul_it() {
    // The second key's certificate rests on the first key. Where the first is
    // valid, its list revokes the second; where it is not, the second has no
    // valid path. So the second key's list is void in both cases, and what the
    // first says about certificates below it is conclusive.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let first = ca_key(numbered_ca_params(7), &old.issuer);
    let second = ca_key(numbered_ca_params(8), &first.issuer);
    let supplied = [
        first.certificate.der().to_vec(),
        second.certificate.der().to_vec(),
    ];
    let anchors = [root.der().to_vec()];
    let under = |first_lists: &[u64], second_lists: &[u64]| {
        verdict_under(
            &path,
            &supplied,
            &[
                &crl_until(&first.issuer, first_lists, 2027),
                &crl_until(&second.issuer, second_lists, 2027),
            ],
            &options(&anchors),
        )
    };
    assert_eq!(
        under(&[LEAF_SERIAL, 8], &[7]),
        Err(X509ChainError::Revoked(0))
    );
    assert_eq!(under(&[8], &[LEAF_SERIAL, 7]), Ok(()));
}

#[test]
fn a_crl_signing_key_certified_by_the_ca_itself_answers_for_it() {
    // The CA may not sign CRLs and certified a key of its name for that. The
    // key's own list covers its certificate too, which is no reason to refuse.
    let root = root("root");
    let ca = ca_key(ca_params(CA_NAME, &[KeyUsagePurpose::KeyCertSign]), &root);
    let path = [leaf(&ca.issuer), ca.certificate.der().to_vec()];
    let signers: Vec<CaKey> = (0..2)
        .map(|_| ca_key(ca_params(CA_NAME, &[KeyUsagePurpose::CrlSign]), &ca.issuer))
        .collect();
    let supplied: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| signer.certificate.der().to_vec())
        .collect();
    let anchors = [root.der().to_vec()];
    let under = |lists: &[&[u8]]| verdict_under(&path, &supplied, lists, &options(&anchors));
    let clean: Vec<Vec<u8>> = signers
        .iter()
        .map(|signer| crl(&signer.issuer, false))
        .collect();
    assert_eq!(under(&[&clean[0]]), Ok(()));
    assert_eq!(under(&[&clean[0], &clean[1]]), Ok(()));
    let revoking = crl(&signers[1].issuer, true);
    assert_eq!(under(&[&revoking]), Err(X509ChainError::Revoked(0)));
    assert_eq!(
        under(&[&clean[0], &revoking]),
        Err(X509ChainError::Revoked(0))
    );
}

#[test]
fn a_new_key_of_unknown_standing_refuses_the_list() {
    // The root's only list is out of date, so it cannot tell whether the new
    // key was revoked. Ignoring the key's list could hide a revocation.
    let root = root("root");
    let path = [leaf(&root)];
    let signer = CertifiedIssuer::signed_by(
        ca_params("root", CA_USAGES),
        KeyPair::generate().unwrap(),
        &root,
    )
    .unwrap();
    let anchors = [root.der().to_vec()];
    let list = crl(&signer, true);
    let stale = crl_until(&root, &[], 2026);
    assert_eq!(
        verdict_under(
            &path,
            &[signer.der().to_vec()],
            &[&list, &stale],
            &options(&anchors)
        ),
        Err(X509ChainError::InvalidCrl(0)),
        "the list of the new key is refused, not the root's"
    );
}

#[test]
fn new_keys_standing_behind_one_another_beyond_the_path_limit_refuse_the_list() {
    // Every new key's list lists nothing, but each is authenticated only once
    // the key signing the list about it is: the policy bounds that chain.
    let root = root("root");
    let old = ca_key(ca_params(CA_NAME, CA_USAGES), &root);
    let path = [leaf(&old.issuer), old.certificate.der().to_vec()];
    let keys: Vec<CaKey> = (0..4)
        .map(|_| {
            let key = KeyPair::generate().unwrap();
            let params = ca_params(CA_NAME, CA_USAGES);
            CaKey {
                certificate: params.signed_by(&key, &old.issuer).unwrap(),
                issuer: Issuer::new(params, key),
            }
        })
        .collect();
    let supplied: Vec<Vec<u8>> = keys
        .iter()
        .map(|key| key.certificate.der().to_vec())
        .collect();
    let lists: Vec<Vec<u8>> = keys.iter().map(|key| crl(&key.issuer, false)).collect();
    let anchors = [root.der().to_vec()];
    let within = |keys: usize, max_chain_depth| {
        let lists: Vec<&[u8]> = lists[..keys].iter().map(Vec::as_slice).collect();
        verdict_under(
            &path,
            &supplied,
            &lists,
            &X509ChainOptions {
                max_chain_depth,
                ..options(&anchors)
            },
        )
    };
    assert_eq!(within(4, 4), Ok(()));
    assert_eq!(within(3, 3), Ok(()));
    assert_eq!(within(4, 3), Err(X509ChainError::InvalidCrl(0)));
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
    // The leaf's issuer is the old root itself; the caller trusts both keys,
    // which are two anchors.
    let old = root(CA_NAME);
    let new = root(CA_NAME);
    let path = [leaf(&old)];
    let trusted = [old.der().to_vec(), new.der().to_vec()];
    let list = crl(&new, true);
    assert_eq!(verdict(&path, &[], &list, &trusted), Ok(()));
    assert_eq!(
        verdict_under(&path, &[], &[&list], &any_trusted(&trusted)),
        Err(X509ChainError::Revoked(0))
    );
    assert_eq!(
        verdict_under(&path, &[], &[&crl(&new, false)], &any_trusted(&trusted)),
        Ok(())
    );
    // The same certificate from the document is no anchor.
    assert_eq!(
        verdict_under(
            &path,
            &[new.der().to_vec()],
            &[&list],
            &any_trusted(&trusted[..1])
        ),
        Ok(())
    );
}

#[cfg(feature = "xmldsig-sign")]
#[test]
fn the_profile_decides_which_anchor_a_list_may_rest_on() {
    // One signature, one list signed under a second trusted root: the
    // libxmlsec1-compatible profile refuses the revoked signer as libxmlsec1
    // does, the strict default keeps to the anchor of the signer's own path.
    use xml_sec::policy::{
        PolicyCompileContext, PolicyCompiler, PolicyProfile, VerificationPolicy,
    };
    use xml_sec::xmldsig::{
        DefaultKeyResolver, DsigError, DsigStatus, EcdsaP256SigningKey, KeyResolutionError,
        KeyResolverConfig, SignContext, VerifyContext,
    };
    let pem = include_str!("fixtures/keys/ec/ec-prime256v1-key.pem");
    let old = root(CA_NAME);
    let new = root(CA_NAME);
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.serial_number = Some(SerialNumber::from(LEAF_SERIAL));
    let signer = params
        .signed_by(&KeyPair::from_pem(pem).unwrap(), &old)
        .unwrap();
    let certificate = structured_base64::STANDARD.encode(signer.der()).unwrap();
    let template = format!(
        r#"<doc><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference></SignedInfo><SignatureValue/><KeyInfo><X509Data><X509Certificate>{certificate}</X509Certificate></X509Data></KeyInfo></Signature></doc>"#
    );
    let key = EcdsaP256SigningKey::from_pkcs8_pem(pem).unwrap();
    let xml = SignContext::new(&key)
        .sign_template(&template)
        .unwrap()
        .output;
    let anchors = [old.der().to_vec(), new.der().to_vec()];
    let resolver = DefaultKeyResolver::new(KeyResolverConfig {
        trusted_certs: anchors.to_vec(),
        crls: vec![crl(&new, true)],
        ..KeyResolverConfig::default()
    });
    let verify = |mut policy: VerificationPolicy| {
        policy.key_trust.verify_x509_chains = true;
        policy.key_trust.check_crls = true;
        policy.key_trust.verification_time = Some(Instant::new(VERIFICATION_TIME, 0).unwrap());
        VerifyContext::new()
            .key_resolver(&resolver)
            .utc_facts(options(&anchors).utc_facts.unwrap())
            .policy(policy)
            .verify(&xml)
    };
    assert_eq!(
        verify(VerificationPolicy::default()).unwrap().status,
        DsigStatus::Valid
    );
    let compatible = PolicyCompiler::new(
        PolicyProfile::XmlSecCompatible,
        xml_sec::provider::default_provider(),
        None,
    )
    .unwrap()
    .compile(&PolicyCompileContext {
        external_resources: false,
        target_evidence: false,
    })
    .unwrap();
    let refused = verify(compatible.verification().unwrap().clone());
    assert!(
        matches!(
            refused,
            Err(DsigError::KeyResolution(KeyResolutionError::Chain(
                X509ChainError::Revoked(0)
            )))
        ),
        "{refused:?}"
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
        verdict_under(
            &[leaf(&old)],
            &[],
            &[&crl(&expired, true)],
            &any_trusted(&[old.der().to_vec(), expired.der().to_vec()]),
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
