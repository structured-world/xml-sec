#![cfg(feature = "xmldsig-sign")]
//! Selected-key association with an expected key whose parameters come from
//! its issuer (RFC 5280 6.1.4 (d)-(e)), read under the current query.

use std::sync::Arc;
use std::time::Duration;
use structured_asn1::{
    Encoding, Limits, Parser,
    memory::{Memory, MemoryAccount, MemoryError, Work},
};
use structured_pkix::{Certificate, path::EffectiveKey};
use xml_sec::{
    NodeIdentity, XmlDocument,
    c14n::{C14nAlgorithm, C14nMode},
    provider::KeyAssociation,
    xmldsig::*,
};

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 22, 1 << 28)))
}

fn parser(limits: Limits) -> Parser {
    Parser::new(Encoding::Der, limits, account())
}

/// `id-ecPublicKey` (RFC 5480 2.1.1) as a whole DER OBJECT IDENTIFIER.
const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1` (RFC 5480 2.1.1.1) as a whole DER OBJECT IDENTIFIER.
const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

fn sequence(content: &[u8]) -> Vec<u8> {
    use der::Encode as _;
    der::asn1::Any::new(der::Tag::Sequence, content)
        .unwrap()
        .to_der()
        .unwrap()
}

/// An EC SPKI over `point`, writing the curve only when `curve` is set.
fn ec_spki(point: &[u8], curve: bool) -> Vec<u8> {
    use der::Encode as _;
    let mut algorithm = EC_PUBLIC_KEY.to_vec();
    if curve {
        algorithm.extend_from_slice(P256);
    }
    let mut body = sequence(&algorithm);
    body.extend(
        der::asn1::BitStringRef::from_bytes(point)
            .unwrap()
            .to_der()
            .unwrap(),
    );
    sequence(&body)
}

/// A structurally complete certificate carrying `spki`. Parameter projection
/// reads the path without authenticating it, so the signature is a
/// well-formed placeholder rather than an issuer's signature.
fn certificate(name: &str, spki: &[u8]) -> Vec<u8> {
    use der::Encode as _;
    let name: x509_cert::name::Name = name.parse().unwrap();
    let time = |seconds| {
        der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds))
            .unwrap()
            .to_der()
            .unwrap()
    };
    // RFC 5280 4.1.2.5: Validity ::= SEQUENCE { notBefore, notAfter }.
    let mut validity = time(1_700_000_000);
    validity.extend(time(1_900_000_000));
    let validity = sequence(&validity);
    // ecdsa-with-SHA256 (RFC 5758 3.2) with absent parameters.
    let algorithm = sequence(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let mut tbs = vec![0x02, 0x01, 0x01];
    tbs.extend_from_slice(&algorithm);
    tbs.extend(name.to_der().unwrap());
    tbs.extend(validity);
    tbs.extend(name.to_der().unwrap());
    tbs.extend_from_slice(spki);
    let mut body = sequence(&tbs);
    body.extend_from_slice(&algorithm);
    body.extend(
        der::asn1::BitStringRef::from_bytes(&[0x30, 6, 2, 1, 1, 2, 1, 1])
            .unwrap()
            .to_der()
            .unwrap(),
    );
    sequence(&body)
}

fn signer() -> EcdsaP256SigningKey {
    EcdsaP256SigningKey::from_pkcs8_pem(include_str!("fixtures/keys/ec/ec-prime256v1-key.pem"))
        .unwrap()
}

/// The signer's uncompressed point and its effective SPKI with the curve.
fn signer_public() -> (Vec<u8>, Vec<u8>) {
    let SigningPublicKeyInfo::Ec {
        spki_der,
        public_key,
        ..
    } = signer().public_key_info().unwrap()
    else {
        panic!("an EC signing key")
    };
    (public_key, spki_der)
}

/// Another valid point on the same curve.
fn other_point() -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    p256::SecretKey::from_slice(&[7; 32])
        .unwrap()
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec()
}

fn compressed(point: &[u8]) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    p256::PublicKey::from_sec1_bytes(point)
        .unwrap()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec()
}

fn signed() -> XmlDocument {
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::EcdsaSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    XmlDocument::parse(
        SignContext::new(&signer())
            .sign_with_builder("<root/>", &builder)
            .unwrap()
            .output,
    )
    .unwrap()
}

/// Runs `check` with the original session of the signature verified by the
/// signer's effective SPKI, as path validation hands it to verification.
fn with_session(check: impl FnOnce(&VerifiedSession<'_, '_, '_, Memory>, NodeIdentity)) {
    let (_, spki) = signer_public();
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::EcdsaSha256,
        public_key_bytes: spki,
        certificate_der: None,
        name: None,
    };
    let document = signed();
    let context = VerifyContext::new().key(&key);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            check(&session, session.evidence().signatures()[0].identity());
            Ok(())
        },
    )
    .unwrap();
}

/// Exhausts every remaining unit of `work`.
fn exhaust(work: &impl Work) {
    for shift in (0..=28).rev() {
        while work.charge_work(1 << shift).is_ok() {}
    }
}

#[test]
fn inherited_ec_parameters_prove_same_and_mismatch() {
    // RFC 5280 6.1.4 (e): a leaf that writes no curve stands in its issuer's.
    // The point is compared under that curve, in either SEC1 form; another
    // point on it is a different key.
    let (point, _) = signer_public();
    let issuer = parser(Limits::default());
    let subject = parser(Limits::default());
    let root = certificate("CN=curve-root", &ec_spki(&other_point(), true));
    let root = Certificate::read(&issuer, &root, 0).unwrap();
    with_session(|session, identity| {
        for (leaf_point, outcome) in [
            (point.clone(), KeyAssociation::Same),
            (compressed(&point), KeyAssociation::Same),
            (other_point(), KeyAssociation::Mismatch),
        ] {
            let leaf = certificate("CN=curve-leaf", &ec_spki(&leaf_point, false));
            let leaf = Certificate::read(&subject, &leaf, 0).unwrap();
            let expected = EffectiveKey::standing(root.tbs().public_key())
                .subject(&leaf, &account())
                .unwrap();
            assert!(expected.parameters().is_some(), "inherited curve in force");
            session
                .with_key_association_in(identity, expected, &account(), |association| {
                    assert_eq!(association, outcome);
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
    });
}

#[test]
fn an_exhausted_issuer_session_refuses_before_comparison() {
    // The inherited curve is read where the issuer wrote it, under the
    // issuer's parser session: its spent allowance refuses the comparison
    // even when the current query has room.
    let (point, _) = signer_public();
    let issuer = parser(Limits {
        max_work: 1 << 16,
        ..Limits::default()
    });
    let subject = parser(Limits::default());
    let root = certificate("CN=curve-root", &ec_spki(&other_point(), true));
    let root = Certificate::read(&issuer, &root, 0).unwrap();
    let leaf = certificate("CN=curve-leaf", &ec_spki(&point, false));
    let leaf = Certificate::read(&subject, &leaf, 0).unwrap();
    let expected = EffectiveKey::standing(root.tbs().public_key())
        .subject(&leaf, &account())
        .unwrap();
    let memory = account();
    exhaust(&issuer.execution_in(&memory));
    with_session(|session, identity| {
        let mut called = false;
        let outcome = session.with_key_association_in(identity, expected, &account(), |_| {
            called = true;
            Ok::<_, ()>(())
        });
        assert!(
            matches!(
                outcome,
                Err(CatalogueError::Processing(DsigError::SharedExecution(
                    MemoryError::WorkExceeded
                )))
            ),
            "{outcome:?}"
        );
        assert!(!called, "no association is reported");
    });
}

#[test]
fn the_current_query_ceiling_bounds_both_key_reads() {
    // Both keys are read under the current query, not a standalone account,
    // though every source session has room. Below the actual SPKI's depth
    // the query refuses at once; at the least depth that compares a key
    // carrying its own curve, it still refuses the inherited curve, which is
    // read at its original depth inside the issuer's certificate.
    let (point, spki) = signer_public();
    let issuer = parser(Limits::default());
    let subject = parser(Limits::default());
    let own = parser(Limits::default());
    let root = certificate("CN=curve-root", &ec_spki(&other_point(), true));
    let root = Certificate::read(&issuer, &root, 0).unwrap();
    let leaf = certificate("CN=curve-leaf", &ec_spki(&point, false));
    let leaf = Certificate::read(&subject, &leaf, 0).unwrap();
    let inherited = EffectiveKey::standing(root.tbs().public_key())
        .subject(&leaf, &account())
        .unwrap();
    let mut reader = own.read(&spki, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let standing = EffectiveKey::standing(
        structured_pkix::PublicKeyInfo::read_element(&reader, &element, "own SPKI").unwrap(),
    );
    with_session(|session, identity| {
        let associate = |expected, max_depth| {
            let query = parser(Limits {
                max_depth,
                ..Limits::default()
            });
            let reader = query.read(&[], 0).unwrap();
            let mut called = false;
            let outcome =
                session.with_key_association_in(identity, expected, &reader.execution(), |found| {
                    called = true;
                    Ok::<_, ()>(found)
                });
            assert_eq!(called, outcome.is_ok(), "{outcome:?}");
            outcome
        };
        let refused = |outcome| {
            matches!(
                outcome,
                Err(CatalogueError::Processing(DsigError::SharedExecution(_)))
            )
        };
        assert!(refused(associate(standing, 1)));
        let floor = (2..=16)
            .find(|&depth| associate(standing, depth).is_ok())
            .expect("a nesting ceiling that reads a key with its own curve");
        assert_eq!(associate(standing, floor).unwrap(), KeyAssociation::Same);
        assert!(refused(associate(inherited, floor)));
        assert_eq!(associate(inherited, 16).unwrap(), KeyAssociation::Same);
    });
}
