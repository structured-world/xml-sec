#![cfg(feature = "xmldsig")]

use der::{Decode as _, Encode as _};
use std::sync::Arc;
use structured_asn1::{
    Encoding, Limits, Parser,
    memory::{Memory, MemoryAccount, Work},
};
use structured_pkix::{key::PublicKeyInfo, path::EffectiveKey};
use xml_sec::provider::{CryptoProvider, KeyAssociation, RustCryptoProvider};

#[path = "support/provider_candidate_limits.rs"]
mod candidate_limits;

fn associate(actual: &[u8], expected: &[u8]) -> KeyAssociation {
    let parser = Parser::new(
        Encoding::Der,
        Limits::default(),
        Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 28))),
    );
    let read = |bytes| {
        let mut reader = parser.read(bytes, 0).unwrap();
        let element = reader.next_element().unwrap().unwrap();
        PublicKeyInfo::read_element(&reader, &element, "test SPKI").unwrap()
    };
    let query = parser.read(&[], 0).unwrap();
    let query = query.execution();
    RustCryptoProvider
        .associate_verification_key(
            read(actual),
            EffectiveKey::standing(read(expected)),
            &query,
            &|units| query.charge_work(units),
        )
        .unwrap()
}

#[test]
fn ordinary_rustcrypto_candidate_traversal_is_bounded() {
    // Ordinary verification and receipt capture must enforce the same ceiling.
    candidate_limits::assert_provider_candidate_limits(&RustCryptoProvider);
}

#[test]
fn receipt_observer_work_refusal_is_terminal() {
    // Recovering composites must not erase a refused admission or receipt,
    // nor dispatch another leaf after either observer event refuses work.
    use std::cell::Cell;
    use xml_sec::provider::{KeyVerificationEvent, SignatureVerificationInput};
    use xml_sec::xmldsig::{DsigError, SignatureAlgorithm, SignatureContext, VerifyingKey};
    struct Leaf<'a>(&'a Cell<usize>);
    impl VerifyingKey for Leaf<'_> {
        fn verify(&self, _: SignatureAlgorithm, _: &[u8], _: &[u8]) -> Result<bool, DsigError> {
            self.0.set(self.0.get() + 1);
            Ok(true)
        }
    }
    struct Recover<'a>(&'a Cell<usize>);
    impl VerifyingKey for Recover<'_> {
        fn verify_candidate_keys(
            &self,
            visitor: &mut dyn FnMut(&dyn VerifyingKey) -> Result<bool, DsigError>,
        ) -> Result<Option<bool>, DsigError> {
            let _ = visitor(&Leaf(self.0));
            let _ = visitor(&Leaf(self.0));
            Ok(Some(true))
        }
        fn verify(&self, _: SignatureAlgorithm, _: &[u8], _: &[u8]) -> Result<bool, DsigError> {
            panic!("container is not a leaf")
        }
    }
    for refuse_verified in [false, true] {
        let leaves = Cell::new(0);
        let mut events = 0;
        let mut refused = false;
        let result = RustCryptoProvider.verify_with_key_receipt(
            &Recover(&leaves),
            SignatureVerificationInput::new(
                SignatureAlgorithm::RsaSha256,
                &SignatureContext::default(),
                &[],
                &[],
            ),
            &mut |event| {
                assert!(!refused, "observer called after terminal refusal");
                events += 1;
                if matches!(event, KeyVerificationEvent::Verified(_)) == refuse_verified
                    && events > 1
                {
                    refused = true;
                    return Err(structured_asn1::memory::MemoryError::WorkExceeded.into());
                }
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(DsigError::SharedExecution(
                structured_asn1::memory::MemoryError::WorkExceeded
            ))
        ));
        assert_eq!(leaves.get(), usize::from(refuse_verified));
    }
}

#[cfg(feature = "aws-lc-fips")]
#[test]
fn ordinary_aws_candidate_traversal_is_bounded() {
    // The native ordinary API must not recursively bypass receipt-path bounds.
    candidate_limits::assert_provider_candidate_limits(&xml_sec::provider::AwsLcFipsProvider);
}

#[test]
fn rsa_components_are_compared_across_rsa_and_pss_identifiers() {
    // Different n/e prove mismatch in either OID direction. Equal components
    // with different effective restrictions do not establish the same key.
    let first = pem::parse(include_str!("fixtures/keys/rsa/rsa-2048-pubkey.pem"))
        .unwrap()
        .into_contents();
    let second = pem::parse(include_str!("fixtures/keys/rsa/rsa-expired-pubkey.pem"))
        .unwrap()
        .into_contents();
    let pss = |bytes: &[u8]| {
        let original = pkcs8::SubjectPublicKeyInfoRef::from_der(bytes).unwrap();
        pkcs8::SubjectPublicKeyInfoRef {
            algorithm: pkcs8::AlgorithmIdentifierRef {
                oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
                parameters: None,
            },
            subject_public_key: original.subject_public_key,
        }
        .to_der()
        .unwrap()
    };
    let first_pss = pss(&first);
    let second_pss = pss(&second);
    let original = pkcs8::SubjectPublicKeyInfoRef::from_der(&first).unwrap();
    let rsa =
        pkcs1::RsaPublicKeyRef::from_der(original.subject_public_key.as_bytes().unwrap()).unwrap();
    let exponent = pkcs1::RsaPublicKeyRef {
        public_exponent: der::asn1::UintRef::new(&[3]).unwrap(),
        ..rsa
    }
    .to_der()
    .unwrap();
    let different_exponent = pkcs8::SubjectPublicKeyInfoRef {
        algorithm: original.algorithm,
        subject_public_key: der::asn1::BitStringRef::from_bytes(&exponent).unwrap(),
    }
    .to_der()
    .unwrap();
    let different_exponent_pss = pss(&different_exponent);
    for (left, right, expected) in [
        (&first, &second_pss, KeyAssociation::Mismatch),
        (&first_pss, &second, KeyAssociation::Mismatch),
        (&first, &first_pss, KeyAssociation::Unproven),
        (&first_pss, &first, KeyAssociation::Unproven),
        (&first, &different_exponent_pss, KeyAssociation::Mismatch),
        (&first_pss, &different_exponent, KeyAssociation::Mismatch),
    ] {
        assert_eq!(associate(left, right), expected);
    }
    // PSS absence is unrestricted; a written NULL is not that representation,
    // even though generic EffectiveKey parameter projection reports None.
    let pss_info = pkcs8::SubjectPublicKeyInfoRef::from_der(&first_pss).unwrap();
    let pss_null = pkcs8::SubjectPublicKeyInfoRef {
        algorithm: pkcs8::AlgorithmIdentifierRef {
            parameters: Some(der::asn1::AnyRef::NULL),
            ..pss_info.algorithm
        },
        subject_public_key: pss_info.subject_public_key,
    }
    .to_der()
    .unwrap();
    assert_eq!(associate(&first_pss, &pss_null), KeyAssociation::Unproven);
}

#[test]
fn identical_ec_points_prove_a_key_only_when_valid_for_the_curve() {
    // RFC 5480 2.2 / SEC1 2.3.3: a P-256 point has 32-octet coordinates and
    // lies on the curve. Identical encodings that are not such a point do
    // not establish a key; an identical valid point still does.
    let spki = |point: &[u8]| {
        pkcs8::SubjectPublicKeyInfoRef {
            algorithm: pkcs8::AlgorithmIdentifierRef {
                oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: Some(
                    der::asn1::AnyRef::from_der(&[
                        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
                    ])
                    .unwrap(),
                ),
            },
            subject_public_key: der::asn1::BitStringRef::from_bytes(point).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    let mut off_curve = vec![0x04];
    off_curve.extend_from_slice(&[0x01; 64]);
    for malformed in [spki(&[0x04, 0x01, 0x02]), spki(&off_curve)] {
        assert_eq!(associate(&malformed, &malformed), KeyAssociation::Unproven);
    }
    let valid = pem::parse(include_str!("fixtures/keys/ec/ec-prime256v1-pubkey.pem"))
        .unwrap()
        .into_contents();
    assert_eq!(associate(&valid, &valid), KeyAssociation::Same);
}

#[cfg(feature = "experimental-pq")]
#[test]
fn fixed_format_pq_keys_distinguish_mismatch_and_malformed() {
    // Every bit pattern of the parameter-set-sized ML-DSA/SLH-DSA public
    // encoding is admissible; wrong widths or written parameters are not.
    use xml_sec::xmldsig::PqAlgorithm;
    let spki = |algorithm: PqAlgorithm, bits: &[u8], null: bool| {
        pkcs8::SubjectPublicKeyInfoRef {
            algorithm: pkcs8::AlgorithmIdentifierRef {
                oid: der::asn1::ObjectIdentifier::new_unwrap(algorithm.oid()),
                parameters: null.then_some(der::asn1::AnyRef::NULL),
            },
            subject_public_key: der::asn1::BitStringRef::from_bytes(bits).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    for algorithm in PqAlgorithm::ALL {
        let size = match algorithm {
            PqAlgorithm::MlDsa44 => 1312,
            PqAlgorithm::MlDsa65 => 1952,
            PqAlgorithm::MlDsa87 => 2592,
            PqAlgorithm::SlhDsaSha2_128f | PqAlgorithm::SlhDsaSha2_128s => 32,
            PqAlgorithm::SlhDsaSha2_192f | PqAlgorithm::SlhDsaSha2_192s => 48,
            PqAlgorithm::SlhDsaSha2_256f | PqAlgorithm::SlhDsaSha2_256s => 64,
        };
        let first = spki(algorithm, &vec![0x42; size], false);
        let different = spki(algorithm, &vec![0x43; size], false);
        assert_eq!(
            associate(&first, &first),
            KeyAssociation::Same,
            "{algorithm:?}"
        );
        assert_eq!(
            associate(&first, &different),
            KeyAssociation::Mismatch,
            "{algorithm:?}"
        );
        for malformed in [
            spki(algorithm, &[], false),
            spki(algorithm, &vec![0x42; size - 1], false),
            spki(algorithm, &vec![0x42; size + 1], false),
            spki(algorithm, &vec![0x42; size], true),
        ] {
            assert_eq!(
                associate(&first, &malformed),
                KeyAssociation::Unproven,
                "{algorithm:?}"
            );
            assert_eq!(
                associate(&malformed, &first),
                KeyAssociation::Unproven,
                "{algorithm:?}"
            );
            assert_eq!(
                associate(&malformed, &malformed),
                KeyAssociation::Unproven,
                "{algorithm:?}"
            );
        }
    }
}

#[test]
fn edwards_original_null_parameters_are_not_hidden_by_effective_projection() {
    // EffectiveKey intentionally projects NULL as no effective parameters;
    // RFC 8410 still forbids writing it in either original Edwards SPKI.
    for (oid, bits) in [
        (
            ed25519_dalek::pkcs8::ALGORITHM_OID,
            ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
        ),
        (
            ed448_goldilocks::ALGORITHM_OID,
            ed448_goldilocks::SigningKey::try_from(&[0x42; 57][..])
                .unwrap()
                .verifying_key()
                .to_bytes()
                .to_vec(),
        ),
    ] {
        let make = |parameters| {
            pkcs8::SubjectPublicKeyInfoRef {
                algorithm: pkcs8::AlgorithmIdentifierRef { oid, parameters },
                subject_public_key: der::asn1::BitStringRef::from_bytes(&bits).unwrap(),
            }
            .to_der()
            .unwrap()
        };
        let valid = make(None);
        let null = make(Some(der::asn1::AnyRef::NULL));
        assert_eq!(associate(&valid, &null), KeyAssociation::Unproven);
        assert_eq!(associate(&null, &valid), KeyAssociation::Unproven);
        assert_eq!(associate(&null, &null), KeyAssociation::Unproven);
    }
}
