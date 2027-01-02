//! What the names stand for and how a signature is rewritten.
#![expect(
    clippy::expect_used,
    reason = "a fixed input that fails is a test failure"
)]

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::*;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_pkix::algorithm::signature::{Algorithm as Signature, with_algorithm};

fn account(memory: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(memory, work)))
}

fn ample() -> Memory {
    account(1 << 16, 1 << 20)
}

/// Each identifier is read back by the shared ASN.1 reader, which knows
/// nothing of the JOSE names.
#[test]
fn every_name_stands_for_its_registered_algorithm() {
    let work = ample();
    let parser = Parser::der(work.clone());
    for (name, hash, salt) in [
        ("RS256", Algorithm::Sha256, None),
        ("RS384", Algorithm::Sha384, None),
        ("RS512", Algorithm::Sha512, None),
        ("PS256", Algorithm::Sha256, Some(32)),
        ("PS384", Algorithm::Sha384, Some(48)),
        ("PS512", Algorithm::Sha512, Some(64)),
        ("ES256", Algorithm::Sha256, None),
        ("ES384", Algorithm::Sha384, None),
        ("ES512", Algorithm::Sha512, None),
        ("Ed25519", Algorithm::Sha512, None),
        ("EdDSA", Algorithm::Sha512, None),
    ] {
        let scheme = Scheme::named(name).expect("a registered name");
        assert_eq!(scheme.digest, hash, "{name}");
        let (reader, element) =
            only_element(&parser, scheme.identifier, ALGORITHM, &work).expect("DER");
        let identifier = algorithm::read(&reader, &element, ALGORITHM).expect("an identifier");
        with_algorithm(identifier, &work, |algorithm| {
            match algorithm.expect("a known signature") {
                Signature::RsaPkcs1v15(written) => {
                    assert!(name.starts_with("RS"));
                    assert_eq!(written, hash, "{name}");
                }
                Signature::Ecdsa(written) => {
                    assert!(name.starts_with("ES"));
                    assert_eq!(written, hash, "{name}");
                }
                Signature::Ed25519 => assert!(name.starts_with("Ed")),
                Signature::RsaPss(parameters) => {
                    assert!(name.starts_with("PS"));
                    let Resolution::Supported(profile) =
                        parameters.profile(&work).expect("PSS parameters")
                    else {
                        panic!("{name}: a known profile");
                    };
                    assert_eq!((profile.hash(), profile.mask_hash()), (hash, hash));
                    assert_eq!(profile.salt().as_u64(), salt, "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
        })
        .expect("the parameters of the algorithm");
    }
}

#[test]
fn a_name_that_is_not_registered_here_has_no_scheme() {
    for name in [
        "", "none", "HS256", "es256", "ES256K", "ES256 ", "Ed448", "ED25519", "RSA-OAEP",
    ] {
        assert_eq!(Scheme::named(name), None, "{name}");
    }
}

#[test]
fn a_digest_name_belongs_to_its_registry() {
    use DigestRegistry::{Http, Jose, NamedInformation};
    for (registry, name, digest) in [
        (Jose, "S256", Some(Algorithm::Sha256)),
        (Jose, "S384", Some(Algorithm::Sha384)),
        (Jose, "S512", Some(Algorithm::Sha512)),
        (Jose, "sha-256", None),
        (Jose, "s256", None),
        (NamedInformation, "sha-256", Some(Algorithm::Sha256)),
        (NamedInformation, "sha-384", Some(Algorithm::Sha384)),
        (NamedInformation, "sha-512", Some(Algorithm::Sha512)),
        (NamedInformation, "sha3-224", Some(Algorithm::Sha3_224)),
        (NamedInformation, "sha3-256", Some(Algorithm::Sha3_256)),
        (NamedInformation, "sha3-384", Some(Algorithm::Sha3_384)),
        (NamedInformation, "sha3-512", Some(Algorithm::Sha3_512)),
        // 128 bits of SHA-256, not SHA-256.
        (NamedInformation, "sha-256-128", None),
        (NamedInformation, "S256", None),
        (Http, "SHA-256", Some(Algorithm::Sha256)),
        (Http, "sha-512", Some(Algorithm::Sha512)),
        (Http, "SHA", None),
        (Http, "MD5", None),
    ] {
        assert_eq!(named_digest(registry, name), digest, "{registry:?} {name}");
    }
}

fn wire(name: &str, signature: &[u8]) -> Option<Vec<u8>> {
    let scheme = Scheme::named(name).expect("a registered name");
    let wire = scheme.wire_signature(signature, &ample()).expect("room");
    wire.map(|wire| wire.to_vec())
}

/// X.690 §8.3.2: the first nine bits of an INTEGER are never all alike.
#[test]
fn coordinates_become_minimal_integers() {
    let mut signature = [0_u8; 64];
    signature[0] = 0x80; // R needs a zero octet before its top bit.
    signature[63] = 0x7f; // S is a single octet.
    let mut expected = Vec::from([4, 40, 0x30, 38, 2, 33, 0, 0x80]);
    expected.extend([0; 31]);
    expected.extend([2, 1, 0x7f]);
    assert_eq!(wire("ES256", &signature), Some(expected));
    // Zero is one octet; the provider refuses it as a coordinate.
    assert_eq!(
        wire("ES256", &[0; 64]),
        Some(Vec::from([4, 8, 0x30, 6, 2, 1, 0, 2, 1, 0]))
    );
}

#[test]
fn the_widest_signature_takes_the_long_form_of_lengths() {
    let encoded = wire("ES512", &[0xff; 132]).expect("the width of P-521");
    assert_eq!(encoded[..8], [4, 0x81, 141, 0x30, 0x81, 138, 2, 67]);
    assert_eq!(encoded.len(), 3 + 141);
}

#[test]
fn a_signature_of_another_width_has_no_wire_form() {
    for (name, width) in [("ES256", 64), ("ES384", 96), ("ES512", 132)] {
        for other in [0, 1, width - 1, width + 1, 2 * width] {
            assert_eq!(wire(name, &[1].repeat(other)), None, "{name} {other}");
        }
        assert!(wire(name, &[1].repeat(width)).is_some(), "{name}");
    }
    // Only the provider knows how long these are.
    assert_eq!(wire("RS256", &[7]), Some(Vec::from([4, 1, 7])));
}

#[test]
fn the_rewritten_signature_is_paid_for() {
    let scheme = Scheme::named("ES256").expect("a registered name");
    let signature = [1; 64];
    assert_eq!(
        scheme
            .wire_signature(&signature, &account(1 << 10, 63))
            .err(),
        Some(MemoryError::WorkExceeded)
    );
    let small = account(16, 1 << 10);
    assert!(scheme.wire_signature(&signature, &small).is_err());
}
