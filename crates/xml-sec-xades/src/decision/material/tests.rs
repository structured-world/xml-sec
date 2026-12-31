//! The size of a key, which a constraint compares to the bit.

use alloc::sync::Arc;

use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_ltv::validation::{
    Constraints, Elements, Family, Hash, HashRule, Material, Requirements,
};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

use super::super::provable;
use super::{SignatureMaterials, certificate_material, octet_bits};

/// Self-signed with RSASSA-PSS by a `rsaEncryption` key:
/// `openssl req -x509 -newkey rsa:2048 -sigopt rsa_padding_mode:pss`.
const PSS: &[u8] = include_bytes!("../../../tests/fixtures/rsa-pss.der");
/// Signed with `sha256WithRSAEncryption`.
const PKCS1: &[u8] = include_bytes!("../../../tests/fixtures/levels/root.der");

#[test]
fn a_certificate_is_judged_in_the_family_of_its_own_signature() {
    // The key says only that it is RSA. The method is that of the certificate
    // the key signed, whatever the issuer's own certificate is signed with.
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::der(memory.clone());
    let [pss, pkcs1] = [PSS, PKCS1].map(|der| Certificate::read(&parser, der, 0).unwrap());
    for (certificate, issuer, family) in [
        (&pss, &pss, Family::RsaPss),
        (&pss, &pkcs1, Family::RsaPss),
        (&pkcs1, &pss, Family::RsaPkcs1),
    ] {
        let material = certificate_material(certificate, issuer, &memory).unwrap();
        let scheme = material.scheme.unwrap();
        assert_eq!((scheme.family, scheme.bits), (family, 2048));
    }
}

#[test]
fn a_mask_hash_that_expired_is_provable_with_the_value() {
    // The hash of an RSA-PSS mask was used in the value, which is a
    // catalogued object. A digest of a reference was used in none.
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 16, 1 << 16)));
    let at = |seconds| Instant::new(seconds, 0).unwrap();
    let rule = |hash, until| HashRule { hash, until };
    let requirements = Requirements {
        crypto: Constraints {
            hashes: &[
                rule(Hash::Sha256, None),
                rule(Hash::Sha1, Some(at(1_000_000_000))),
            ],
            schemes: &[],
            suites: &[],
            rsa_exponent_bits: None,
        },
        elements: Elements::NONE,
        timestamp_delay: None,
    };
    let provable = |of_value| {
        let mut all = memory.vector();
        for hash in [Hash::Sha256, Hash::Sha1, Hash::Sha256] {
            let hash = Some(hash);
            all.try_push(Material { hash, scheme: None }).unwrap();
        }
        let all = all.into_owned();
        let materials = SignatureMaterials { all, of_value };
        provable(&materials, &requirements, at(1_800_000_000)).len()
    };
    assert_eq!(provable(2), 2);
    assert_eq!(provable(1), 0);
}

#[test]
fn a_number_is_as_long_as_its_highest_bit() {
    for (octets, bits) in [
        (&[0x80, 0][..], 16),
        // A 1023-bit prime is not a 1024-bit one.
        (&[0x7F, 0xFF], 15),
        (&[1, 0], 9),
        (&[0, 0, 1], 1),
        (&[0], 0),
        (&[], 0),
    ] {
        assert_eq!(octet_bits(octets), Some(bits), "{octets:?}");
    }
}
