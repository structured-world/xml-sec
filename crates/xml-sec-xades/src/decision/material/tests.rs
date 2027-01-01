//! The size of a key, which a constraint compares to the bit.

use alloc::sync::Arc;
use alloc::vec::Vec;

use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_ltv::validation::{
    Constraints, Elements, Family, Hash, HashRule, Material, Requirements,
};
use structured_pkix::Certificate;
use structured_pkix::algorithm;
use structured_pkix::path::EffectiveKey;
use structured_pkix::temporal::Instant;
use structured_xades::timestamp::TokenProfile;
use xml_sec::XmlDocument;
use xml_sec::policy::CertificateSignatureAlgorithms;
use xml_sec::provider::X509SignatureAlgorithm;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, KeyResolverConfig, PqAlgorithm, SignatureAlgorithm,
    VerificationRequest, VerifyContext, with_verified_request,
};

use super::super::{issued, provable, reading::is_token_readable};
use super::{SignatureMaterials, hash_beside_list, issued_material, method_hashes, octet_bits};
use super::{suite_of, value_scheme};
use crate::Document;

/// Signed with `sha256WithRSAEncryption`.
const PKCS1: &[u8] = include_bytes!("../../../tests/fixtures/levels/root.der");

#[test]
fn a_certificate_is_judged_in_the_family_of_its_own_signature() {
    // The key says only that it is RSA. The method is that of the certificate
    // the key signed, whatever the issuer's own certificate is signed with.
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::der(memory.clone());
    let pss = issued::der(issued::PSS);
    let [pss, pkcs1] = [&pss, PKCS1].map(|der| Certificate::read(&parser, der, 0).unwrap());
    for (certificate, issuer, family) in [
        (&pss, &pss, Family::RsaPss),
        (&pss, &pkcs1, Family::RsaPss),
        (&pkcs1, &pss, Family::RsaPkcs1),
    ] {
        let method = certificate.signature_algorithm();
        let key = EffectiveKey::standing(issuer.tbs().public_key());
        let scheme = issued_material(method, key, None, &memory).unwrap().scheme;
        assert_eq!((scheme.family, scheme.bits), (family, 2048));
    }
}

#[test]
fn the_method_of_issued_data_is_judged_by_the_list_of_the_policy() {
    // EN 319 102-1 V1.4.1 §5.2.8.4 judges every algorithm used in the
    // certificates and the revocation data, not the keys alone. A policy that
    // lists methods says exactly which; one that lists none leaves the hashes,
    // that of an RSA-PSS mask included, to the constraints on hashes.
    use CertificateSignatureAlgorithms::{AllSupported, Allowlist};
    use DigestAlgorithm::{Sha1, Sha256};
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::der(memory.clone());
    let pss = issued::der(issued::PSS);
    let [pss, pkcs1] = [&pss, PKCS1].map(|der| Certificate::read(&parser, der, 0).unwrap());
    let mut reader = parser.read(&DEFAULT_MASK, 0).unwrap();
    let element = reader.next_element().unwrap().unwrap();
    let read = algorithm::read_inspection(&reader, &element, "signatureAlgorithm").unwrap();
    let masked = read.identifier().unwrap();
    let listed = |method| Some(Allowlist([method].into()));
    let rsa = X509SignatureAlgorithm::RsaPkcs1v15;
    for (method, admitted, hashes) in [
        (
            pkcs1.signature_algorithm(),
            None,
            [Some(Hash::Sha256), None],
        ),
        (pss.signature_algorithm(), None, [Some(Hash::Sha256), None]),
        (masked, None, [Some(Hash::Sha256), Some(Hash::Sha1)]),
        (
            pkcs1.signature_algorithm(),
            Some(AllSupported),
            [None, None],
        ),
        (
            pkcs1.signature_algorithm(),
            listed(rsa(Sha256)),
            [None, None],
        ),
        // The family is listed with another hash, and the hash in another
        // family.
        (
            pkcs1.signature_algorithm(),
            listed(rsa(Sha1)),
            [Some(Hash::Other), None],
        ),
        (
            pss.signature_algorithm(),
            listed(rsa(Sha256)),
            [Some(Hash::Other), None],
        ),
    ] {
        let key = EffectiveKey::standing(pkcs1.tbs().public_key());
        let found = issued_material(method, key, admitted.as_ref(), &memory).unwrap();
        assert_eq!(found.hashes, hashes, "{admitted:?}");
        // The hash is judged apart from the key, never as a suite.
        let materials: Vec<_> = found.materials().collect();
        assert_eq!(materials.len(), hashes.iter().flatten().count() + 1);
        assert!(
            materials
                .iter()
                .all(|m| m.hash.is_none() || m.scheme.is_none())
        );
    }
}

/// The identifier of `RSASSA-PSS` with SHA-256 and the default mask.
const DEFAULT_MASK: [u8; 32] = [
    0x30, 0x1e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x11, 0xa0,
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
];

#[test]
fn a_method_without_a_list_names_every_hash_it_uses() {
    // The message's hash, and that of an RSA-PSS mask where it is another one.
    // A post-quantum method is taken from a list alone, as one that is not
    // known, so the constraints have a hash of it that none admits.
    use DigestAlgorithm::{Sha1, Sha3_224, Sha256};
    use X509SignatureAlgorithm as M;
    let pss = |mgf_digest| M::RsaPss {
        digest: Sha256,
        mgf_digest,
        salt_len: 32,
    };
    for (used, hashes) in [
        (Some(M::RsaPkcs1v15(Sha256)), [Some(Hash::Sha256), None]),
        (Some(M::Ecdsa(Sha3_224)), [Some(Hash::Sha3_224), None]),
        (Some(pss(Sha256)), [Some(Hash::Sha256), None]),
        (Some(pss(Sha1)), [Some(Hash::Sha256), Some(Hash::Sha1)]),
        (Some(M::Ed25519), [None, None]),
        (Some(M::Ed448), [None, None]),
        (
            Some(M::PostQuantum(PqAlgorithm::MlDsa44)),
            [Some(Hash::Other), None],
        ),
        (None, [Some(Hash::Other), None]),
    ] {
        assert_eq!(method_hashes(used), hashes, "{used:?}");
    }
}

/// Certificates OpenSSL issued for keys of an `rsaEncryption`, an Ed25519, an
/// Ed448, an ML-DSA-44, an SLH-DSA-SHA2-128f and an `id-RSASSA-PSS` type.
const METHODS: &str = include_str!("../../../tests/fixtures/methods.pem");

#[test]
fn a_method_takes_a_key_of_its_own_type_alone() {
    // RFC 8032 §5: a context or a prehash is no other key type. RFC 4055 §1.2:
    // a key marked for RSA-PSS makes no PKCS #1 v1.5 signature. FIPS 204 and
    // 205: each parameter set has keys of its own.
    use Family as F;
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::der(memory.clone());
    let blocks = METHODS.split("-----BEGIN ");
    let certificates = blocks.filter_map(|block| block.strip_prefix("CERTIFICATE-----"));
    let keys: Vec<_> = certificates.map(issued::der).collect();
    let of_keys: [&[F]; 6] = [
        &[F::RsaPkcs1, F::RsaPss],
        &[F::Ed25519, F::Ed25519Ctx, F::Ed25519Ph],
        &[F::Ed448, F::Ed448Ctx, F::Ed448Ph],
        &[F::MlDsa44],
        &[F::SlhDsaSha2_128f],
        &[F::RsaPss],
    ];
    let every: Vec<F> = of_keys.iter().copied().flatten().copied().collect();
    assert_eq!(keys.len(), of_keys.len());
    for (der, made) in keys.iter().zip(of_keys) {
        let certificate = Certificate::read(&parser, der, 0).unwrap();
        let key = EffectiveKey::standing(certificate.tbs().public_key());
        for family in every.iter().chain(&[F::Ecdsa, F::Dsa, F::MlDsa65]) {
            let found = value_scheme(*family, key, &memory).unwrap();
            let expected = if made.contains(family) {
                *family
            } else {
                F::Other
            };
            assert_eq!(found.family, expected, "{family:?} of {made:?}");
        }
    }
}

#[test]
fn a_method_has_the_suite_of_its_name() {
    // One URI names Ed448 with and without a context, which are two families
    // (RFC 8032 §5.2). The others with a context are methods of their own.
    use SignatureAlgorithm as S;
    for (method, has_context, family, hash) in [
        (S::Ed25519, false, Family::Ed25519, None),
        (S::Ed25519Ctx, true, Family::Ed25519Ctx, None),
        (S::Ed25519Ph, false, Family::Ed25519Ph, None),
        (S::Ed25519Ph, true, Family::Ed25519Ph, None),
        (S::Ed448, false, Family::Ed448, None),
        (S::Ed448, true, Family::Ed448Ctx, None),
        (S::Ed448Ph, true, Family::Ed448Ph, None),
        (
            S::RsaPssSha3_224,
            false,
            Family::RsaPss,
            Some(Hash::Sha3_224),
        ),
        (S::EcdsaSha3_224, false, Family::Ecdsa, Some(Hash::Sha3_224)),
    ] {
        let suite = suite_of(method, has_context).unwrap();
        assert_eq!((suite.family, suite.hash), (family, hash), "{method:?}");
    }
    // Each parameter set is a family of its own, never the fallback one.
    let mut sets: Vec<Family> = Vec::new();
    for set in PqAlgorithm::ALL {
        let suite = suite_of(S::PostQuantum(set), false).unwrap();
        assert!(suite.hash.is_none() && suite.family != Family::Other);
        assert!(!sets.contains(&suite.family), "{set:?}");
        sets.push(suite.family);
    }
    assert!(suite_of(S::HmacSha256, false).is_none());
}

#[test]
fn a_listed_method_answers_for_the_hash_it_names_alone() {
    // RFC 5652 §5.3 does not have the hash of the message be that of the
    // method, so a list that admits the method says nothing of another one.
    use CertificateSignatureAlgorithms::{AllSupported, Allowlist};
    use DigestAlgorithm::{Sha1, Sha256};
    let rsa = X509SignatureAlgorithm::RsaPkcs1v15;
    let pss = |mgf_digest| X509SignatureAlgorithm::RsaPss {
        digest: Sha256,
        mgf_digest,
        salt_len: 32,
    };
    let listed = Allowlist([rsa(Sha256), pss(Sha1)].into());
    for (used, digest, admitted, judged) in [
        (Some(rsa(Sha256)), Hash::Sha256, &listed, None),
        (Some(rsa(Sha256)), Hash::Sha1, &listed, Some(Hash::Sha1)),
        (Some(pss(Sha1)), Hash::Sha256, &listed, None),
        (Some(pss(Sha256)), Hash::Sha256, &listed, Some(Hash::Other)),
        (Some(rsa(Sha1)), Hash::Sha1, &listed, Some(Hash::Other)),
        (Some(rsa(Sha1)), Hash::Sha1, &AllSupported, None),
        (None, Hash::Sha256, &AllSupported, Some(Hash::Other)),
    ] {
        let found = hash_beside_list(used, digest, admitted);
        assert_eq!(found, judged, "{used:?} {digest:?} {admitted:?}");
    }
}

#[test]
fn a_token_the_account_cannot_hold_is_not_read_again() {
    // A profile that takes BER reads a token that is not DER once more. What
    // the account refused is no such token: the first refusal is the answer,
    // after the same work as under the profile that never reads twice.
    let xml = include_str!("../../../tests/fixtures/levels/b-t.xml");
    let document = XmlDocument::parse(xml).unwrap();
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 24, 1 << 30)));
    let resolver = DefaultKeyResolver::new(KeyResolverConfig::default());
    let context = VerifyContext::new().key_resolver(&resolver);
    let request = VerificationRequest::default();
    with_verified_request(&document, &context, &request, &work, |session| {
        let view = session.view();
        let root = view.node_of_identity(view.root()).unwrap();
        let token = root
            .descendants()
            .find(|node| node.tag_name().name() == "EncapsulatedTimeStamp")
            .unwrap();
        let token = view.identity_of(token).unwrap();
        let document = Document::new(&session);
        let read = |limit, profile| {
            let memory = Memory::new(Arc::new(MemoryAccount::new(limit, 1 << 24)));
            let parser = Parser::der(memory.clone());
            let reader = parser.read(&[], 0).unwrap();
            let read = is_token_readable(&document, token, &reader, profile);
            let read = read.map_err(|error| error.account_refusal());
            (read, memory.work_used())
        };
        let mut refused = 0;
        for limit in (0..1 << 15).step_by(64) {
            let once = read(limit, TokenProfile::Etsi);
            let other = read(limit, TokenProfile::Cms);
            assert_eq!(other.0, once.0, "{limit}");
            // Hash maps make the work of equal runs differ by a few units,
            // and decoding the token again takes thousands.
            assert!(
                other.1.abs_diff(once.1) < 200,
                "{limit}: {other:?} {once:?}"
            );
            if once.0 == Err(Some(MemoryError::LimitExceeded)) {
                refused += 1;
            } else {
                assert_eq!(once.0, Ok(true), "{limit}");
            }
        }
        assert_ne!(refused, 0);
        Ok(())
    })
    .unwrap();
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
