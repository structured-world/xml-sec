//! Signature methods from the signature to the decision under a policy that
//! lists them and under one that does not. OpenSSL issued the certificates.

use structured_ltv::validation::SubIndication;
use structured_ltv::validation::long_term::Decision;
use xml_sec::policy::SigningPolicy;
use xml_sec::xmldsig::{
    EdDsaSigningKey, RsaSigningKey, SignContext, SignatureAlgorithm, SigningKey,
};

use super::{ADMITTED, Admitted, CONTENT_INTERMEDIATE, CONTENT_KEY, CONTENT_ROOT, CONTENT_SIGNER};
use super::{Case, over_a_manifest_in, pem_blocks, recognized};

/// The root, its CRL, then a certificate and its PKCS #8 key of each type; at
/// the end a certificate for an `id-RSASSA-PSS` key.
const METHODS: &str = include_str!("../fixtures/methods.pem");

/// The decision on a signature by `method`, with `context` if it is not empty,
/// under a policy that admits `admitted`. The session admits `method`.
fn decided(
    key: &dyn SigningKey,
    (method, context): (SignatureAlgorithm, &str),
    chain: [&[u8]; 3],
    lists: &[&[u8]],
    admitted: SignatureAlgorithm,
) -> Decision {
    let context = if context.is_empty() {
        String::new()
    } else {
        format!(
            "<c:SignatureContext xmlns:c=\"http://www.w3.org/2026/08/xmldsig-more#\">{context}\
             </c:SignatureContext>"
        )
    };
    let uri = method.uri();
    let element = format!("<ds:SignatureMethod Algorithm=\"{uri}\">{context}</ds:SignatureMethod>");
    let signing = SignContext::new(key).policy(SigningPolicy {
        signature_algorithms: Some([method].into()),
        ..SigningPolicy::default()
    });
    let [signer, issuer, root] = chain;
    Case {
        root,
        held: [&[], lists, &[]],
        session_signatures: Some(&[method]),
        algorithms: Admitted {
            signatures: &[admitted],
            ..ADMITTED
        },
        ..Case::new(
            &over_a_manifest_in(&signing, &element, [signer, issuer]),
            &[recognized(root)],
        )
    }
    .decision()
}

/// Each method is admitted by the policy that lists it, and by no other.
fn answers_to_its_name(
    key: &dyn SigningKey,
    method: (SignatureAlgorithm, &str),
    chain: [&[u8]; 3],
    lists: &[&[u8]],
    other: SignatureAlgorithm,
) {
    let under = |admitted| decided(key, method, chain, lists, admitted);
    assert_eq!(under(method.0), Decision::Passed, "{method:?}");
    let refused = SubIndication::CryptoConstraintsFailureNoPoe;
    assert_eq!(under(other), Decision::Finding(refused), "{method:?}");
}

#[test]
fn a_method_with_sha3_224_answers_to_the_policy() {
    // FIPS 202 has SHA3-224 beside the three longer ones.
    let key = RsaSigningKey::from_pkcs8_pem(CONTENT_KEY).expect("the fixture key");
    let chain = [CONTENT_SIGNER, CONTENT_INTERMEDIATE, CONTENT_ROOT];
    let root = include_bytes!("../fixtures/content/root.crl");
    let intermediate = include_bytes!("../fixtures/content/intermediate.crl");
    answers_to_its_name(
        &key,
        (SignatureAlgorithm::RsaPssSha3_224, ""),
        chain,
        &[root, intermediate],
        SignatureAlgorithm::RsaPssSha3_256,
    );
}

#[test]
fn every_variant_of_eddsa_answers_to_the_policy() {
    // RFC 8032 §5: the variants with a context or a prehash use the key of the
    // pure one, and are methods of their own. Ed448 has one method with and
    // without a context.
    use SignatureAlgorithm as S;
    let blocks = pem_blocks(METHODS);
    let root = &blocks[0];
    for (at, pure, methods) in [
        (
            2,
            S::Ed25519,
            &[
                (S::Ed25519, "", S::Ed25519Ctx),
                (S::Ed25519Ctx, "Zm9v", S::Ed25519),
                (S::Ed25519Ph, "", S::Ed25519),
                (S::Ed25519Ph, "Zm9v", S::Ed25519Ctx),
            ][..],
        ),
        (
            4,
            S::Ed448,
            &[
                (S::Ed448, "", S::Ed448Ph),
                (S::Ed448, "Zm9v", S::Ed448Ph),
                (S::Ed448Ph, "", S::Ed448),
            ],
        ),
    ] {
        let key = EdDsaSigningKey::from_pkcs8_der(pure, &blocks[at + 1]).expect("the key");
        let chain = [&blocks[at], root, root].map(Vec::as_slice);
        for (method, context, other) in methods {
            answers_to_its_name(&key, (*method, context), chain, &[&blocks[1]], *other);
        }
    }
}

#[cfg(feature = "experimental-pq")]
#[test]
fn a_post_quantum_parameter_set_answers_to_the_policy() {
    // FIPS 204 and FIPS 205: each parameter set is a method with a key of its
    // own. A policy has to name it, the one of the session too.
    use xml_sec::xmldsig::{PostQuantumSigningKey, PqAlgorithm};
    let blocks = pem_blocks(METHODS);
    let root = &blocks[0];
    for (at, set, other) in [
        (6, PqAlgorithm::MlDsa44, PqAlgorithm::MlDsa65),
        (
            8,
            PqAlgorithm::SlhDsaSha2_128f,
            PqAlgorithm::SlhDsaSha2_128s,
        ),
    ] {
        let key = PostQuantumSigningKey::from_pkcs8_der(set, &blocks[at + 1]).expect("the key");
        let chain = [&blocks[at], root, root].map(Vec::as_slice);
        let [set, other] = [set, other].map(SignatureAlgorithm::PostQuantum);
        answers_to_its_name(&key, (set, ""), chain, &[&blocks[1]], other);
    }
}
