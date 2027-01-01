//! The cryptography a decision judges, in the shared vocabulary of
//! `structured_ltv::validation`.

use crate::Error;
use crate::tokens::TokenIntegrity;
use structured_asn1::Oid;
use structured_asn1::digest::Resolution;
use structured_asn1::memory::{Memory, OwnedVec};
use structured_cms::signer::SignerInfo;
use structured_cms::timestamp::{HashAlgorithmReading, TokenInfo};
use structured_ltv::validation::{Family, Hash, Material, Reference, Scheme, SubIndication, Value};
use structured_pkix::algorithm::{AlgorithmIdentifier, digest, signature};
use structured_pkix::key::{dsa, ec, rsa};
use structured_pkix::oid;
use structured_pkix::path::EffectiveKey;
use structured_pkix::{Certificate, Error as PkixError};
use xml_sec::policy::CertificateSignatureAlgorithms;
use xml_sec::provider::X509SignatureAlgorithm;
use xml_sec::xmldsig::{
    DigestAlgorithm, DsigStatus, FailureReason, ReferenceResult, SignatureAlgorithm, VerifyResult,
    X509ChainError,
};

#[cfg(test)]
mod tests;

/// `id-dsa`, 1.2.840.10040.4.1 (RFC 3279 §2.3.2).
const DSA_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];

/// The hashes a decision judges, with their DER identifiers (RFC 5754 §2,
/// RFC 8702 §2 and RFC 3370 §2.1 for SHA-1).
const HASHES: [(DigestAlgorithm, &[u8], Hash); 8] = [
    (
        DigestAlgorithm::Sha1,
        &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
        Hash::Sha1,
    ),
    (DigestAlgorithm::Sha224, &nist_hash(4), Hash::Sha224),
    (DigestAlgorithm::Sha256, &nist_hash(1), Hash::Sha256),
    (DigestAlgorithm::Sha384, &nist_hash(2), Hash::Sha384),
    (DigestAlgorithm::Sha512, &nist_hash(3), Hash::Sha512),
    (DigestAlgorithm::Sha3_256, &nist_hash(8), Hash::Sha3_256),
    (DigestAlgorithm::Sha3_384, &nist_hash(9), Hash::Sha3_384),
    (DigestAlgorithm::Sha3_512, &nist_hash(10), Hash::Sha3_512),
];

/// `{ nistAlgorithms hashAlgs(2) arc }`, 2.16.840.1.101.3.4.2.arc.
const fn nist_hash(arc: u8) -> [u8; 9] {
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc]
}

/// The key of a certificate whose algorithm or size cannot be read. No
/// constraint admits it.
const UNKNOWN_SCHEME: Scheme = Scheme {
    family: Family::Other,
    bits: 0,
    exponent_bits: None,
    subgroup_bits: None,
};

/// The hash an XML digest method computes; [`Hash::Other`], which no
/// constraint admits, for one that is not among [`HASHES`].
pub(super) fn hash_of(digest: DigestAlgorithm) -> Hash {
    HASHES
        .iter()
        .find(|(known, ..)| *known == digest)
        .map_or(Hash::Other, |(.., hash)| *hash)
}

/// What an asymmetric signature method is made of.
#[derive(Clone, Copy)]
pub(super) struct Suite {
    pub(super) family: Family,
    /// The hash of the message, which pure `EdDSA` does not select.
    pub(super) hash: Option<Hash>,
    /// The hash of the RSA-PSS mask (RFC 8017 §B.2.1) where it is another one.
    pub(super) mask: Option<Hash>,
}

/// The suite of `algorithm`. HMAC is no asymmetric signature and has none. Nor
/// do the methods not mapped here, which then fail the constraints: `EdDSA`
/// with a context or prehash, the post-quantum ones and those with SHA3-224.
pub(super) fn suite_of(algorithm: SignatureAlgorithm) -> Option<Suite> {
    use SignatureAlgorithm as S;
    let pure = |family| Suite {
        family,
        hash: None,
        mask: None,
    };
    let (family, hash) = match algorithm {
        S::Ed25519 => return Some(pure(Family::Ed25519)),
        S::Ed448 => return Some(pure(Family::Ed448)),
        S::RsaPss(parameters) => {
            let hash = hash_of(parameters.digest);
            let mask = hash_of(parameters.mgf_digest);
            // One without a name must not pass for another without one.
            if hash == Hash::Other || mask == Hash::Other {
                return None;
            }
            return Some(Suite {
                family: Family::RsaPss,
                hash: Some(hash),
                mask: (mask != hash).then_some(mask),
            });
        }
        S::DsaSha1 => (Family::Dsa, Hash::Sha1),
        S::DsaSha256 => (Family::Dsa, Hash::Sha256),
        S::RsaSha1 => (Family::RsaPkcs1, Hash::Sha1),
        S::RsaSha224 => (Family::RsaPkcs1, Hash::Sha224),
        S::RsaSha256 => (Family::RsaPkcs1, Hash::Sha256),
        S::RsaSha384 => (Family::RsaPkcs1, Hash::Sha384),
        S::RsaSha512 => (Family::RsaPkcs1, Hash::Sha512),
        S::RsaPssSha1 => (Family::RsaPss, Hash::Sha1),
        S::RsaPssSha224 => (Family::RsaPss, Hash::Sha224),
        S::RsaPssSha256 => (Family::RsaPss, Hash::Sha256),
        S::RsaPssSha384 => (Family::RsaPss, Hash::Sha384),
        S::RsaPssSha512 => (Family::RsaPss, Hash::Sha512),
        S::RsaPssSha3_256 => (Family::RsaPss, Hash::Sha3_256),
        S::RsaPssSha3_384 => (Family::RsaPss, Hash::Sha3_384),
        S::RsaPssSha3_512 => (Family::RsaPss, Hash::Sha3_512),
        S::EcdsaSha1 => (Family::Ecdsa, Hash::Sha1),
        S::EcdsaSha224 => (Family::Ecdsa, Hash::Sha224),
        S::EcdsaSha256 => (Family::Ecdsa, Hash::Sha256),
        S::EcdsaSha384 => (Family::Ecdsa, Hash::Sha384),
        S::EcdsaSha512 => (Family::Ecdsa, Hash::Sha512),
        S::EcdsaSha3_256 => (Family::Ecdsa, Hash::Sha3_256),
        S::EcdsaSha3_384 => (Family::Ecdsa, Hash::Sha3_384),
        S::EcdsaSha3_512 => (Family::Ecdsa, Hash::Sha3_512),
        _ => return None,
    };
    Some(Suite {
        family,
        hash: Some(hash),
        mask: None,
    })
}

/// The hash of a timestamp token's message imprint.
pub(super) fn imprint_hash(info: &TokenInfo<'_>) -> Hash {
    match info.imprint().algorithm() {
        HashAlgorithmReading::Identifier(identifier) => named_hash(identifier.algorithm()),
        HashAlgorithmReading::Malformed { .. } => Hash::Other,
    }
}

fn named_hash(oid: Oid<'_>) -> Hash {
    HASHES
        .iter()
        .find(|(_, known, _)| *known == oid.as_bytes())
        .map_or(Hash::Other, |(.., hash)| *hash)
}

/// The hash of the shared vocabulary for one of PKIX.
fn pkix_hash(digest: digest::Algorithm) -> Hash {
    use digest::Algorithm as D;
    match digest {
        D::Sha1 => Hash::Sha1,
        D::Sha224 => Hash::Sha224,
        D::Sha256 => Hash::Sha256,
        D::Sha384 => Hash::Sha384,
        D::Sha512 => Hash::Sha512,
        D::Sha3_256 => Hash::Sha3_256,
        D::Sha3_384 => Hash::Sha3_384,
        D::Sha3_512 => Hash::Sha3_512,
        _ => Hash::Other,
    }
}

/// The hashes `method` names beside `digest`, the one of the message: RFC 5652
/// §5.3 has the signer name that one twice, and does not have the two agree;
/// the mask of RSA-PSS has a hash of its own (RFC 8017 §B.2.1).
fn method_hashes(
    method: AlgorithmIdentifier<'_>,
    digest: Hash,
    memory: &Memory,
) -> Result<[Option<Hash>; 2], Error> {
    let other = |hash| Some(pkix_hash(hash)).filter(|hash| *hash != digest);
    let read = signature::with_algorithm(method, memory, |algorithm| match algorithm {
        Some(
            signature::Algorithm::RsaPkcs1v15(hash)
            | signature::Algorithm::Dsa(hash)
            | signature::Algorithm::Ecdsa(hash),
        ) => Ok([other(hash), None]),
        Some(signature::Algorithm::RsaPss(parameters)) => Ok(match parameters.profile(memory)? {
            Resolution::Supported(profile) => [other(profile.hash()), other(profile.mask_hash())],
            Resolution::Unsupported | Resolution::Malformed => [Some(Hash::Other), None],
        }),
        // Those verification knows beside the methods PKIX names.
        None => Ok(match method.algorithm().as_bytes() {
            // `sha1WithRSASignature` of the OIW, 1.3.14.3.2.29.
            [0x2b, 0x0e, 0x03, 0x02, 0x1d] => [other(digest::Algorithm::Sha1), None],
            // DSA with SHA-384 and SHA-512, `{ nistAlgorithms sigAlgs(3) }`.
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x03] => {
                [other(digest::Algorithm::Sha384), None]
            }
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x04] => {
                [other(digest::Algorithm::Sha512), None]
            }
            // `rsaEncryption` names no hash (RFC 3370 §3.2).
            _ => [None, None],
        }),
        // Pure `EdDSA`, and methods whose key no constraint admits.
        Some(_) => Ok([None, None]),
    });
    let hashes = readable(read.and_then(|hashes| hashes))?;
    Ok(hashes.unwrap_or([Some(Hash::Other), None]))
}

/// What the proof by a timestamp token rests on: the hash of its `imprint`,
/// which alone ties it to what it stamps (RFC 3161 §2.4.2), the hashes its
/// signer names (RFC 5652 §5.3) and the key of `authority`, in the family its
/// method uses the key in.
///
/// They are separate materials, so that no suite is looked up for them: the suites
/// of the constraints are the methods admitted for the signature itself, and
/// those of tokens and certificates are in a list of their own, `admitted`. Where
/// there is one it decides on the method and the hashes that names, as for
/// [`issued_material`]. The imprint, and a message hashed with another hash than
/// the method names, are no part of the method: the constraints judge them.
pub(super) fn token_materials(
    imprint: Hash,
    signer: &SignerInfo<'_>,
    authority: &Certificate<'_>,
    admitted: Option<&CertificateSignatureAlgorithms>,
    memory: &Memory,
) -> Result<OwnedVec<Material>, Error> {
    let method = signer.signature_algorithm();
    let digest = named_hash(signer.digest_algorithm().algorithm());
    let hashes = if let Some(admitted) = admitted {
        let used = token_method(signer, digest, memory)?;
        [hash_beside_list(used, digest, admitted), None, None]
    } else {
        let [further, mask] = match method.identifier() {
            Some(method) => method_hashes(method, digest, memory)?,
            None => [Some(Hash::Other), None],
        };
        [Some(digest), further, mask]
    };
    let hashes = hashes.into_iter().flatten().filter(|hash| *hash != imprint);
    let mut materials = memory.vector();
    for hash in core::iter::once(imprint).chain(hashes) {
        materials.try_push(Material {
            hash: Some(hash),
            scheme: None,
        })?;
    }
    let family = rsa_family(method.algorithm());
    // The token was verified with the key as the certificate states it.
    let key = EffectiveKey::standing(authority.tbs().public_key());
    materials.try_push(Material {
        hash: None,
        scheme: Some(scheme_of(key, family, memory)?),
    })?;
    Ok(materials.into_owned())
}

/// The method of a token whose message is hashed with `digest`. `rsaEncryption`
/// leaves the hash to `digestAlgorithm` (RFC 3370 §3.2).
fn token_method(
    signer: &SignerInfo<'_>,
    digest: Hash,
    memory: &Memory,
) -> Result<Option<X509SignatureAlgorithm>, Error> {
    let Some(method) = signer.signature_algorithm().identifier() else {
        return Ok(None);
    };
    if method.algorithm() == oid::RSA_ENCRYPTION {
        let named = HASHES.iter().find(|(.., hash)| *hash == digest);
        return Ok(named.map(|(digest, ..)| X509SignatureAlgorithm::RsaPkcs1v15(*digest)));
    }
    certificate_method(method, memory)
}

/// Whether the policy's own list names exactly `method`.
fn is_listed(admitted: &CertificateSignatureAlgorithms, method: &X509SignatureAlgorithm) -> bool {
    match admitted {
        CertificateSignatureAlgorithms::AllSupported => true,
        CertificateSignatureAlgorithms::Allowlist(listed) => listed.contains(method),
    }
}

/// What the constraints on hashes still judge of a token signed with `used`
/// over a message hashed with `digest`: nothing where the list names the method
/// and the method that hash, and the hash none admits where it does not name it.
fn hash_beside_list(
    used: Option<X509SignatureAlgorithm>,
    digest: Hash,
    admitted: &CertificateSignatureAlgorithms,
) -> Option<Hash> {
    use X509SignatureAlgorithm as M;
    match used.filter(|used| is_listed(admitted, used)) {
        Some(
            M::Dsa(named)
            | M::RsaPkcs1v15(named)
            | M::Ecdsa(named)
            | M::RsaPss { digest: named, .. },
        ) if hash_of(named) == digest => None,
        Some(_) => Some(digest),
        None => Some(Hash::Other),
    }
}

/// The method `identifier` names, as the verification of certificates, CRLs
/// and OCSP responses reads it.
fn certificate_method(
    identifier: AlgorithmIdentifier<'_>,
    memory: &Memory,
) -> Result<Option<X509SignatureAlgorithm>, Error> {
    match X509SignatureAlgorithm::from_identifier(identifier, memory) {
        Err(X509ChainError::Processing(error)) => Ok(readable::<Option<_>>(Err(error))?.flatten()),
        method => Ok(method?),
    }
}

/// What the signature of a certificate, a CRL or an OCSP response rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IssuedMaterial {
    /// The hash of the message and that of an RSA-PSS mask, as far as the
    /// constraints on hashes are to judge them.
    pub(super) hashes: [Option<Hash>; 2],
    /// The key that made it.
    pub(super) scheme: Scheme,
}

impl IssuedMaterial {
    /// Each as a material of its own, for the reason [`token_materials`] has.
    pub(super) fn materials(self) -> impl Iterator<Item = Material> {
        let hashes = self.hashes.into_iter().flatten().map(|hash| Material {
            hash: Some(hash),
            scheme: None,
        });
        hashes.chain([Material {
            hash: None,
            scheme: Some(self.scheme),
        }])
    }
}

/// What the signature of a certificate, a CRL or an OCSP response by `method`
/// rests on (EN 319 102-1 V1.4.1 §5.2.6.4 step 6, §5.5.4 step 10), made with
/// the key `issuer`.
///
/// Where the policy judged by has a list of methods `admitted` for them, that
/// list decides, exactly: one it names needs no hash of the other constraints,
/// and one it does not name has the hash none of them admits. Without a list
/// the constraints judge the hashes, as those of a timestamp token.
pub(super) fn issued_material(
    method: AlgorithmIdentifier<'_>,
    issuer: EffectiveKey<'_>,
    admitted: Option<&CertificateSignatureAlgorithms>,
    memory: &Memory,
) -> Result<IssuedMaterial, Error> {
    use X509SignatureAlgorithm as M;
    let hashes = match (certificate_method(method, memory)?, admitted) {
        (Some(used), Some(admitted)) if is_listed(admitted, &used) => [None, None],
        (None, _) | (_, Some(_)) => [Some(Hash::Other), None],
        (Some(M::Dsa(hash) | M::RsaPkcs1v15(hash) | M::Ecdsa(hash)), None) => {
            [Some(hash_of(hash)), None]
        }
        (
            Some(M::RsaPss {
                digest, mgf_digest, ..
            }),
            None,
        ) => [
            Some(hash_of(digest)),
            (mgf_digest != digest).then(|| hash_of(mgf_digest)),
        ],
        // Pure `EdDSA`, and methods whose key no constraint admits.
        (Some(_), None) => [None, None],
    };
    let family = rsa_family(method.algorithm());
    Ok(IssuedMaterial {
        hashes,
        scheme: scheme_of(issuer, family, memory)?,
    })
}

/// The family an RSA key serves in a signature made by `method`.
fn rsa_family(method: Oid<'_>) -> Family {
    if method == oid::RSASSA_PSS {
        Family::RsaPss
    } else {
        Family::RsaPkcs1
    }
}

/// `result`, or `None` for a key that is malformed. An exhausted budget says
/// nothing about the key and stays an error.
pub(super) fn readable<T>(result: Result<T, PkixError>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_resource() => Err(X509ChainError::Processing(error).into()),
        Err(_) => Ok(None),
    }
}

/// The bit length of the big-endian number `bytes`.
fn octet_bits(bytes: &[u8]) -> Option<u32> {
    let Some(start) = bytes.iter().position(|byte| *byte != 0) else {
        return Some(0);
    };
    let bits = u32::try_from((bytes.len() - start).checked_mul(8)?).ok()?;
    Some(bits - bytes[start].leading_zeros())
}

/// Whether `key` lacks the parameters its algorithm has, which its issuer may
/// then supply (RFC 5280 §6.1.4(e), RFC 3279 §2.3.2 and §2.3.5).
pub(super) fn lacks_parameters(key: EffectiveKey<'_>) -> bool {
    let algorithm = key.key().algorithm().algorithm();
    (algorithm.as_bytes() == DSA_KEY || algorithm == oid::EC_PUBLIC_KEY)
        && key.parameters().is_none()
}

/// `key` as a constraint judges it. An RSA key serves PKCS #1 v1.5 and PSS
/// alike, so the caller names the family it is used in.
fn scheme_of(key: EffectiveKey<'_>, rsa_family: Family, memory: &Memory) -> Result<Scheme, Error> {
    let spki = key.key();
    let algorithm = spki.algorithm().algorithm();
    let sized = |family, bits: Option<u32>, subgroup_bits| {
        bits.map_or(UNKNOWN_SCHEME, |bits| Scheme {
            family,
            bits,
            exponent_bits: None,
            subgroup_bits,
        })
    };
    if algorithm == oid::RSA_ENCRYPTION || algorithm == oid::RSASSA_PSS {
        return Ok(
            readable(rsa::read(spki, memory))?.map_or(UNKNOWN_SCHEME, |key| Scheme {
                exponent_bits: u32::try_from(key.exponent().bits()).ok(),
                ..sized(rsa_family, u32::try_from(key.modulus().bits()).ok(), None)
            }),
        );
    }
    if algorithm == oid::EC_PUBLIC_KEY {
        let key = readable(ec::read(key, memory))?;
        return Ok(key.map_or(UNKNOWN_SCHEME, |key| {
            let bits = match key.point().coordinate_len() {
                // P-521 coordinates fill 66 octets with 521 bits.
                66 => Some(521),
                width => width
                    .checked_mul(8)
                    .and_then(|bits| u32::try_from(bits).ok()),
            };
            sized(Family::Ecdsa, bits, None)
        }));
    }
    if algorithm.as_bytes() == DSA_KEY {
        let key = readable(dsa::read(key, memory))?;
        return Ok(key.as_ref().and_then(|key| key.parameters()).map_or(
            UNKNOWN_SCHEME,
            |parameters| {
                sized(
                    Family::Dsa,
                    octet_bits(parameters.p().as_bytes()),
                    octet_bits(parameters.q().as_bytes()),
                )
            },
        ));
    }
    // The fixed EdDSA variants have no size dimension.
    Ok(if algorithm == oid::ED25519 {
        sized(Family::Ed25519, Some(0), None)
    } else if algorithm == oid::ED448 {
        sized(Family::Ed448, Some(0), None)
    } else {
        UNKNOWN_SCHEME
    })
}

/// The hash of a signed reference, or [`Hash::Other`] when the policy admits
/// it only elsewhere: the shared constraints have one hash list for every
/// material.
fn reference_hash(digest: DigestAlgorithm, admitted: &[Hash]) -> Hash {
    let hash = hash_of(digest);
    if admitted.contains(&hash) {
        hash
    } else {
        Hash::Other
    }
}

/// The reference to each signed data object: those of `SignedInfo`, and those
/// of the signed `Manifest`s where the policy has them processed. EN 319 132-1
/// V1.3.1 §5.2.3 and §5.2.8.2 name the objects of a signed `Manifest` beside
/// those of `SignedInfo`; XML Signature Core §5.1 leaves it to the application
/// whether they are checked.
pub(super) fn signed_objects(result: &VerifyResult) -> impl Iterator<Item = &ReferenceResult> {
    result
        .signed_info_references
        .iter()
        .chain(&result.manifest_references)
}

/// What a signature rests on.
pub(super) struct SignatureMaterials {
    pub(super) all: OwnedVec<Material>,
    /// How many of them, from the first, are of the signature value. The
    /// others are the digests of the references.
    pub(super) of_value: usize,
}

/// The signature value's suite with the signer's key and the hash of its mask,
/// then the digest of each signed reference (EN 319 102-1 V1.4.1 §5.2.7,
/// §5.2.8.4.1).
pub(super) fn signature_materials(
    method: Option<SignatureAlgorithm>,
    result: &VerifyResult,
    signer: EffectiveKey<'_>,
    admitted: &[Hash],
    memory: &Memory,
) -> Result<SignatureMaterials, Error> {
    let suite = method.and_then(suite_of);
    let family = suite.map_or(Family::Other, |suite| suite.family);
    let mut materials = memory.vector();
    materials.try_push(Material {
        hash: suite.and_then(|suite| suite.hash),
        scheme: Some(Scheme {
            family,
            ..scheme_of(signer, family, memory)?
        }),
    })?;
    if let Some(mask) = suite.and_then(|suite| suite.mask) {
        materials.try_push(Material {
            hash: Some(mask),
            scheme: None,
        })?;
    }
    let of_value = materials.len();
    for reference in signed_objects(result) {
        materials.try_push(Material {
            hash: Some(reference_hash(reference.digest_algorithm, admitted)),
            scheme: None,
        })?;
    }
    Ok(SignatureMaterials {
        all: materials.into_owned(),
        of_value,
    })
}

/// What verification found about each signed data object (EN 319 102-1 V1.4.1
/// §5.2.7.4 steps 1 and 2).
pub(super) fn reference_state(status: &DsigStatus, uri: &str) -> Reference {
    match status {
        DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch { .. }) => Reference::Mismatch,
        DsigStatus::Invalid(
            FailureReason::ReferenceUnavailable { .. }
            | FailureReason::ReferenceProcessingFailure { .. },
        ) => Reference::Missing,
        // The value failed first, so nothing was dereferenced (XML Signature
        // Best Practices 1). A same-document object is present either way; an
        // external one was never obtained.
        DsigStatus::NotProcessed if !uri.is_empty() && !uri.starts_with('#') => Reference::Missing,
        _ => Reference::Intact,
    }
}

/// What verification found about the value of a signature whose signing
/// certificate is known.
pub(super) fn value_state(status: &DsigStatus) -> Value {
    match status {
        // The certificate is there, and the resolver made no key of it.
        DsigStatus::Invalid(FailureReason::KeyNotFound) => Value::Unsupported,
        DsigStatus::Invalid(FailureReason::SignatureMismatch) => Value::Mismatch,
        _ => Value::Verified,
    }
}

/// The finding of a token whose own checks failed (EN 319 102-1 V1.4.1 §5.4,
/// building on §5.2.7). A token without an available signer has none.
pub(super) fn token_finding(integrity: TokenIntegrity) -> Option<SubIndication> {
    match integrity {
        TokenIntegrity::ImprintMismatch | TokenIntegrity::ContentMismatch => {
            Some(SubIndication::HashFailure)
        }
        TokenIntegrity::SignatureInvalid => Some(SubIndication::SigCryptoFailure),
        TokenIntegrity::Rejected => Some(SubIndication::FormatFailure),
        TokenIntegrity::Intact | TokenIntegrity::MissingSigner => None,
    }
}
