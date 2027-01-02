//! A provider of the CMS contract over AWS-LC, as an application would write
//! it: ECDSA and RSA PKCS #1 v1.5. It takes either a digest it finished itself
//! or the signed bytes, which it digests as they come.

use core::cell::Cell;
use core::cmp::Ordering;

use aws_lc_rs::digest as native;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P521_SHA512_ASN1,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use structured_asn1::digest::{Digest, Resolution};
use structured_asn1::memory::{MemoryError, Work};
use structured_asn1::{Encoding, Reader};
use structured_cms::Octets;
use structured_cms::provider::{Prehash, SignatureAnswer, SignatureMode, SignatureProvider};
use structured_pkix::algorithm::AlgorithmIdentifier;
use structured_pkix::algorithm::digest::{Algorithm, AsnDigest};
use structured_pkix::algorithm::signature::{Algorithm as Signature, with_algorithm};
use structured_pkix::key::ec;
use structured_pkix::oid;
use structured_pkix::path::EffectiveKey;

/// What one public-key operation costs in units of work.
const VERIFICATION: u64 = 100_000;

/// AWS-LC, counting the signatures it computed.
#[derive(Debug, Default)]
pub struct AwsLc {
    raw: bool,
    verified: Cell<usize>,
}

impl AwsLc {
    /// A provider that asks for the signed bytes instead of their digest.
    pub fn over_raw_input() -> Self {
        Self {
            raw: true,
            ..Self::default()
        }
    }

    /// How many signatures this provider computed.
    pub fn verified(&self) -> usize {
        self.verified.get()
    }

    fn verify(
        &self,
        method: &'static dyn VerificationAlgorithm,
        key: EffectiveKey<'_>,
        signature: &Octets<'_>,
        digest: &native::Digest,
    ) -> Result<SignatureAnswer, Fault> {
        let signature = signature.as_one().ok_or(Fault::Pieces)?;
        self.verified.set(self.verified.get() + 1);
        let key = UnparsedPublicKey::new(method, key.key().as_bytes());
        Ok(match key.verify_digest(digest, signature) {
            Ok(()) => SignatureAnswer::Valid,
            Err(_) => SignatureAnswer::Invalid,
        })
    }
}

/// A signature whose signed bytes are still coming.
pub struct Pending<'a> {
    method: Method,
    key: EffectiveKey<'a>,
    signature: &'a Octets<'a>,
    state: native::Context,
}

/// The digest a signature algorithm names, and how AWS-LC verifies it.
#[derive(Clone, Copy)]
pub struct Method {
    hash: &'static native::Algorithm,
    verification: &'static dyn VerificationAlgorithm,
}

/// Why this provider stopped.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error("resource refusal: {0}")]
    Resource(#[source] MemoryError),
    #[error("the signature algorithm does not read: {0}")]
    Algorithm(#[source] structured_pkix::Error),
    #[error("the key does not read: {0}")]
    Key(#[source] structured_pkix::Error),
    #[error("the signature is not in one piece")]
    Pieces,
}

impl From<MemoryError> for Fault {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// The digest as AWS-LC names it, or `None` for one this provider does not
/// offer.
fn native(algorithm: Algorithm) -> Option<&'static native::Algorithm> {
    match algorithm {
        Algorithm::Sha256 => Some(&native::SHA256),
        Algorithm::Sha384 => Some(&native::SHA384),
        Algorithm::Sha512 => Some(&native::SHA512),
        _ => None,
    }
}

/// The keys this provider takes.
#[derive(Clone, Copy)]
enum Kind {
    Rsa,
    P256,
    P384,
    P521,
}

/// What `key` is, or `None` for one this provider does not take.
fn kind<W: Work>(key: EffectiveKey<'_>, work: &W) -> Result<Option<Kind>, Fault> {
    let name = key.key().algorithm().algorithm().as_bytes();
    work.charge_work(name.len() as u64)?;
    if name == oid::RSA_ENCRYPTION.as_bytes() {
        return Ok(Some(Kind::Rsa));
    }
    if name != oid::EC_PUBLIC_KEY.as_bytes() {
        return Ok(None);
    }
    let key = ec::read(key, work).map_err(Fault::Key)?;
    let ec::Curve::Named(curve) = key.curve() else {
        return Ok(None);
    };
    // RFC 5480 §2.1.1.1: secp256r1, secp384r1 and secp521r1.
    // https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1
    Ok(match curve.as_bytes() {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7] => Some(Kind::P256),
        [0x2b, 0x81, 4, 0, 34] => Some(Kind::P384),
        [0x2b, 0x81, 4, 0, 35] => Some(Kind::P521),
        _ => None,
    })
}

/// The digest of `algorithm` and how AWS-LC verifies it with a key of `kind`.
/// One digest for each curve; AWS-LC has more pairs than these.
fn implemented(
    algorithm: Signature<'_, '_>,
    kind: Option<Kind>,
) -> Option<(Algorithm, &'static dyn VerificationAlgorithm)> {
    Some(match (algorithm, kind?) {
        (Signature::Ecdsa(hash @ Algorithm::Sha256), Kind::P256) => (hash, &ECDSA_P256_SHA256_ASN1),
        (Signature::Ecdsa(hash @ Algorithm::Sha384), Kind::P384) => (hash, &ECDSA_P384_SHA384_ASN1),
        (Signature::Ecdsa(hash @ Algorithm::Sha512), Kind::P521) => (hash, &ECDSA_P521_SHA512_ASN1),
        (Signature::RsaPkcs1v15(hash @ Algorithm::Sha256), Kind::Rsa) => {
            (hash, &RSA_PKCS1_2048_8192_SHA256)
        }
        (Signature::RsaPkcs1v15(hash @ Algorithm::Sha384), Kind::Rsa) => {
            (hash, &RSA_PKCS1_2048_8192_SHA384)
        }
        (Signature::RsaPkcs1v15(hash @ Algorithm::Sha512), Kind::Rsa) => {
            (hash, &RSA_PKCS1_2048_8192_SHA512)
        }
        _ => return None,
    })
}

impl<'a> Digest<'a> for AwsLc {
    type Identity = Algorithm;
    type State = native::Context;
    type Output = native::Digest;
    type Error = Fault;

    fn width(&self, identity: &Self::Identity) -> Option<usize> {
        Some(identity.width())
    }

    fn compare<W: Work>(
        &self,
        left: &Self::Identity,
        right: &Self::Identity,
        work: &W,
    ) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        Ok(left.cmp(right))
    }

    fn start<W: Work>(
        &'a self,
        identity: &Self::Identity,
        work: &W,
    ) -> Result<Resolution<Self::State>, Fault> {
        work.charge_work(1)?;
        Ok(
            native(*identity).map_or(Resolution::Unsupported, |algorithm| {
                Resolution::Supported(native::Context::new(algorithm))
            }),
        )
    }

    fn update<W: Work>(
        &self,
        state: &mut Self::State,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), Fault> {
        work.charge_work(bytes.len() as u64)?;
        state.update(bytes);
        Ok(())
    }

    fn finish<W: Work>(&self, state: Self::State, work: &W) -> Result<Self::Output, Fault> {
        work.charge_work(1)?;
        Ok(state.finish())
    }

    fn matches<W: Work>(
        &self,
        _: &Self::Identity,
        output: &Self::Output,
        expected: &[u8],
        work: &W,
    ) -> Result<bool, Fault> {
        work.charge_work(expected.len() as u64)?;
        Ok(output.as_ref() == expected)
    }
}

impl AsnDigest<'_> for AwsLc {
    fn identity(&self, algorithm: Algorithm) -> Option<Self::Identity> {
        native(algorithm).map(|_| algorithm)
    }
}

impl<'a> SignatureProvider<'a> for AwsLc {
    type SignatureIdentity = Method;
    type RawState = Pending<'a>;

    fn resolve_signature(
        &'a self,
        identifier: AlgorithmIdentifier<'a>,
        digest: &Self::Identity,
        key: EffectiveKey<'a>,
        _: Encoding,
        parent: &Reader<'a>,
    ) -> Result<Resolution<SignatureMode<Self::SignatureIdentity>>, Fault> {
        let work = parent.execution();
        let kind = kind(key, &work)?;
        // RFC 3370 §3.2: rsaEncryption, with a NULL parameter, signs the
        // digest the message names.
        let named = if identifier.algorithm() == oid::RSA_ENCRYPTION {
            if !identifier.has_null_parameter() {
                return Ok(Resolution::Malformed);
            }
            implemented(Signature::RsaPkcs1v15(*digest), kind)
        } else {
            with_algorithm(identifier, &work, |algorithm| implemented(algorithm?, kind))
                .map_err(Fault::Algorithm)?
        };
        let Some((named, verification)) = named else {
            return Ok(Resolution::Unsupported);
        };
        // The digest of the message has to be the one the signature names.
        if named != *digest {
            return Ok(Resolution::Malformed);
        }
        let Some(hash) = native(named) else {
            return Ok(Resolution::Unsupported);
        };
        let method = Method { hash, verification };
        Ok(Resolution::Supported(if self.raw {
            SignatureMode::Raw(method)
        } else {
            SignatureMode::Prehashed(method)
        }))
    }

    fn compare_signature<W: Work>(
        &self,
        left: &Self::SignatureIdentity,
        right: &Self::SignatureIdentity,
        work: &W,
    ) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        let address = |method: &Method| core::ptr::from_ref(method.verification).addr();
        Ok(address(left).cmp(&address(right)))
    }

    fn start_raw<W: Work>(
        &'a self,
        method: &Method,
        key: EffectiveKey<'a>,
        signature: &'a Octets<'a>,
        work: &W,
    ) -> Result<Pending<'a>, Fault> {
        work.charge_work(1)?;
        Ok(Pending {
            method: *method,
            key,
            signature,
            state: native::Context::new(method.hash),
        })
    }

    fn update_raw<W: Work>(
        &self,
        pending: &mut Pending<'a>,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), Fault> {
        work.charge_work(bytes.len() as u64)?;
        pending.state.update(bytes);
        Ok(())
    }

    fn finish_raw<W: Work>(
        &self,
        pending: Pending<'a>,
        work: &W,
    ) -> Result<SignatureAnswer, Fault> {
        work.charge_work(VERIFICATION)?;
        let digest = pending.state.finish();
        let method = pending.method.verification;
        self.verify(method, pending.key, pending.signature, &digest)
    }

    fn verify_prehashed<W: Work>(
        &'a self,
        method: &Self::SignatureIdentity,
        key: EffectiveKey<'a>,
        signature: &Octets<'a>,
        digest: Prehash<'_, '_, Self, Self::Identity>,
        work: &W,
    ) -> Result<SignatureAnswer, Fault> {
        work.charge_work(VERIFICATION)?;
        // The digest was finished by this provider and keeps its algorithm.
        let imported = native(*digest.identity()).and_then(|algorithm| {
            native::Digest::import_less_safe(digest.as_bytes(), algorithm).ok()
        });
        let Some(digest) = imported else {
            return Ok(SignatureAnswer::Invalid);
        };
        self.verify(method.verification, key, signature, &digest)
    }
}
