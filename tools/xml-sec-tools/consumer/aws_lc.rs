//! A provider of the CMS contract over AWS-LC, as an application would write
//! it. It verifies digests it finished itself: ECDSA and RSA PKCS #1 v1.5.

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
use structured_pkix::path::EffectiveKey;

/// What one public-key operation costs in units of work.
const VERIFICATION: u64 = 100_000;

/// AWS-LC, counting the signatures it computed.
#[derive(Debug, Default)]
pub struct AwsLc {
    verified: Cell<usize>,
}

impl AwsLc {
    /// How many signatures this provider computed.
    pub fn verified(&self) -> usize {
        self.verified.get()
    }
}

/// Why this provider stopped.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error("resource refusal: {0}")]
    Resource(#[source] MemoryError),
    #[error("the signature algorithm does not read: {0}")]
    Algorithm(#[source] structured_pkix::Error),
    #[error("the signature is not in one piece")]
    Pieces,
    #[error("raw input is not selected by this provider")]
    Raw,
}

impl From<MemoryError> for Fault {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

/// The digest as AWS-LC names it, for an algorithm `identity` admitted.
fn native(algorithm: Algorithm) -> Option<&'static native::Algorithm> {
    match algorithm {
        Algorithm::Sha256 => Some(&native::SHA256),
        Algorithm::Sha384 => Some(&native::SHA384),
        Algorithm::Sha512 => Some(&native::SHA512),
        _ => None,
    }
}

impl<'a> Digest<'a> for AwsLc {
    type Identity = &'static native::Algorithm;
    type State = native::Context;
    type Output = native::Digest;
    type Error = Fault;

    fn width(&self, identity: &Self::Identity) -> Option<usize> {
        Some(identity.output_len())
    }

    fn compare<W: Work>(
        &self,
        left: &Self::Identity,
        right: &Self::Identity,
        work: &W,
    ) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        // The output length tells the three SHA-2 digests apart.
        Ok(left.output_len().cmp(&right.output_len()))
    }

    fn start<W: Work>(
        &'a self,
        identity: &Self::Identity,
        work: &W,
    ) -> Result<Resolution<Self::State>, Fault> {
        work.charge_work(1)?;
        Ok(Resolution::Supported(native::Context::new(identity)))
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
        native(algorithm)
    }
}

impl<'a> SignatureProvider<'a> for AwsLc {
    type SignatureIdentity = &'static dyn VerificationAlgorithm;
    type RawState = ();

    fn resolve_signature(
        &'a self,
        identifier: AlgorithmIdentifier<'a>,
        digest: &Self::Identity,
        _: EffectiveKey<'a>,
        _: Encoding,
        parent: &Reader<'a>,
    ) -> Result<Resolution<SignatureMode<Self::SignatureIdentity>>, Fault> {
        let named = with_algorithm(identifier, &parent.execution(), |algorithm| {
            let (hash, method): (_, &'static dyn VerificationAlgorithm) = match algorithm? {
                Signature::Ecdsa(hash @ Algorithm::Sha256) => (hash, &ECDSA_P256_SHA256_ASN1),
                Signature::Ecdsa(hash @ Algorithm::Sha384) => (hash, &ECDSA_P384_SHA384_ASN1),
                Signature::Ecdsa(hash @ Algorithm::Sha512) => (hash, &ECDSA_P521_SHA512_ASN1),
                Signature::RsaPkcs1v15(hash @ Algorithm::Sha256) => {
                    (hash, &RSA_PKCS1_2048_8192_SHA256)
                }
                Signature::RsaPkcs1v15(hash @ Algorithm::Sha384) => {
                    (hash, &RSA_PKCS1_2048_8192_SHA384)
                }
                Signature::RsaPkcs1v15(hash @ Algorithm::Sha512) => {
                    (hash, &RSA_PKCS1_2048_8192_SHA512)
                }
                _ => return None,
            };
            Some((native(hash)?, method))
        })
        .map_err(Fault::Algorithm)?;
        Ok(match named {
            None => Resolution::Unsupported,
            // The digest of the message has to be the one the signature names.
            Some((hash, _)) if hash.output_len() != digest.output_len() => Resolution::Malformed,
            Some((_, method)) => Resolution::Supported(SignatureMode::Prehashed(method)),
        })
    }

    fn compare_signature<W: Work>(
        &self,
        left: &Self::SignatureIdentity,
        right: &Self::SignatureIdentity,
        work: &W,
    ) -> Result<Ordering, Fault> {
        work.charge_work(1)?;
        let address = |method: &Self::SignatureIdentity| core::ptr::from_ref(*method).addr();
        Ok(address(left).cmp(&address(right)))
    }

    fn start_raw<W: Work>(
        &'a self,
        _: &Self::SignatureIdentity,
        _: EffectiveKey<'a>,
        _: &'a Octets<'a>,
        _: &W,
    ) -> Result<(), Fault> {
        Err(Fault::Raw)
    }

    fn update_raw<W: Work>(&self, (): &mut (), _: &[u8], _: &W) -> Result<(), Fault> {
        Err(Fault::Raw)
    }

    fn finish_raw<W: Work>(&self, (): (), _: &W) -> Result<SignatureAnswer, Fault> {
        Err(Fault::Raw)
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
        let signature = signature.as_one().ok_or(Fault::Pieces)?;
        self.verified.set(self.verified.get() + 1);
        // The digest was finished by this provider and keeps its algorithm.
        let Ok(digest) = native::Digest::import_less_safe(digest.as_bytes(), digest.identity())
        else {
            return Ok(SignatureAnswer::Invalid);
        };
        let key = UnparsedPublicKey::new(*method, key.key().as_bytes());
        Ok(match key.verify_digest(&digest, signature) {
            Ok(()) => SignatureAnswer::Valid,
            Err(_) => SignatureAnswer::Invalid,
        })
    }
}
