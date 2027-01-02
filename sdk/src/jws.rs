//! JWS signatures checked by the provider an application selected for CMS.
//!
//! `structured-jades` reads JSON Web Signatures and asks a
//! [`Crypto`] implementation for every digest and signature. [`JwsProvider`]
//! is that implementation over any [`SignatureProvider`] of `structured-cms`,
//! so one provider, with its policy and its rules for keys, answers for both
//! formats. It translates and decides nothing else:
//!
//! - a JOSE algorithm name becomes the `AlgorithmIdentifier` and the digest it
//!   stands for, and a digest name of the three `JAdES` registries an identity
//!   of the provider;
//! - the signer's key must be the one the name calls for;
//! - a fixed-width ECDSA signature becomes the DER value CMS carries;
//! - the signing input passes through unchanged, as raw octets or into a
//!   digest the same provider finishes, whichever the provider selects.
//!
//! The provider answers whether an algorithm is permitted and available before
//! any signed octet is read. No other provider is tried.
//!
//! | `alg` | Signature | Key |
//! | --- | --- | --- |
//! | `RS256`, `RS384`, `RS512` | RSASSA-PKCS1-v1_5 | `rsaEncryption` |
//! | `PS256`, `PS384`, `PS512` | RSASSA-PSS, salt as long as the digest | `rsaEncryption`, or `id-RSASSA-PSS` whose restrictions admit it |
//! | `ES256`, `ES384`, `ES512` | ECDSA | P-256, P-384, P-521 |
//! | `Ed25519`, `EdDSA` | Ed25519 | Ed25519 |
//!
//! Ed448 is not available: CMS identifies it together with a SHAKE256 digest,
//! for which the shared digest contract has no identity.
//!
//! # Examples
//!
//! The provider and the policy of `xml-sec`, which check its XML and CMS
//! signatures too:
//!
//! ```
//! use structured_signature::jws::JwsProvider;
//! use xml_sec::policy::VerificationPolicy;
//! use xml_sec::provider::RustCryptoProvider;
//! use xml_sec::xmldsig::cms::CmsProvider;
//!
//! let policy = VerificationPolicy::default();
//! let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
//! // signature.verify(None, &detached, &crypto)?
//! # let _ = crypto;
//! ```

use core::cmp::Ordering;

use structured_asn1::digest::{Digest, Resolution};
use structured_asn1::length::DerLength;
use structured_asn1::memory::{MemoryError, OwnedVec, Work};
use structured_asn1::{Element, Encoding, Parser, Reader};
use structured_cms::Octets;
use structured_cms::digest::{DigestError, SingleDigest};
use structured_cms::provider::{SignatureAnswer, SignatureMode, SignatureProvider};
use structured_cms::stream::{Sink, StreamError};
use structured_jades::{Crypto, DigestRegistry, Input, InputError};
use structured_pkix::algorithm::digest::{Algorithm, supported};
use structured_pkix::algorithm::{self, AlgorithmIdentifier, pss};
use structured_pkix::key::ec;
use structured_pkix::path::EffectiveKey;
use structured_pkix::{Certificate, ErrorCode, oid};

#[cfg(test)]
mod tests;

const ALGORITHM: &str = "alg";
const CERTIFICATE: &str = "certificate";
const SIGNATURE: &str = "signature";

/// The JWS side of the CMS provider `P`.
///
/// A provider that verifies finalized digests has to be a value of nonzero
/// size, as `structured-cms` requires; wrap one that has no state in its
/// `ProviderSession`.
#[derive(Debug, Clone)]
pub struct JwsProvider<P> {
    provider: P,
}

impl<P> JwsProvider<P> {
    /// Checks JWS signatures with `provider`.
    #[must_use]
    pub const fn new(provider: P) -> Self {
        Self { provider }
    }

    /// The selected provider, to check CMS signatures with the same instance.
    #[must_use]
    pub const fn provider(&self) -> &P {
        &self.provider
    }
}

/// Why a check did not complete. A signature that does not verify is an
/// answer, not an error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JwsProviderError<E> {
    /// The selected provider refused or failed: a policy, a resource or the
    /// cryptographic backend, with its own error.
    #[error(transparent)]
    Provider(E),
    /// The algorithm name is unknown, or the provider does not implement it.
    #[error("the provider does not implement the JWS algorithm")]
    Unsupported,
    /// The signer's key is not of the kind, or not on the curve, the algorithm
    /// name calls for.
    #[error("the signer's key does not fit the JWS algorithm")]
    KeyMismatch,
    /// The signer's certificate or its key does not read, or reading it used
    /// up the account, which the error tells apart.
    #[error("the signer's certificate does not read: {0}")]
    Certificate(#[source] structured_pkix::Error),
    /// Processing around the provider stopped: the account is used up, or the
    /// provider breaks the contract of `structured-cms`.
    #[error("the signature was not processed: {0:?}")]
    Processing(DigestError<E>),
}

type Checked<T, E> = Result<T, InputError<JwsProviderError<E>>>;

const fn stop<E>(error: JwsProviderError<E>) -> InputError<JwsProviderError<E>> {
    InputError::Sink(error)
}

fn unread<E>(error: structured_pkix::Error) -> InputError<JwsProviderError<E>> {
    stop(JwsProviderError::Certificate(error))
}

fn failed<E>(error: E) -> InputError<JwsProviderError<E>> {
    stop(JwsProviderError::Provider(error))
}

/// The key an algorithm name calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Rsa,
    RsaPss,
    /// The OID of a named curve and the octets of one coordinate.
    Curve(&'static [u8], usize),
    Ed25519,
    /// Ed25519 or Ed448, as the key says. Only the first is available.
    Edwards,
}

/// What an algorithm name stands for in CMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scheme {
    /// The DER `AlgorithmIdentifier` of the signature.
    identifier: &'static [u8],
    digest: Algorithm,
    key: Key,
}

/// `sha256WithRSAEncryption` and its siblings, with the NULL of RFC 4055 §5.
/// <https://www.rfc-editor.org/rfc/rfc4055#section-5>
const fn rsa(arc: u8) -> [u8; 15] {
    [
        0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, arc, 5, 0,
    ]
}

/// `ecdsa-with-SHA256` and its siblings, without parameters (RFC 5758 §3.2).
/// <https://www.rfc-editor.org/rfc/rfc5758#section-3.2>
const fn ecdsa(arc: u8) -> [u8; 12] {
    [0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, arc]
}

/// `id-RSASSA-PSS` with the SHA-2 digest of NIST arc `hash` for the message
/// and for MGF1, and `salt` octets of salt: RFC 7518 §3.5 fixes all three.
/// <https://www.rfc-editor.org/rfc/rfc7518#section-3.5>
const fn rsa_pss(hash: u8, salt: u8) -> [u8; 67] {
    [
        0x30, 65, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10, 0x30, 52, //
        0xa0, 15, 0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, hash, 5, 0, //
        0xa1, 28, 0x30, 26, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8, //
        0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, hash, 5, 0, //
        0xa2, 3, 2, 1, salt,
    ]
}

const RS256: [u8; 15] = rsa(11);
const RS384: [u8; 15] = rsa(12);
const RS512: [u8; 15] = rsa(13);
const PS256: [u8; 67] = rsa_pss(1, 32);
const PS384: [u8; 67] = rsa_pss(2, 48);
const PS512: [u8; 67] = rsa_pss(3, 64);
const ES256: [u8; 12] = ecdsa(2);
const ES384: [u8; 12] = ecdsa(3);
const ES512: [u8; 12] = ecdsa(4);
const ED25519: [u8; 7] = [0x30, 5, 6, 3, 0x2b, 0x65, 112];

// RFC 5480 §2.1.1.1: secp256r1, secp384r1 and secp521r1.
// https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1
const P256: Key = Key::Curve(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7], 32);
const P384: Key = Key::Curve(&[0x2b, 0x81, 4, 0, 34], 48);
const P521: Key = Key::Curve(&[0x2b, 0x81, 4, 0, 35], 66);

impl Scheme {
    /// The scheme of a registered `alg` value, which is case-sensitive
    /// (RFC 7515 §4.1.1).
    /// <https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1>
    fn named(name: &str) -> Option<Self> {
        let (identifier, digest, key): (&'static [u8], _, _) = match name {
            "RS256" => (&RS256, Algorithm::Sha256, Key::Rsa),
            "RS384" => (&RS384, Algorithm::Sha384, Key::Rsa),
            "RS512" => (&RS512, Algorithm::Sha512, Key::Rsa),
            "PS256" => (&PS256, Algorithm::Sha256, Key::RsaPss),
            "PS384" => (&PS384, Algorithm::Sha384, Key::RsaPss),
            "PS512" => (&PS512, Algorithm::Sha512, Key::RsaPss),
            "ES256" => (&ES256, Algorithm::Sha256, P256),
            "ES384" => (&ES384, Algorithm::Sha384, P384),
            "ES512" => (&ES512, Algorithm::Sha512, P521),
            // RFC 9864 §2.2 names the curve; RFC 8037 §3.1 leaves it to the
            // key. CMS pairs Ed25519 with SHA-512 (RFC 8419 §3.1).
            // https://www.rfc-editor.org/rfc/rfc9864#section-2.2
            "Ed25519" => (&ED25519, Algorithm::Sha512, Key::Ed25519),
            "EdDSA" => (&ED25519, Algorithm::Sha512, Key::Edwards),
            _ => return None,
        };
        Some(Self {
            identifier,
            digest,
            key,
        })
    }

    /// Requires the key of this scheme. `identifier` is the scheme's own.
    fn require_key<W: Work, E>(
        self,
        key: EffectiveKey<'_>,
        identifier: AlgorithmIdentifier<'_>,
        work: &W,
    ) -> Checked<(), E> {
        let written = key.key().algorithm();
        let name = written.algorithm().as_bytes();
        work.charge_work(name.len() as u64)
            .map_err(InputError::Resource)?;
        let fits = match self.key {
            Key::Rsa => name == oid::RSA_ENCRYPTION.as_bytes(),
            Key::RsaPss => pss_key_fits(written, identifier, work).map_err(unread)?,
            // RFC 7518 §3.4 fixes the curve of each name.
            // https://www.rfc-editor.org/rfc/rfc7518#section-3.4
            Key::Curve(curve, _) => {
                name == oid::EC_PUBLIC_KEY.as_bytes()
                    && matches!(
                        ec::read(key, work).map_err(unread)?.curve(),
                        ec::Curve::Named(named) if named.as_bytes() == curve
                    )
            }
            Key::Edwards if name == oid::ED448.as_bytes() => {
                return Err(stop(JwsProviderError::Unsupported));
            }
            Key::Ed25519 | Key::Edwards => name == oid::ED25519.as_bytes(),
        };
        if fits {
            Ok(())
        } else {
            Err(stop(JwsProviderError::KeyMismatch))
        }
    }

    /// `signature` as the OCTET STRING a CMS signer carries, or `None` when it
    /// has not the form of this scheme and so cannot be valid.
    fn wire_signature<W: Work>(
        self,
        signature: &[u8],
        work: &W,
    ) -> Result<Option<OwnedVec<u8, W>>, MemoryError> {
        work.charge_work(signature.len() as u64)?;
        let Key::Curve(_, width) = self.key else {
            return octet_string(&[signature], work).map(Some);
        };
        // RFC 7518 §3.4: R and S, each as wide as the curve's order; a
        // signature of another length is not valid.
        // https://www.rfc-editor.org/rfc/rfc7518#section-3.4
        if signature.len() != 2 * width {
            return Ok(None);
        }
        // RFC 3279 §2.2.3: Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }.
        // https://www.rfc-editor.org/rfc/rfc3279#section-2.2.3
        let (r, s) = signature.split_at(width);
        let (r, s) = (Integer::new(r), Integer::new(s));
        let length = DerLength::new((r.len() + s.len()) as u64);
        octet_string(
            &[
                &[0x30],
                length.as_bytes(),
                r.header(),
                r.value,
                s.header(),
                s.value,
            ],
            work,
        )
        .map(Some)
    }
}

/// Whether the key's own restrictions admit the PSS parameters of
/// `signature` (RFC 4055 §3.3).
fn pss_key_fits<W: Work>(
    key: AlgorithmIdentifier<'_>,
    signature: AlgorithmIdentifier<'_>,
    work: &W,
) -> structured_pkix::Result<bool> {
    let Some(parameters) = pss::read(signature, work)? else {
        return Ok(false);
    };
    let Resolution::Supported(profile) = parameters.profile(work)? else {
        return Ok(false);
    };
    Ok(pss::profile::key_allows(key, &profile, work)? == Resolution::Supported(true))
}

/// A coordinate as a DER INTEGER (X.690 §8.3): no more leading zeros than the
/// sign needs.
struct Integer<'s> {
    /// The tag, the length and, where the top bit is set, a zero octet.
    header: [u8; 3],
    padded: bool,
    value: &'s [u8],
}

impl<'s> Integer<'s> {
    /// Of a coordinate, which is at least one and at most 66 octets long.
    fn new(coordinate: &'s [u8]) -> Self {
        let zeros = coordinate.iter().take_while(|octet| **octet == 0).count();
        let value = &coordinate[zeros.min(coordinate.len() - 1)..];
        let padded = value[0] >= 0x80;
        let length = DerLength::new(value.len() as u64 + u64::from(padded));
        Self {
            header: [2, length.as_bytes()[0], 0],
            padded,
            value,
        }
    }

    fn header(&self) -> &[u8] {
        &self.header[..2 + usize::from(self.padded)]
    }

    fn len(&self) -> usize {
        self.header().len() + self.value.len()
    }
}

/// The DER OCTET STRING over `parts`.
fn octet_string<W: Work>(parts: &[&[u8]], work: &W) -> Result<OwnedVec<u8, W>, MemoryError> {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let encoded = DerLength::new(length as u64);
    let mut output = work.vector();
    output.try_reserve_exact(1 + encoded.as_bytes().len() + length)?;
    output.try_extend_from_slice(&[4])?;
    output.try_extend_from_slice(encoded.as_bytes())?;
    for part in parts {
        output.try_extend_from_slice(part)?;
    }
    Ok(output)
}

/// The reader of `bytes` and the one element they hold.
fn only_element<'s, W: Work + 's>(
    parser: &'s Parser,
    bytes: &'s [u8],
    field: &'static str,
    work: &W,
) -> structured_pkix::Result<(Reader<'s>, Element<'s>)> {
    let located = |error: structured_asn1::Error| {
        structured_pkix::Error::new(ErrorCode::Encoding(error.code()), field, error.offset())
    };
    let refused = |code, at| Err(structured_pkix::Error::new(code, field, at));
    let mut reader = work
        .read_source(parser, bytes, 0, Encoding::Der, 0)
        .map_err(located)?;
    let Some(element) = reader.next_element().map_err(located)? else {
        return refused(ErrorCode::MissingField, 0);
    };
    if !reader.is_empty() {
        return refused(ErrorCode::TrailingData, reader.offset());
    }
    Ok((reader, element))
}

/// Feeds the signing input to a raw verification of the provider.
struct Raw<'r, 's, P: SignatureProvider<'s>> {
    provider: &'r P,
    state: &'r mut P::RawState,
}

impl<'s, P: SignatureProvider<'s>> Sink for Raw<'_, 's, P> {
    type Error = P::Error;

    fn write<W: Work>(&mut self, bytes: &[u8], work: &W) -> Result<(), P::Error> {
        self.provider.update_raw(self.state, bytes, work)
    }
}

/// Verifies `input` in the mode the provider selected.
fn answer<'s, P: SignatureProvider<'s>, W: Work>(
    provider: &'s P,
    mode: SignatureMode<P::SignatureIdentity>,
    digest: P::Identity,
    key: EffectiveKey<'s>,
    signature: &'s Octets<'s>,
    input: &Input<'_>,
    work: &W,
) -> Checked<SignatureAnswer, P::Error> {
    match mode {
        SignatureMode::Raw(identity) => {
            let mut state = provider
                .start_raw(&identity, key, signature, work)
                .map_err(failed)?;
            input
                .write(
                    &mut Raw {
                        provider,
                        state: &mut state,
                    },
                    work,
                )
                .map_err(|error| match error {
                    InputError::Resource(cause) => InputError::Resource(cause),
                    InputError::Sink(cause) => failed(cause),
                })?;
            provider.finish_raw(state, work).map_err(failed)
        }
        SignatureMode::Prehashed(identity) => {
            let undigested = |error| match error {
                DigestError::Callback(cause) => failed(cause),
                other => stop(JwsProviderError::Processing(other)),
            };
            let pass = SingleDigest::prepare(provider, digest, work, SIGNATURE, 0);
            let mut source = input;
            let finished = pass
                .map_err(undigested)?
                .run(&mut source, work)
                .map_err(|error| match error {
                    StreamError::Callback(cause) => undigested(cause),
                    StreamError::Processing(cause) => undigested(DigestError::Processing(cause)),
                    StreamError::Source(InputError::Resource(cause)) => InputError::Resource(cause),
                    StreamError::Source(InputError::Sink(_)) => {
                        unreachable!("the driver returns the cause of a refused chunk")
                    }
                })?;
            provider
                .verify_prehashed(&identity, key, signature, finished.prehash(), work)
                .map_err(failed)
        }
    }
}

impl<'a, P: Digest<'a>> Digest<'a> for JwsProvider<P> {
    type Identity = P::Identity;
    type State = P::State;
    type Output = P::Output;
    type Error = JwsProviderError<P::Error>;

    fn width(&self, identity: &Self::Identity) -> Option<usize> {
        self.provider.width(identity)
    }

    fn compare<W: Work>(
        &self,
        left: &Self::Identity,
        right: &Self::Identity,
        work: &W,
    ) -> Result<Ordering, Self::Error> {
        self.provider
            .compare(left, right, work)
            .map_err(JwsProviderError::Provider)
    }

    fn start<W: Work>(
        &'a self,
        identity: &Self::Identity,
        work: &W,
    ) -> Result<Resolution<Self::State>, Self::Error> {
        self.provider
            .start(identity, work)
            .map_err(JwsProviderError::Provider)
    }

    fn update<W: Work>(
        &self,
        state: &mut Self::State,
        bytes: &[u8],
        work: &W,
    ) -> Result<(), Self::Error> {
        self.provider
            .update(state, bytes, work)
            .map_err(JwsProviderError::Provider)
    }

    fn finish<W: Work>(&self, state: Self::State, work: &W) -> Result<Self::Output, Self::Error> {
        self.provider
            .finish(state, work)
            .map_err(JwsProviderError::Provider)
    }

    fn matches<W: Work>(
        &self,
        identity: &Self::Identity,
        output: &Self::Output,
        expected: &[u8],
        work: &W,
    ) -> Result<bool, Self::Error> {
        self.provider
            .matches(identity, output, expected, work)
            .map_err(JwsProviderError::Provider)
    }
}

/// The digest `name` stands for in `registry`. A truncated digest is another
/// algorithm, not the whole one.
fn named_digest(registry: DigestRegistry, name: &str) -> Option<Algorithm> {
    Some(match registry {
        DigestRegistry::Jose => match name {
            "S256" => Algorithm::Sha256,
            "S384" => Algorithm::Sha384,
            "S512" => Algorithm::Sha512,
            _ => return None,
        },
        // https://www.iana.org/assignments/named-information/named-information.xhtml
        DigestRegistry::NamedInformation => match name {
            "sha-256" => Algorithm::Sha256,
            "sha-384" => Algorithm::Sha384,
            "sha-512" => Algorithm::Sha512,
            "sha3-224" => Algorithm::Sha3_224,
            "sha3-256" => Algorithm::Sha3_256,
            "sha3-384" => Algorithm::Sha3_384,
            "sha3-512" => Algorithm::Sha3_512,
            _ => return None,
        },
        // RFC 3230 §4.1.1: these names are case-insensitive.
        // https://www.rfc-editor.org/rfc/rfc3230#section-4.1.1
        DigestRegistry::Http if name.eq_ignore_ascii_case("SHA-256") => Algorithm::Sha256,
        DigestRegistry::Http if name.eq_ignore_ascii_case("SHA-512") => Algorithm::Sha512,
        DigestRegistry::Http => return None,
    })
}

impl<'a, P, E> Crypto<'a> for JwsProvider<P>
where
    P: for<'s> SignatureProvider<'s, Error = E>,
{
    fn resolve_named<W: Work>(
        &'a self,
        registry: DigestRegistry,
        name: &str,
        _: &W,
    ) -> Result<Resolution<Self::Identity>, Self::Error> {
        // Constant work: a name of another length is not compared further.
        Ok(
            named_digest(registry, name).map_or(Resolution::Unsupported, |algorithm| {
                supported(&self.provider, algorithm)
            }),
        )
    }

    fn verify<W: Work>(
        &'a self,
        algorithm: &str,
        certificate: &[u8],
        signature: &[u8],
        input: &Input<'_>,
        work: &W,
    ) -> Checked<bool, E> {
        let unsupported = || stop(JwsProviderError::Unsupported);
        let provider = &self.provider;
        let scheme = Scheme::named(algorithm).ok_or_else(unsupported)?;
        let parser = Parser::der(work.memory().clone());
        // Everything the provider borrows outlives its identities and states.
        let wire = scheme
            .wire_signature(signature, work)
            .map_err(InputError::Resource)?;
        let response = match &wire {
            Some(wire) => {
                let (reader, element) =
                    only_element(&parser, wire, SIGNATURE, work).map_err(unread)?;
                Some(Octets::read(&reader, &element, SIGNATURE).map_err(|error| {
                    stop(JwsProviderError::Processing(DigestError::Processing(error)))
                })?)
            }
            None => None,
        };
        let (reader, element) =
            only_element(&parser, certificate, CERTIFICATE, work).map_err(unread)?;
        let certificate = Certificate::read_element(&reader, &element).map_err(unread)?;
        let key = EffectiveKey::standing(certificate.tbs().public_key());
        let (reader, element) =
            only_element(&parser, scheme.identifier, ALGORITHM, work).map_err(unread)?;
        let identifier = algorithm::read(&reader, &element, ALGORITHM).map_err(unread)?;
        scheme.require_key(key, identifier, work)?;

        let digest = provider.identity(scheme.digest).ok_or_else(unsupported)?;
        let mode = match provider
            .resolve_signature(identifier, &digest, key, Encoding::Der, &reader)
            .map_err(failed)?
        {
            Resolution::Supported(mode) => mode,
            // The identifier is this module's own: a provider that calls it
            // malformed does not take the combination.
            Resolution::Unsupported | Resolution::Malformed => return Err(unsupported()),
        };
        let Some(response) = &response else {
            return Ok(false);
        };
        answer(provider, mode, digest, key, response, input, work)
            .map(|answer| answer == SignatureAnswer::Valid)
    }
}
