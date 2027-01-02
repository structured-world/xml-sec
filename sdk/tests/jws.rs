//! JWS signatures checked by the provider selected for XML and CMS.
//!
//! OpenSSL made the signatures (`scripts/generate-jws-fixtures.sh`), xmlsec1
//! the XML one. Two providers check them: that of `xml-sec`, which takes raw
//! input, and one over AWS-LC, which also takes a digest it finished itself.
#![expect(clippy::expect_used, reason = "a fixture that fails is a test failure")]

use std::convert::Infallible;
use std::sync::Arc;

use structured_asn1::digest::Resolution;
use structured_asn1::limits::Limits;
use structured_asn1::{Encoding, Parser};
use structured_base64::{STANDARD, URL_SAFE_NO_PAD};
use structured_cms::provider::{SignatureAnswer, SignatureProvider};
use structured_cms::verify::{CheckError, ContentMode, DocumentBatch};
use structured_cms::{ErrorCode, SignedData, binding, oid, prepare};
use structured_jades::{
    Crypto, Detached, DigestRegistry, Document, Failure, Payload, Resolver, Verification,
};
use structured_pkix::algorithm::digest::Algorithm;
use structured_pkix::path::EffectiveKey;
use structured_signature::jws::{JwsProvider, JwsProviderError};
use structured_signature::{Memory, MemoryAccount, MemoryError, Work};
use xml_sec::policy::{CertificateSignatureAlgorithms, PolicyViolation, VerificationPolicy};
use xml_sec::provider::{RustCryptoProvider, X509SignatureAlgorithm};
use xml_sec::xmldsig::cms::{CmsProvider, CmsProviderError};
use xml_sec::xmldsig::{
    DigestAlgorithm, DsigError, DsigStatus, SignatureAlgorithm, VerificationKey, VerifyContext,
    X509ChainError,
};

#[path = "../../tools/xml-sec-tools/consumer/aws_lc.rs"]
mod aws_lc;

use aws_lc::{AwsLc, Fault};

macro_rules! jws {
    ($($name:literal),*) => {
        [$((
            $name,
            include_str!(concat!("fixtures/jws/", $name, ".input")),
            include_bytes!(concat!("fixtures/jws/", $name, ".sig")).as_slice(),
        )),*]
    };
}

/// The name, signing input and OpenSSL signature of each example.
const SIGNED: [(&str, &str, &[u8]); 11] = jws!(
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "Ed25519",
    "EdDSA"
);
const RESTRICTED: &[u8] = include_bytes!("fixtures/jws/PS256-restricted.sig");
const RESTRICTED_CERTIFICATE: &[u8] = include_bytes!("fixtures/jws/pss-cert.der");
const ED448_CERTIFICATE: &[u8] =
    include_bytes!("../../tests/fixtures/xmldsig/keys/eddsa/eddsa-ed448-cert.der");
const P256_CERTIFICATE: &[u8] =
    include_bytes!("../../tests/fixtures/xmldsig/keys/ec/ec-prime256v1-cert.der");
const P256_CMS: &[u8] = include_bytes!("fixtures/jws/p256-cms.der");
const P256_XML: &str = include_str!(
    "../../tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloped-sha256-ecdsa-sha256.xml"
);

/// None of these signatures refers to data elsewhere.
struct Nothing;

impl Resolver for Nothing {
    type Error = Infallible;

    fn object<W: Work>(&self, _: &str, _: &W) -> Result<Option<&[u8]>, Infallible> {
        Ok(None)
    }
}

fn account(memory: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(memory, work)))
}

fn ample() -> Memory {
    account(1 << 20, 1 << 24)
}

/// A policy that permits ECDSA with `digest` and no other signature.
fn only_ecdsa(digest: DigestAlgorithm) -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.key_trust.certificate_signature_algorithms = Some(
        CertificateSignatureAlgorithms::Allowlist([X509SignatureAlgorithm::Ecdsa(digest)].into()),
    );
    policy
}

fn signed(name: &str) -> (&'static str, &'static [u8]) {
    let (_, input, signature) = SIGNED
        .into_iter()
        .find(|(known, ..)| *known == name)
        .expect("an example");
    (input, signature)
}

/// The octets of one DER INTEGER at the start of `der`, and what follows.
fn integer(der: &[u8]) -> (&[u8], &[u8]) {
    let [2, length, rest @ ..] = der else {
        panic!("an INTEGER: {der:?}");
    };
    rest.split_at(usize::from(*length))
}

/// A signature of OpenSSL as JWS carries it: RFC 7518 §3.4 writes an ECDSA one
/// as two numbers of fixed width.
fn jose(name: &str, signature: &[u8]) -> Vec<u8> {
    let width = match name {
        "ES256" => 32,
        "ES384" => 48,
        "ES512" => 66,
        _ => return signature.to_vec(),
    };
    let ([0x30, 0x81, _, fields @ ..] | [0x30, _, fields @ ..]) = signature else {
        panic!("a SEQUENCE");
    };
    let (r, rest) = integer(fields);
    let (s, _) = integer(rest);
    let mut output = Vec::new();
    for number in [r, s] {
        let digits = number.strip_prefix(&[0]).unwrap_or(number);
        output.extend(vec![0; width - digits.len()]);
        output.extend(digits);
    }
    output
}

fn compact(input: &str, signature: &[u8]) -> String {
    let signature = URL_SAFE_NO_PAD.encode(signature).expect("short");
    format!("{input}.{signature}")
}

/// The compact JWS of an example, as it was signed.
fn example(name: &str) -> String {
    let (input, signature) = signed(name);
    compact(input, &jose(name, signature))
}

/// The certificate an example carries.
fn certificate(name: &str) -> Vec<u8> {
    let (header, _) = signed(name).0.split_once('.').expect("a header");
    let header = URL_SAFE_NO_PAD.decode(header.as_bytes()).expect("Base64");
    let header = String::from_utf8(header).expect("JSON");
    let (_, chain) = header.split_once("\"x5c\":[\"").expect("x5c");
    let (certificate, _) = chain.split_once('"').expect("one certificate");
    STANDARD.decode(certificate.as_bytes()).expect("Base64")
}

/// Checks the one signature of `text` with the key of `certificate`, or of
/// the certificate it carries.
fn check<P, E, W: Work>(
    text: &str,
    certificate: Option<&[u8]>,
    crypto: &JwsProvider<P>,
    work: &W,
) -> Result<Verification, Failure<JwsProviderError<E>, Infallible>>
where
    P: for<'s> SignatureProvider<'s, Error = E>,
{
    let document = Document::read(text, Payload::Attached, work)?;
    let detached = Detached {
        bytes: None,
        resolver: &Nothing,
        http: None,
    };
    let signature = document.signature(0).expect("one signature");
    signature.verify(certificate, &detached, crypto)
}

/// Whether the signature is valid, with an ample account that is empty again
/// after the check.
fn valid<P, E: core::fmt::Debug>(
    text: &str,
    certificate: Option<&[u8]>,
    crypto: &JwsProvider<P>,
) -> Result<bool, JwsProviderError<E>>
where
    P: for<'s> SignatureProvider<'s, Error = E>,
{
    let work = ample();
    let result = check(text, certificate, crypto, &work);
    assert_eq!(work.used(), 0, "the check keeps nothing");
    match result {
        Ok(verification) => {
            assert_eq!(verification.certificate_bound(), certificate.is_none());
            Ok(verification.signature_valid())
        }
        Err(Failure::Crypto(error)) => Err(error),
        Err(other) => panic!("{other:?}"),
    }
}

/// `text` with the payload of another example.
fn with_other_payload(text: &str) -> String {
    let [header, payload, signature] = text.split('.').collect::<Vec<_>>()[..] else {
        panic!("a compact JWS");
    };
    let other = ["RS256", "ES256"].map(|name| signed(name).0.split_once('.').expect("a dot").1);
    let other = other.into_iter().find(|other| *other != payload);
    format!("{header}.{}.{signature}", other.expect("another payload"))
}

#[test]
fn every_algorithm_is_checked_by_the_provider_of_xml_sec() {
    let policy = VerificationPolicy::default();
    let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
    for (name, input, signature) in SIGNED {
        let text = example(name);
        assert!(valid(&text, None, &crypto).expect(name), "{name}");
        let changed = with_other_payload(&text);
        assert!(!valid(&changed, None, &crypto).expect(name), "{name}");
        // One bit of the signature, and one octet less.
        let mut signature = jose(name, signature);
        signature[5] ^= 1;
        let changed = compact(input, &signature);
        assert!(!valid(&changed, None, &crypto).expect(name), "{name}");
        signature[5] ^= 1;
        signature.pop();
        let shorter = compact(input, &signature);
        assert!(!valid(&shorter, None, &crypto).expect(name), "{name}");
    }
}

#[test]
fn a_provider_of_finalized_digests_needs_no_other_adapter() {
    answers_what_it_implements(&JwsProvider::new(AwsLc::default()));
}

#[test]
fn another_provider_over_the_signed_bytes_answers_alike() {
    answers_what_it_implements(&JwsProvider::new(AwsLc::over_raw_input()));
}

fn answers_what_it_implements(crypto: &JwsProvider<AwsLc>) {
    let mut computed = 0;
    for name in ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"] {
        let text = example(name);
        assert!(valid(&text, None, crypto).expect(name), "{name}");
        let changed = with_other_payload(&text);
        assert!(!valid(&changed, None, crypto).expect(name), "{name}");
        computed += 2;
        assert_eq!(crypto.provider().verified(), computed, "{name}");
    }
    // What it does not implement is refused, not handed to another provider.
    for name in ["PS256", "PS384", "PS512", "Ed25519", "EdDSA"] {
        let refused = valid(&example(name), None, crypto);
        assert!(
            matches!(refused, Err(JwsProviderError::Unsupported)),
            "{name}: {refused:?}"
        );
    }
    assert_eq!(crypto.provider().verified(), computed);
}

/// What `provider` answers about the one signer of the CMS example.
fn cms_answer<P, E: core::fmt::Debug>(provider: &P) -> Option<SignatureAnswer>
where
    P: for<'s> SignatureProvider<'s, Error = E>,
{
    cms_answer_of(provider, provider).expect("the request is admitted")
}

/// As [`cms_answer`], where `resolver` resolves the signer that `provider`
/// then checks.
fn cms_answer_of<P, E: core::fmt::Debug>(
    resolver: &P,
    provider: &P,
) -> Result<Option<SignatureAnswer>, CheckError<E>>
where
    P: for<'s> SignatureProvider<'s, Error = E>,
{
    let memory = ample();
    let parser = Parser::ber(memory.clone());
    let message = SignedData::read(&parser, P256_CMS, 0).expect("a SignedData");
    let parent = parser.read(&[], 0).expect("a reader");
    let [signer] = message.signers() else {
        panic!("one signer");
    };
    let [certificate] = message.certificates() else {
        panic!("one certificate");
    };
    assert_eq!(certificate.as_bytes(), P256_CERTIFICATE);
    let key = EffectiveKey::standing(certificate.tbs().public_key());
    let scope = binding::Scope::Content(oid::DATA);
    let ready = prepare::resolve(resolver, signer, key, &parent, scope).expect("no refusal");
    let prepare::Preparation::Ready(request) = ready else {
        panic!("the provider takes the signer");
    };
    let mut requests = parent.execution().vector();
    requests.try_push(request).expect("room");
    let (metadata, requests) = (message.metadata(), requests.into_owned());
    let batch = DocumentBatch::prepare(
        provider,
        metadata,
        requests,
        &[],
        ContentMode::Carried,
        &parent,
    );
    let (checks, _) = batch?.run_carried(&message).expect("the content is read");
    Ok(checks.checks()[0].signature())
}

/// A signer resolved by one instance belongs to it: another instance of the
/// same type does not check it.
#[test]
fn another_instance_does_not_check_what_one_resolved() {
    fn refused<P, E: core::fmt::Debug>(resolver: &P, provider: &P)
    where
        P: for<'s> SignatureProvider<'s, Error = E>,
    {
        let error = cms_answer_of(resolver, provider).expect_err("a foreign signer");
        assert!(
            matches!(&error, CheckError::Processing(error) if error.code() == ErrorCode::ProviderMismatch),
            "{error:?}"
        );
    }
    let policy = only_ecdsa(DigestAlgorithm::Sha256);
    let provider = || CmsProvider::new(&RustCryptoProvider, &policy);
    refused(&provider(), &provider());
    let (one, other) = (AwsLc::default(), AwsLc::default());
    refused(&one, &other);
    assert_eq!((one.verified(), other.verified()), (0, 0));
}

/// SHA3-256 has the length of the SHA-256 that ecdsa-with-SHA256 names, and is
/// not it.
#[test]
fn a_digest_of_the_right_length_is_not_the_named_one() {
    fn resolved<P, I>(provider: &P, digest: &I) -> bool
    where
        P: for<'s> SignatureProvider<'s, Identity = I>,
    {
        let parser = Parser::ber(ample());
        let message = SignedData::read(&parser, P256_CMS, 0).expect("a SignedData");
        let parent = parser.read(&[], 0).expect("a reader");
        let key = EffectiveKey::standing(message.certificates()[0].tbs().public_key());
        let algorithm = message.signers()[0].signature_algorithm();
        let algorithm = algorithm.require_identifier().expect("an identifier");
        match provider.resolve_signature(algorithm, digest, key, Encoding::Ber, &parent) {
            Ok(Resolution::Supported(_)) => true,
            Ok(Resolution::Malformed) => false,
            _ => panic!("the algorithm is available"),
        }
    }
    let policy = VerificationPolicy::default();
    let provider = CmsProvider::new(&RustCryptoProvider, &policy);
    assert!(resolved(&provider, &DigestAlgorithm::Sha256));
    assert!(!resolved(&provider, &DigestAlgorithm::Sha3_256));
    let provider = AwsLc::default();
    assert!(resolved(&provider, &Algorithm::Sha256));
    assert!(!resolved(&provider, &Algorithm::Sha3_256));
}

/// One key signed an XML document, a CMS message and a JWS; three programs
/// encoded them. The same provider and the same policy answer for each.
#[test]
fn one_provider_and_policy_answer_for_three_formats() {
    let policy = only_ecdsa(DigestAlgorithm::Sha256);
    let text = example("ES256");
    assert_eq!(certificate("ES256"), P256_CERTIFICATE);

    let memory = ample();
    let parser = Parser::der(memory.clone());
    let signer = structured_pkix::Certificate::read(&parser, P256_CERTIFICATE, 0).expect("DER");
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::EcdsaSha256,
        public_key_bytes: signer.tbs().public_key().as_bytes().to_vec(),
        certificate_der: None,
        name: None,
    };
    let verified = VerifyContext::new()
        .provider(&RustCryptoProvider)
        .policy(policy.clone())
        .key(&key)
        .verify(P256_XML)
        .expect("the XML signature is read");
    assert_eq!(verified.status, DsigStatus::Valid);

    let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
    let accepted = Some(SignatureAnswer::Valid);
    assert_eq!(cms_answer(crypto.provider()), accepted);
    assert!(valid(&text, None, &crypto).expect("ES256 is permitted"));

    let crypto = JwsProvider::new(AwsLc::default());
    assert_eq!(cms_answer(crypto.provider()), accepted);
    assert!(valid(&text, None, &crypto).expect("ES256 is available"));
}

#[test]
fn a_key_of_another_kind_or_curve_is_told_apart_from_a_mismatch() {
    let policy = VerificationPolicy::default();
    let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
    for (name, others) in [
        ("RS256", ["ES256", "Ed25519"].as_slice()),
        ("PS256", &["ES256", "Ed25519"]),
        ("ES256", &["RS256", "ES384", "ES512", "Ed25519"]),
        ("ES384", &["ES256", "ES512"]),
        ("ES512", &["ES256", "ES384"]),
        ("Ed25519", &["ES256", "RS256"]),
        ("EdDSA", &["ES256", "RS256"]),
    ] {
        for other in others {
            let refused = valid(&example(name), Some(&certificate(other)), &crypto);
            assert!(
                matches!(refused, Err(JwsProviderError::KeyMismatch)),
                "{name} with the key of {other}: {refused:?}"
            );
        }
    }
    // Ed448 fits the name `EdDSA`, but no provider of this contract has it.
    let refused = valid(&example("EdDSA"), Some(ED448_CERTIFICATE), &crypto);
    assert!(
        matches!(refused, Err(JwsProviderError::Unsupported)),
        "{refused:?}"
    );
    // The name `Ed25519` leaves no choice of curve.
    let refused = valid(&example("Ed25519"), Some(ED448_CERTIFICATE), &crypto);
    assert!(
        matches!(refused, Err(JwsProviderError::KeyMismatch)),
        "{refused:?}"
    );
}

/// In a CMS message nothing but the provider compares the key with the
/// algorithm, before the content is read.
#[test]
fn the_second_provider_takes_no_key_its_algorithm_does_not_fit() {
    let provider = AwsLc::default();
    let memory = ample();
    let parser = Parser::ber(memory);
    let message = SignedData::read(&parser, P256_CMS, 0).expect("a SignedData");
    let parent = parser.read(&[], 0).expect("a reader");
    for (name, fits) in [("ES256", true), ("ES384", false), ("RS256", false)] {
        let der = certificate(name);
        let holder = structured_pkix::Certificate::read(&parser, &der, 0).expect("DER");
        let key = EffectiveKey::standing(holder.tbs().public_key());
        let scope = binding::Scope::Content(oid::DATA);
        let prepared = prepare::resolve(&provider, &message.signers()[0], key, &parent, scope)
            .expect("no refusal");
        let ready = matches!(prepared, prepare::Preparation::Ready(_));
        assert_eq!(ready, fits, "ecdsa-with-SHA256 with the key of {name}");
    }
    assert_eq!(provider.verified(), 0);
}

/// RFC 4055 §3.3: the parameters in the key bound those of its signatures.
#[test]
fn a_restricted_pss_key_signs_within_its_restrictions() {
    let policy = VerificationPolicy::default();
    let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
    let text = compact(signed("PS256").0, RESTRICTED);
    let key = Some(RESTRICTED_CERTIFICATE);
    assert!(valid(&text, key, &crypto).expect("the key admits SHA-256"));
    for name in ["PS384", "PS512", "RS256"] {
        let refused = valid(&example(name), key, &crypto);
        assert!(
            matches!(refused, Err(JwsProviderError::KeyMismatch)),
            "{name}: {refused:?}"
        );
    }
}

/// A refusal of the policy costs no reading of the signed content.
#[test]
fn the_policy_decides_before_signed_content_is_read() {
    let (header, signature) = (signed("ES256").0.split_once('.').expect("a dot").0, [1; 64]);
    let text = format!(
        "{header}..{}",
        URL_SAFE_NO_PAD.encode(&signature).expect("short")
    );
    let payload = vec![b'x'; 1 << 20];
    let run = |policy: &VerificationPolicy| {
        let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, policy));
        let work = account(1 << 23, 1 << 26);
        let document = Document::read(&text, Payload::Detached, &work).expect("a compact JWS");
        let detached = Detached {
            bytes: Some(&payload),
            resolver: &Nothing,
            http: None,
        };
        let signature = document.signature(0).expect("one signature");
        let result = signature.verify(None, &detached, &crypto);
        (result, work.work_used())
    };
    let (answered, whole) = run(&VerificationPolicy::default());
    assert!(!answered.expect("the payload is read").signature_valid());
    assert!(whole > payload.len());

    let (refused, before) = run(&only_ecdsa(DigestAlgorithm::Sha384));
    assert!(
        matches!(
            refused,
            Err(Failure::Crypto(JwsProviderError::Provider(
                CmsProviderError::Policy(PolicyViolation::Algorithm { .. })
            )))
        ),
        "{refused:?}"
    );
    assert!(before < payload.len() / 10, "{before}");
}

/// The refusals of work or memory at every layer a check passes.
trait Resource {
    fn is_resource(&self) -> bool;
}

impl Resource for CmsProviderError {
    fn is_resource(&self) -> bool {
        match self {
            Self::Resource(_) | Self::Digest(DsigError::SharedExecution(_)) => true,
            Self::Certificate(X509ChainError::Processing(error)) => error.is_resource(),
            _ => false,
        }
    }
}

impl Resource for Fault {
    fn is_resource(&self) -> bool {
        match self {
            Self::Resource(_) => true,
            Self::Algorithm(error) | Self::Key(error) => error.is_resource(),
            Self::Pieces => false,
        }
    }
}

fn is_resource<E: Resource>(error: &Failure<JwsProviderError<E>, Infallible>) -> bool {
    match error {
        Failure::Format(error) => error.is_resource(),
        Failure::Crypto(JwsProviderError::Provider(error)) => error.is_resource(),
        Failure::Crypto(JwsProviderError::Resource(_)) => true,
        Failure::Crypto(JwsProviderError::Certificate(error)) => error.is_resource(),
        Failure::Crypto(JwsProviderError::Processing(error)) => matches!(
            error,
            structured_cms::digest::DigestError::Processing(error) if error.is_resource()
        ),
        Failure::Crypto(_) | Failure::Acquisition(_) => false,
    }
}

/// Wherever an account or the budget of one operation ends, the check says so:
/// never that the signature is invalid or the algorithm unavailable.
fn ends_with_a_resource_refusal<P, E>(crypto: &JwsProvider<P>)
where
    P: for<'s> SignatureProvider<'s, Error = E>,
    E: Resource + core::fmt::Debug,
{
    let text = example("ES256");
    let whole = ample();
    let answer = check(&text, None, crypto, &whole).expect("an ample account");
    assert!(answer.valid());
    let work = whole.work_used();

    let refused = |result: Result<Verification, _>, limit: usize| {
        let error = result.expect_err("less than the check takes");
        assert!(is_resource(&error), "{limit}: {error:?}");
    };
    // Steps smaller than any stage, without a run for each unit of work.
    for limit in (0..work).step_by((work / 400).max(1)).chain([work - 1]) {
        let memory = account(1 << 20, limit);
        refused(check(&text, None, crypto, &memory), limit);
        assert_eq!(memory.used(), 0);

        // The same budget for one operation on an account with more left.
        let memory = ample();
        let limits = Limits {
            max_work: limit as u64,
            ..Limits::default()
        };
        let parser = Parser::new(Encoding::Der, limits, memory.clone());
        refused(
            check(&text, None, crypto, &parser.execution_in(&memory)),
            limit,
        );
        assert!(memory.work_remaining() > 0);
    }
    let mut memory_limit = 0;
    loop {
        let memory = account(memory_limit, 1 << 24);
        match check(&text, None, crypto, &memory) {
            Ok(answer) => break assert!(answer.valid()),
            result => refused(result, memory_limit),
        }
        assert_eq!(memory.used(), 0);
        memory_limit += 64;
    }
    assert!(memory_limit > 0);
}

/// The lookup of a digest name keeps the refusal of the account itself.
#[test]
fn a_digest_name_is_looked_up_on_the_account_of_the_operation() {
    let crypto = JwsProvider::new(AwsLc::default());
    let look_up = |work| crypto.resolve_named(DigestRegistry::Jose, "S256", &account(0, work));
    assert!(matches!(
        look_up(0),
        Err(JwsProviderError::Resource(MemoryError::WorkExceeded))
    ));
    assert!(matches!(
        look_up(1),
        Ok(Resolution::Supported(Algorithm::Sha256))
    ));
}

#[test]
fn a_used_up_account_is_never_an_answer_about_the_signature() {
    let policy = VerificationPolicy::default();
    ends_with_a_resource_refusal(&JwsProvider::new(CmsProvider::new(
        &RustCryptoProvider,
        &policy,
    )));
    ends_with_a_resource_refusal(&JwsProvider::new(AwsLc::default()));
    ends_with_a_resource_refusal(&JwsProvider::new(AwsLc::over_raw_input()));
}
