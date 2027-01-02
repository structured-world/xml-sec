//! `CAdES` production with the provider and the policy selected for XML.
//!
//! OpenSSL made the signatures, the signer's answers and the timestamps
//! (`scripts/generate-cades-fixtures.sh`). An application outside the
//! workspace makes the same signatures with another provider
//! (`xml-sec-tools sdk-consumer`).
#![expect(clippy::expect_used, reason = "a fixture that fails is a test failure")]

use std::sync::Arc;

use structured_asn1::{Element, Parser, Reader};
use structured_cades::Level;
use structured_cades::prepare::Preparation;
use structured_cades::produce::{Content, Extension, Signer, SigningTime, StampError};
use structured_cades::source::Document;
use structured_cms::SignedData;
use structured_cms::directory::{CertificateAgreement, matches_certificate_in};
use structured_cms::produce::FinishError;
use structured_cms::signer::SignerInfo;
use structured_cms::timestamp::Response;
use structured_pkix::Certificate;
use structured_pkix::algorithm::digest::Algorithm;
use structured_pkix::algorithm::{self, AlgorithmIdentifier};
use structured_pkix::temporal::LeapTable;
use structured_signature::{Memory, MemoryAccount};
use xml_sec::policy::{CertificateSignatureAlgorithms, VerificationPolicy};
use xml_sec::provider::{RustCryptoProvider, X509SignatureAlgorithm};
use xml_sec::xmldsig::DigestAlgorithm;
use xml_sec::xmldsig::cms::{CmsProvider, CmsProviderError};

const PAYLOAD: &[u8] = include_bytes!("fixtures/cades/payload.txt");
const CERTIFICATE: &[u8] = include_bytes!("fixtures/cades/signer.der");
const ANSWER: &[u8] = include_bytes!("fixtures/cades/payload.sig");
/// A signature of the same key over the attributes of other content.
const OTHER_ANSWER: &[u8] = include_bytes!("fixtures/cades/other-content.sig");
const PRODUCED: &[u8] = include_bytes!("fixtures/cades/produced/detached.b-b.der");

const IMPORTED: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-b.der");
const TIMESTAMPED: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-t.der");
const SIGNATURE_TIMESTAMP: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-t.tsr");
const LONG_TERM: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-lt.der");
const ARCHIVED: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-lta.der");
const ARCHIVE_TIMESTAMP: &[u8] = include_bytes!("fixtures/cades/imported/detached.b-lta.tsr");

/// RFC 5758 §3.2: ecdsa-with-SHA256, which has no parameters.
const ECDSA_WITH_SHA256: &[u8] = &[0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
/// RFC 5754 §2.2: SHA-256, with absent parameters.
const SHA256: &[u8] = &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 101, 3, 4, 2, 1];
/// RFC 5652 §11.3: a `UTCTime`.
const SIGNED_AT: &[u8] = b"\x17\x0d270102120000Z";

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 22, 1 << 26)))
}

fn element<'a>(parser: &'a Parser, bytes: &'a [u8]) -> (Reader<'a>, Element<'a>) {
    let mut reader = parser.read(bytes, 0).expect("a source");
    let element = reader.next_element().expect("DER").expect("one element");
    (reader, element)
}

fn identifier<'a>(parser: &'a Parser, bytes: &'a [u8]) -> (Reader<'a>, AlgorithmIdentifier<'a>) {
    let (reader, element) = element(parser, bytes);
    let identifier = algorithm::read(&reader, &element, "algorithm").expect("an identifier");
    (reader, identifier)
}

/// The detached signature with `answer`, checked under `policy`.
fn finished(
    policy: &VerificationPolicy,
    answer: &[u8],
) -> Result<Vec<u8>, FinishError<CmsProviderError>> {
    let crypto = CmsProvider::new(&RustCryptoProvider, policy);
    let parser = Parser::der(account());
    let certificate = Certificate::read(&parser, CERTIFICATE, 0).expect("a certificate");
    let (time_reader, time) = element(&parser, SIGNED_AT);
    let (parent, signature) = identifier(&parser, ECDSA_WITH_SHA256);
    let signer = Signer {
        certificate: &certificate,
        digest: Algorithm::Sha256,
        signature,
        signing_time: SigningTime::read(&time_reader, &time).expect("a signing time"),
    };
    let work = account();
    let prepared = signer
        .prepare(Content::Detached(PAYLOAD), &crypto, &work)
        .expect("the signed attributes");
    let released = prepared.finish(&crypto, &parent, answer)?;
    Ok(released.to_vec())
}

#[test]
fn the_selected_provider_checks_a_new_signature() {
    let policy = VerificationPolicy::default();
    assert_eq!(finished(&policy, ANSWER).expect("the answer"), PRODUCED);
    let refused = finished(&policy, OTHER_ANSWER);
    assert!(matches!(refused, Err(FinishError::Mismatch)), "{refused:?}");
}

/// An algorithm the policy does not list is a refusal of the provider, and not
/// a wrong answer of the signer.
#[test]
fn the_selected_policy_governs_a_new_signature() {
    let only = |digest| {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.certificate_signature_algorithms =
            Some(CertificateSignatureAlgorithms::Allowlist(
                [X509SignatureAlgorithm::Ecdsa(digest)].into(),
            ));
        policy
    };
    let permitted = finished(&only(DigestAlgorithm::Sha256), ANSWER);
    assert_eq!(permitted.expect("ECDSA with SHA-256 is listed"), PRODUCED);
    for answer in [ANSWER, OTHER_ANSWER] {
        let refused = finished(&only(DigestAlgorithm::Sha384), answer);
        assert!(
            matches!(
                refused,
                Err(FinishError::Provider(CmsProviderError::Policy(_)))
            ),
            "{refused:?}"
        );
    }
}

/// `message` at `level` with the timestamp of `answer`, which `nonce` belongs
/// to.
fn extended(
    message: &[u8],
    level: Level,
    nonce: u8,
    answer: &[u8],
) -> Result<Vec<u8>, Box<StampError<CmsProviderError>>> {
    let policy = VerificationPolicy::default();
    let crypto = CmsProvider::new(&RustCryptoProvider, &policy);
    let parser = Parser::der(account());
    let message_read = SignedData::read(&parser, message, 0).expect("a signature");
    let parent = parser.read(message, 0).expect("a source");
    let document = Document::new(&message_read, &parent).expect("a document");
    // DER orders the signers by their encoding, so an extended one moves.
    let certificate = Certificate::read(&parser, CERTIFICATE, 0).expect("a certificate");
    let named = |signer: &&SignerInfo<'_>| {
        let agreement = matches_certificate_in(signer.sid(), &certificate, &parent);
        matches!(agreement, Ok(CertificateAgreement::Matches))
    };
    let signer = message_read.signers().iter().find(named).expect("a signer");
    let preparation = Preparation::read(&document, signer, level, &parent).expect("a signer");
    let extension = Extension::new(&preparation, &parent).expect("the level is there");
    let (_, digest) = identifier(&parser, SHA256);
    let stamp = if level == Level::Basic {
        extension.signature_timestamp(&crypto, digest, &[nonce])
    } else {
        extension.archive_timestamp(&crypto, digest, &[nonce], Some(PAYLOAD))
    }?;
    let mut reader = parser.read(answer, 0).expect("a source");
    let response = Response::read(&mut reader).expect("a response");
    let token = response.token().expect("a granted request").message();
    // No leap second has been inserted since 2017.
    let utc = LeapTable::new(1_483_228_800, 1_830_297_600, &[]).expect("a period");
    let result = stamp.finish(&response, &token.certificates()[0], &utc)?;
    Ok(result.to_vec())
}

#[test]
fn the_selected_provider_extends_an_imported_signature() {
    let timestamped = extended(IMPORTED, Level::Basic, 1, SIGNATURE_TIMESTAMP);
    assert_eq!(timestamped.expect("B-T"), TIMESTAMPED);
    let archived = extended(LONG_TERM, Level::LongTerm, 3, ARCHIVE_TIMESTAMP);
    assert_eq!(archived.expect("B-LTA"), ARCHIVED);
}

#[test]
fn a_response_to_another_request_extends_nothing() {
    for (nonce, answer) in [(2, SIGNATURE_TIMESTAMP), (1, ARCHIVE_TIMESTAMP)] {
        let refused = extended(IMPORTED, Level::Basic, nonce, answer);
        let refused = refused.expect_err("another request");
        assert!(matches!(*refused, StampError::Response), "{refused:?}");
    }
}
