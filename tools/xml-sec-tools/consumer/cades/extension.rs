//! Signatures of OpenSSL extended from B-B to B-LTA and renewed.

use core::convert::Infallible;

use aws_lc_rs::digest as native;
use structured_asn1::digest::Resolution;
use structured_asn1::memory::Work;
use structured_asn1::{Parser, Reader};
use structured_cades::Level;
use structured_cades::prepare::Preparation;
use structured_cades::produce::{Error, Extension, Material, Stamp, StampError};
use structured_cades::source::Document;
use structured_cms::binding::Scope;
use structured_cms::directory::{CertificateAgreement, matches_certificate_in};
use structured_cms::provider::SignatureAnswer;
use structured_cms::signer::SignerInfo;
use structured_cms::stream::{Receiver, Source};
use structured_cms::timestamp::{Response, Token, TokenSignature};
use structured_cms::verify::{ContentMode, DocumentBatch};
use structured_cms::{SignedData, archive, oid, prepare};
use structured_pkix::Certificate;
use structured_pkix::algorithm::{self, AlgorithmIdentifier};
use structured_pkix::crl::CertificateList;
use structured_pkix::path::EffectiveKey;
use structured_pkix::temporal::LeapTable;

use crate::aws_lc::{AwsLc, Fault};
use crate::fixtures::{Fixtures, Request, account, element, signed_data};

/// RFC 5754 §2.2 and §2.4: the digests, with absent parameters.
const SHA256: &[u8] = &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 101, 3, 4, 2, 1];
const SHA512: &[u8] = &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 101, 3, 4, 2, 3];

/// The steps from B-B: the level a signature has before the step, the name of
/// the result, and the digest of a timestamp.
const STEPS: [(Level, &str, Option<&[u8]>); 4] = [
    (Level::Basic, "b-t", Some(SHA256)),
    (Level::Timestamped, "b-lt", None),
    (Level::LongTerm, "b-lta", Some(SHA256)),
    // A renewal comes when the digest of the first timestamp grows weak.
    (Level::Archival, "b-lta-renewed", Some(SHA512)),
];

/// Content whose source breaks off.
struct Interrupted<'a>(&'a [u8]);

impl Source for Interrupted<'_> {
    type Error = &'static str;

    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl Receiver,
        work: &W,
    ) -> Result<(), &'static str> {
        work.charge_work(1).map_err(|_| "no work left")?;
        receiver.write(self.0).map_err(|_| "refused")?;
        Err("the connection is lost")
    }
}

fn is_named(signer: &SignerInfo<'_>, certificate: &Certificate<'_>, parent: &Reader<'_>) -> bool {
    let agreement = matches_certificate_in(signer.sid(), certificate, parent);
    matches!(agreement, Ok(CertificateAgreement::Matches))
}

fn digest<'a>(parser: &'a Parser, encoded: &'a [u8]) -> AlgorithmIdentifier<'a> {
    let (reader, identifier) = element(parser, encoded);
    algorithm::read(&reader, &identifier, "digest").expect("an algorithm")
}

/// The signer whose signature is extended, and what its validation needs later:
/// the other certificates and the list that covers the signer and the
/// authority.
struct Extended {
    signer: Vec<u8>,
    root: Vec<u8>,
    authority: Vec<u8>,
    list: Vec<u8>,
}

impl Extended {
    fn read(fixtures: &Fixtures) -> Self {
        Self {
            signer: fixtures.read("signer.der"),
            root: fixtures.read("root.der"),
            authority: fixtures.read("tsa.der"),
            list: fixtures.read("root.crl"),
        }
    }

    /// The position of the signer. DER orders the signers by their encoding,
    /// so an extended one moves.
    fn position(&self, parser: &Parser, message: &SignedData<'_>, parent: &Reader<'_>) -> usize {
        let certificate = Certificate::read(parser, &self.signer, 0).expect("a certificate");
        let mut signers = message.signers().iter();
        signers
            .position(|signer| is_named(signer, &certificate, parent))
            .expect("the signer")
    }

    /// Runs `check` with the extension of the signer in `bytes` at `level`.
    fn with_extension<T>(
        &self,
        parser: &Parser,
        bytes: &[u8],
        level: Level,
        check: impl FnOnce(Result<Extension<'_, '_>, Error>) -> T,
    ) -> T {
        let (message, parent) = signed_data(parser, bytes);
        let signer = &message.signers()[self.position(parser, &message, &parent)];
        let document = Document::new(&message, &parent).expect("a document");
        let preparation = Preparation::read(&document, signer, level, &parent).expect("a signer");
        check(Extension::new(&preparation, &parent))
    }

    fn add_evidence(
        &self,
        parser: &Parser,
        extension: &Extension<'_, '_>,
    ) -> Result<Vec<u8>, Error> {
        let read = |bytes| Certificate::read(parser, bytes, 0).expect("a certificate");
        let certificates = [read(&self.root), read(&self.authority)];
        let list = CertificateList::read(parser, &self.list, 0).expect("a revocation list");
        let material = Material {
            certificates: &certificates,
            crls: &[list],
            ocsp: &[],
        };
        extension
            .with_material(&material)
            .map(|bytes| bytes.to_vec())
    }
}

/// Completes `stamp` with the answer of the authority.
fn complete(
    parser: &Parser,
    stamp: Stamp<'_, '_, '_, AwsLc>,
    answer: &[u8],
) -> Result<Vec<u8>, Box<StampError<Fault>>> {
    let mut reader = parser.read(answer, 0).expect("a source");
    let response = Response::read(&mut reader).expect("a timestamp response");
    let token = response.token().expect("a granted request").message();
    // The response carries the certificate of the authority alone.
    let [authority] = token.certificates() else {
        panic!("one certificate");
    };
    // No leap second has been inserted since 2017.
    let utc = LeapTable::new(1_483_228_800, 1_830_297_600, &[]).expect("a period");
    stamp
        .finish(&response, authority, &utc)
        .map(|bytes| bytes.to_vec())
        .map_err(Box::new)
}

pub fn every_level_is_reached(fixtures: &Fixtures) {
    let payload = fixtures.read("payload.txt");
    let extended = Extended::read(fixtures);
    for (form, detached) in [("attached", None), ("detached", Some(&payload[..]))] {
        let imported = fixtures.read(&format!("imported/{form}.b-b.der"));
        let mut current = imported.clone();
        for (step, (level, name, hash)) in (1_u8..).zip(STEPS) {
            let parser = Parser::der(account(1 << 26));
            let crypto = AwsLc::default();
            let before = current.clone();
            let stored = format!("imported/{form}.{name}");
            current = extended.with_extension(&parser, &before, level, |extension| {
                let extension = extension.expect("the level is there");
                let Some(hash) = hash else {
                    let result = extended.add_evidence(&parser, &extension);
                    return result.expect("the evidence");
                };
                let (hash, nonce) = (digest(&parser, hash), [step]);
                let request = if level == Level::Basic {
                    extension.signature_timestamp(&crypto, hash, &nonce)
                } else {
                    extension.archive_timestamp(&crypto, hash, &nonce, detached)
                };
                let stamp = request.expect("a request");
                let asked = stamp.request();
                let answer = fixtures.answer(Request::Timestamp, &format!("{stored}.tsr"), asked);
                complete(&parser, stamp, &answer).expect("the answer to this request")
            });
            fixtures.reproduce(&format!("{stored}.der"), &current);
            check_originals(&extended, &imported, &current);
        }
        check_signatures(&extended, &current, &payload);
    }
}

/// The signer of `result` has the signed fields it has in `original`, and
/// every other signer is there unchanged.
fn check_originals(extended: &Extended, original: &[u8], result: &[u8]) {
    let parser = Parser::der(account(1 << 24));
    let (original, parent) = signed_data(&parser, original);
    let (result, result_parent) = signed_data(&parser, result);
    assert_eq!(
        original.encap_content_encoding(),
        result.encap_content_encoding()
    );
    let before = extended.position(&parser, &original, &parent);
    let after = extended.position(&parser, &result, &result_parent);
    let (signer, changed) = (&original.signers()[before], &result.signers()[after]);
    assert_eq!(signer.signed_fields(), changed.signed_fields());
    assert!(signer.unsigned_attributes().is_none());
    assert!(changed.unsigned_attributes().is_some());
    let others = |message: &SignedData<'_>, position: usize| -> Vec<Vec<u8>> {
        let signers = message.signers().iter().enumerate();
        let others = signers.filter(|(at, _)| *at != position);
        others.map(|(_, other)| other.as_bytes().to_vec()).collect()
    };
    assert_eq!(others(&original, before), others(&result, after));
}

/// Verifies every signer over the content, and both archive timestamps over
/// what they have to cover.
fn check_signatures(extended: &Extended, bytes: &[u8], payload: &[u8]) {
    let parser = Parser::der(account(1 << 26));
    let crypto = AwsLc::default();
    let (message, parent) = signed_data(&parser, bytes);
    let mut plans = parent.execution().memory().vector();
    for signer in message.signers() {
        let mut certificates = message.certificates().iter();
        let certificate = certificates
            .find(|certificate| is_named(signer, certificate, &parent))
            .expect("the certificate of the signer");
        let key = EffectiveKey::standing(certificate.tbs().public_key());
        let scope = Scope::Content(oid::DATA);
        let plan = prepare::resolve(&crypto, signer, key, &parent, scope);
        let Ok(prepare::Preparation::Ready(plan)) = plan else {
            panic!("AWS-LC verifies these signatures");
        };
        plans.try_push(plan).expect("memory");
    }
    let detached = message.metadata().is_detached();
    let mode = if detached {
        ContentMode::Detached
    } else {
        ContentMode::Carried
    };
    let batch = DocumentBatch::prepare(&crypto, message.metadata(), plans, &[], mode, &parent)
        .expect("one source");
    let (checks, _) = if detached {
        batch.run_detached(&mut [payload]).expect("the content")
    } else {
        batch.run_carried(&message).expect("the carried content")
    };
    assert_eq!(checks.checks().len(), message.signers().len());
    for check in checks.checks() {
        assert!(matches!(check.signature(), Some(SignatureAnswer::Valid)));
    }
    assert_eq!(crypto.verified(), message.signers().len());
    let signer = &message.signers()[extended.position(&parser, &message, &parent)];
    check_archives(&message, signer, &parent, &crypto, payload);
}

fn check_archives(
    message: &SignedData<'_>,
    signer: &SignerInfo<'_>,
    parent: &Reader<'_>,
    crypto: &AwsLc,
    payload: &[u8],
) {
    let unsigned = signer.unsigned_attributes().expect("timestamps");
    let mut covered = Vec::new();
    for attribute in unsigned.items() {
        if attribute.kind() != oid::ARCHIVE_TIMESTAMP_V3 {
            continue;
        }
        let mut reader = archive::token_reader(attribute, parent).expect("one token");
        let token = Token::read_from(&mut reader).expect("a token");
        let index = archive::HashIndex::of_token(&token, &reader).expect("an index");
        let Resolution::Supported(coverage) =
            archive::check_index(&index, message.metadata(), signer, crypto, parent)
                .expect("the provider answers")
        else {
            panic!("AWS-LC has both digests");
        };
        assert!(coverage.is_valid());
        let key = token.message().certificates()[0].tbs().public_key();
        let signature = token.check_signature(crypto, EffectiveKey::standing(key), &reader);
        let Ok(TokenSignature::Checked(signature)) = signature else {
            panic!("AWS-LC verifies the authority");
        };
        assert!(matches!(
            signature.signature(),
            Some(SignatureAnswer::Valid)
        ));
        // EN 319 122-1 §5.5.3: the imprint is the digest of the content type,
        // the digest of the content, the signer and the index.
        let imprint = token.with_info(&reader, |info, _, _| {
            let hashed = info.imprint().hashed().as_one().expect("DER");
            Ok::<_, Infallible>(hashed.to_vec())
        });
        let imprint = imprint.expect("the facts of the token");
        let algorithm = match imprint.len() {
            32 => &native::SHA256,
            _ => &native::SHA512,
        };
        let content = native::digest(algorithm, payload);
        let input = archive::imprint_input(message.metadata(), signer, &index, content.as_ref());
        let input = input.expect("one message").concat();
        assert_eq!(native::digest(algorithm, &input).as_ref(), imprint);
        covered.push(index.attribute_values().len());
    }
    // The first covers the signature timestamp, the second the first as well.
    covered.sort_unstable();
    assert_eq!(covered, [1, 2]);
}

pub fn what_is_missing_is_named(fixtures: &Fixtures) {
    let payload = fixtures.read("payload.txt");
    let extended = Extended::read(fixtures);
    let crypto = AwsLc::default();
    let parser = Parser::der(account(1 << 26));
    let sha256 = digest(&parser, SHA256);
    let basic = fixtures.read("imported/detached.b-b.der");

    extended.with_extension(&parser, &basic, Level::Basic, |extension| {
        let extension = extension.expect("B-B");
        // Evidence and archive timestamps protect a timestamped signature.
        assert!(matches!(
            extended.add_evidence(&parser, &extension),
            Err(Error::MissingTimestamp)
        ));
        let refused = extension.archive_timestamp(&crypto, sha256, &[1], Some(&payload));
        assert!(matches!(refused, Err(StampError::Input)));

        // The answer to the request for the other document.
        let stamp = extension
            .signature_timestamp(&crypto, sha256, &[1])
            .expect("a request");
        let answer = fixtures.read("imported/attached.b-t.tsr");
        let refused = complete(&parser, stamp, &answer).expect_err("another request");
        assert!(matches!(*refused, StampError::Response));
    });
    // No archive timestamp before the evidence is asked for. Whether that is
    // complete is the result of a validation, which the format does not show.
    let timestamped = fixtures.read("imported/detached.b-t.der");
    extended.with_extension(&parser, &timestamped, Level::Timestamped, |extension| {
        let extension = extension.expect("B-T");
        let refused = extension.archive_timestamp(&crypto, sha256, &[1], Some(&payload));
        assert!(matches!(refused, Err(StampError::Input)));
    });
    let long_term = fixtures.read("imported/detached.b-lt.der");
    // A signature without the timestamp of a level does not have that level.
    for (bytes, level) in [(&basic, Level::Timestamped), (&long_term, Level::Archival)] {
        extended.with_extension(&parser, bytes, level, |extension| {
            assert!(matches!(extension, Err(Error::Format)), "{level:?}");
        });
    }

    extended.with_extension(&parser, &long_term, Level::LongTerm, |extension| {
        let extension = extension.expect("B-LT");
        for content in [None, Some(&payload[1..])] {
            let refused = extension.archive_timestamp(&crypto, sha256, &[1], content);
            assert!(matches!(refused, Err(StampError::Input)));
        }
        let mut source = Interrupted(&payload);
        let refused = extension.archive_timestamp_detached(&crypto, sha256, &[1], &mut source);
        assert!(matches!(
            refused,
            Err(StampError::Detached("the connection is lost"))
        ));
        let whole = extension
            .archive_timestamp(&crypto, sha256, &[1], Some(&payload))
            .expect("a request");
        let (start, rest) = payload.split_at(9);
        let streamed = extension
            .archive_timestamp_detached(&crypto, sha256, &[1], &mut [start, rest])
            .expect("a request");
        assert_eq!(whole.request(), streamed.request());
    });
}
