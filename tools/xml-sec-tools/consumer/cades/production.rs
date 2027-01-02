//! New signatures: what the signer is asked to sign, and what is released.

use structured_asn1::memory::{Memory, MemoryError, Work};
use structured_asn1::{Parser, Reader};
use structured_cades::produce::{Content, Prepared, Signer, SigningTime};
use structured_cms::produce::{AssemblyError, FinishError};
use structured_cms::stream::{Receiver, Source};
use structured_pkix::Certificate;
use structured_pkix::algorithm::digest::Algorithm;
use structured_pkix::algorithm::{self, AlgorithmIdentifier};

use crate::aws_lc::{AwsLc, Fault};
use crate::fixtures::{Fixtures, Request, account, element};

/// RFC 5758 §3.2: ecdsa-with-SHA256, which has no parameters.
const ECDSA_WITH_SHA256: &[u8] = &[0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
/// RFC 5652 §11.3: a `UTCTime`.
const SIGNED_AT: &[u8] = b"\x17\x0d270102120000Z";

/// Detached content that can be read once.
struct Once<'a> {
    bytes: &'a [u8],
    reads: usize,
}

impl Source for Once<'_> {
    type Error = &'static str;

    fn stream<W: Work>(
        &mut self,
        receiver: &mut impl Receiver,
        work: &W,
    ) -> Result<(), &'static str> {
        self.reads += 1;
        if self.reads > 1 {
            return Err("the content is gone");
        }
        for chunk in self.bytes.chunks(7) {
            work.charge_work(1).map_err(|_| "no work left")?;
            receiver.write(chunk).map_err(|_| "refused")?;
        }
        Ok(())
    }
}

/// Runs `check` with the signer of the fixtures, whose algorithm the reader
/// belongs to.
fn with_signer(
    fixtures: &Fixtures,
    check: impl for<'a> FnOnce(&dyn Fn() -> Signer<'a>, &Reader<'a>),
) {
    let certificate = fixtures.read("signer.der");
    let parser = Parser::der(account(1 << 24));
    let certificate = Certificate::read(&parser, &certificate, 0).expect("a certificate");
    let (time_reader, time) = element(&parser, SIGNED_AT);
    let signing_time = SigningTime::read(&time_reader, &time).expect("a signing time");
    let (reader, identifier) = element(&parser, ECDSA_WITH_SHA256);
    let signature: AlgorithmIdentifier<'_> =
        algorithm::read(&reader, &identifier, "signature").expect("an algorithm");
    check(
        &|| Signer {
            certificate: &certificate,
            digest: Algorithm::Sha256,
            signature,
            signing_time,
        },
        &reader,
    );
}

/// The prepared signature checks the answer with `provider` and releases
/// `expected`, and nothing for an answer of the same key to another request.
fn check_answers(
    prepared: &Prepared<'_, Memory>,
    provider: &AwsLc,
    parent: &Reader<'_>,
    answer: &[u8],
    other: &[u8],
    expected: &[u8],
) {
    let released = prepared
        .finish(provider, parent, answer)
        .expect("the answer");
    assert_eq!(&*released, expected);

    const UNTOUCHED: u8 = 0xa5;
    let mut output = vec![UNTOUCHED; expected.len() + 1];
    let refused = prepared.finish_into(provider, parent, other, &mut output);
    assert!(matches!(refused, Err(FinishError::Mismatch)));
    assert!(matches!(
        prepared.finish(provider, parent, other),
        Err(FinishError::Mismatch)
    ));
    // The right answer and no room for it: the caller learns how much.
    let short = expected.len() - 1;
    let refused = prepared.finish_into(provider, parent, answer, &mut output[..short]);
    assert!(matches!(
        refused,
        Err(FinishError::Assembly(AssemblyError::ShortBuffer { required }))
            if required == expected.len()
    ));
    assert!(output.iter().all(|byte| *byte == UNTOUCHED));

    let written = prepared
        .finish_into(provider, parent, answer, &mut output)
        .expect("the answer");
    assert_eq!(&output[..written], expected);
    assert_eq!(output[written..], [UNTOUCHED]);
}

pub fn released_signatures_are_checked(fixtures: &Fixtures) {
    let payload = fixtures.read("payload.txt");
    with_signer(fixtures, |signer, parent| {
        let work = account(1 << 24);
        let prehashing = AwsLc::default();
        let attached = signer()
            .prepare(Content::Attached(&payload), &prehashing, &work)
            .expect("signed attributes");
        let mut content = Once {
            bytes: &payload,
            reads: 0,
        };
        let detached = signer()
            .prepare_detached(&mut content, &prehashing, &work)
            .expect("signed attributes");
        // RFC 5652 §5.4 signs the attributes, which do not say where the
        // content is, so one answer serves both.
        let asked = attached.signing_input();
        assert_eq!(asked, detached.signing_input());
        let answer = fixtures.answer(Request::Signature, "payload.sig", asked);

        // The same key and a request for other content.
        let elsewhere = signer()
            .prepare(Content::Detached(b"other content"), &prehashing, &work)
            .expect("signed attributes");
        let asked = elsewhere.signing_input();
        let other = fixtures.answer(Request::Signature, "other-content.sig", asked);
        elsewhere
            .finish(&prehashing, parent, &other)
            .expect("a good answer to its own request");

        for (name, prepared) in [("attached", &attached), ("detached", &detached)] {
            let length = prepared
                .finish(&prehashing, parent, &answer)
                .expect("the answer");
            fixtures.reproduce(&format!("produced/{name}.b-b.der"), &length);
            let expected = fixtures.read(&format!("produced/{name}.b-b.der"));
            check_answers(prepared, &prehashing, parent, &answer, &other, &expected);
            let raw = AwsLc::over_raw_input();
            check_answers(prepared, &raw, parent, &answer, &other, &expected);
            assert_eq!(raw.verified(), 5, "each answer is checked");

            // Assembly alone encodes the same bytes and checks no answer.
            let mut output = vec![0; expected.len()];
            let written = prepared.assemble_into(&answer, &mut output);
            assert_eq!(written.expect("room"), expected.len());
            assert_eq!(output, expected);
            let mut output = vec![0; expected.len() + 8];
            assert!(prepared.assemble_into(&other, &mut output).is_ok());
        }
        assert_eq!(content.reads, 1, "checking an answer reads no content");
        assert_eq!(
            &*detached.assemble(&answer).expect("an encoding"),
            fixtures.read("produced/detached.b-b.der")
        );
    });
}

pub fn refusals_keep_their_cause(fixtures: &Fixtures) {
    let payload = fixtures.read("payload.txt");
    let answer = fixtures.read("payload.sig");
    with_signer(fixtures, |signer, parent| {
        for provider in [AwsLc::default(), AwsLc::over_raw_input()] {
            let work = account(1 << 24);
            let content = Content::Detached(&payload);
            let prepared = signer()
                .prepare(content, &provider, &work)
                .expect("signed attributes");
            assert!(matches!(
                prepared.finish(&provider, parent, &[]),
                Err(FinishError::Assembly(AssemblyError::EmptySignature))
            ));
            let elsewhere = Parser::der(account(1 << 10));
            let foreign = elsewhere.read(&[], 0).expect("a source");
            assert!(matches!(
                prepared.finish(&provider, &foreign, &answer),
                Err(FinishError::Foreign)
            ));
            assert_eq!(provider.verified(), 0);

            // Enough to begin, and too little for the public-key operation:
            // the provider refuses, and says what ran out.
            let left = 50_000;
            work.charge_work((work.work_remaining() - left) as u64)
                .expect("work is left");
            assert!(matches!(
                prepared.finish(&provider, parent, &answer),
                Err(FinishError::Provider(Fault::Resource(
                    MemoryError::WorkExceeded
                )))
            ));
            work.charge_work(work.work_remaining() as u64)
                .expect("work is left");
            assert!(matches!(
                prepared.finish(&provider, parent, &answer),
                Err(FinishError::Resource(MemoryError::WorkExceeded))
            ));
            assert_eq!(provider.verified(), 0);
        }
    });
}
