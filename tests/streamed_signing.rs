//! A document that is signed while it is read becomes the document that the
//! operation on the whole document makes, or the refusal names the reason.

#![cfg(all(feature = "xmldsig-sign", feature = "xml-backend-xmloxide"))]

#[path = "support/serial_digests.rs"]
mod serial_digests;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use serial_digests::SerialDigests;
use sha2::{Digest, Sha256};
use xml_sec::XmlBackend;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{
    ManifestProcessing, PolicyViolation, ResourcePolicy, SigningPolicy, StreamingSourceReplay,
    VerificationPolicy,
};
use xml_sec::xmldsig::{
    DigestAlgorithm, DocumentSink, DocumentSource, DsigError, DsigStatus, HmacSigningKey,
    HmacVerificationKey, KeyInfoWriteError, KeyInfoWriter, ManifestBuilder, NotStreamable,
    ObjectBuilder, ObjectContent, ReferenceBuilder, RereadableSource, SignContext,
    SignatureAlgorithm, SignatureBuilder, SigningError, SigningKey, SigningKeyError,
    SigningPublicKeyInfo, SinkError, SourceError, StreamedEdit, StreamedInput, StreamedOutput,
    StreamedSigning, Transform, UriTypeSet, VerifyContext,
};

const SECRET: [u8; 32] = [0x5a; 32];

/// Bytes handed out in pieces, counting how often they are asked for.
struct Bytes {
    /// What each reading returns; the last one repeats.
    readings: Vec<Vec<u8>>,
    piece: usize,
    offset: usize,
    reads: usize,
    restarts: usize,
}

impl Bytes {
    fn new(bytes: &[u8], piece: usize) -> Self {
        Self {
            readings: vec![bytes.to_vec()],
            piece,
            offset: 0,
            reads: 0,
            restarts: 0,
        }
    }
}

impl DocumentSource for Bytes {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        self.reads += 1;
        let rest = &self.readings[self.restarts.min(self.readings.len() - 1)][self.offset..];
        let count = rest.len().min(buffer.len()).min(self.piece);
        buffer[..count].copy_from_slice(&rest[..count]);
        self.offset += count;
        Ok(count)
    }
}

impl RereadableSource for Bytes {
    fn restart(&mut self) -> Result<(), SourceError> {
        self.restarts += 1;
        self.offset = 0;
        Ok(())
    }
}

/// Takes a number of bytes and then fails.
struct Full {
    taken: Vec<u8>,
    room: usize,
}

impl DocumentSink for Full {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        let fitting = bytes.len().min(self.room - self.taken.len());
        self.taken.extend_from_slice(&bytes[..fitting]);
        if fitting < bytes.len() {
            return Err("the disk is full".into());
        }
        Ok(())
    }
}

/// A key that counts how often it is used, and may refuse.
struct Counting {
    key: HmacSigningKey,
    uses: AtomicUsize,
    refuses: bool,
}

impl Counting {
    fn new() -> Self {
        Self {
            key: HmacSigningKey::new(SECRET.to_vec()).expect("test key"),
            uses: AtomicUsize::new(0),
            refuses: false,
        }
    }

    fn uses(&self) -> usize {
        self.uses.load(Ordering::Relaxed)
    }
}

impl SigningKey for Counting {
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        canonical_signed_info: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        self.uses.fetch_add(1, Ordering::Relaxed);
        if self.refuses {
            return Err(SigningKeyError::InvalidKeyDer);
        }
        self.key.sign(algorithm, canonical_signed_info)
    }

    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        self.key.public_key_info()
    }
}

fn canonical(mode: C14nMode, comments: bool) -> Transform {
    Transform::C14n(C14nAlgorithm::new(mode, comments))
}

fn exclusive() -> Transform {
    canonical(C14nMode::Exclusive1_0, false)
}

fn reference(uri: &str, transforms: impl IntoIterator<Item = Transform>) -> ReferenceBuilder {
    transforms.into_iter().fold(
        ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(uri),
        ReferenceBuilder::transform,
    )
}

fn builder(references: impl IntoIterator<Item = ReferenceBuilder>) -> SignatureBuilder {
    references.into_iter().fold(
        SignatureBuilder::new(
            C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
            SignatureAlgorithm::HmacSha256,
        ),
        SignatureBuilder::add_reference,
    )
}

/// A signature of the whole document.
fn enveloped() -> SignatureBuilder {
    builder([reference("", [Transform::Enveloped, exclusive()])])
}

fn policy() -> SigningPolicy {
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy
}

fn resources() -> BTreeMap<String, Vec<u8>> {
    [
        ("http://h/plain".into(), b"plain".to_vec()),
        ("http://h/encoded".into(), b"cGxh\naW4=".to_vec()),
    ]
    .into()
}

/// Runs `sign` with a context for `policy`.
fn with_context<R>(
    key: &dyn SigningKey,
    policy: SigningPolicy,
    parent: Option<&str>,
    sign: impl FnOnce(SignContext<'_>) -> R,
) -> R {
    let resources = resources();
    let context = SignContext::new(key)
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .external_resources(&resources);
    sign(match parent {
        Some(id) => context.start_node_id(id),
        None => context,
    })
}

fn whole(
    xml: &str,
    builder: &SignatureBuilder,
    policy: SigningPolicy,
    parent: Option<&str>,
) -> Result<String, SigningError> {
    with_context(&Counting::new(), policy, parent, |context| {
        context
            .sign_with_builder(xml, builder)
            .map(|signed| signed.output)
    })
}

/// What a refused operation left behind.
#[derive(Debug)]
struct Refused {
    error: SigningError,
    key_uses: usize,
    written: Vec<u8>,
}

/// Signs `document` for an observed sink.
fn observed(
    document: &[u8],
    builder: &SignatureBuilder,
    policy: SigningPolicy,
    parent: Option<&str>,
) -> Result<(Vec<u8>, StreamedSigning), Box<Refused>> {
    let key = Counting::new();
    let mut source = Bytes::new(document, usize::MAX);
    let mut written = Vec::new();
    let outcome = with_context(&key, policy, parent, |context| {
        context.sign_streamed(
            StreamedInput::Once(&mut source),
            builder,
            StreamedOutput::Observed(&mut written),
        )
    });
    match outcome {
        Ok(signing) => {
            assert_eq!(key.uses(), 1);
            Ok((written, signing))
        }
        Err(error) => Err(Box::new(Refused {
            error,
            key_uses: key.uses(),
            written,
        })),
    }
}

/// The ways to hand over a signed document.
#[derive(Clone, Copy, Debug)]
enum Output {
    Observed,
    Staged,
    Edit,
}

/// Signs `xml` for `output` and returns the signed document.
fn handed_over(
    xml: &str,
    policy: SigningPolicy,
    parent: Option<&str>,
    output: Output,
) -> Result<Vec<u8>, Box<Refused>> {
    let key = Counting::new();
    let mut source = xml.as_bytes();
    let mut written = Vec::new();
    let outcome = with_context(&key, policy, parent, |context| {
        let output = match output {
            Output::Observed => StreamedOutput::Observed(&mut written),
            Output::Staged => StreamedOutput::Staged(&mut written),
            Output::Edit => StreamedOutput::Edit,
        };
        context.sign_streamed(StreamedInput::Once(&mut source), &enveloped(), output)
    });
    match (outcome, output) {
        (Ok(signing), Output::Edit) => Ok(applied(xml.as_bytes(), &signing.edit)),
        (Ok(_), Output::Observed | Output::Staged) => Ok(written),
        (Err(error), _) => Err(Box::new(Refused {
            error,
            key_uses: key.uses(),
            written,
        })),
    }
}

/// The refusal of an operation that used no key and wrote nothing.
fn refusal(
    document: &str,
    builder: &SignatureBuilder,
    policy: SigningPolicy,
    parent: Option<&str>,
) -> SigningError {
    let refused = observed(document.as_bytes(), builder, policy, parent)
        .expect_err("the document is not signed");
    assert_eq!(refused.key_uses, 0, "{refused:?}");
    assert!(refused.written.is_empty(), "{refused:?}");
    refused.error
}

fn applied(document: &[u8], edit: &StreamedEdit) -> Vec<u8> {
    let place = |byte| usize::try_from(byte).expect("small");
    assert_eq!(edit.source_length, document.len() as u64);
    assert_eq!(&*edit.source_digest, &*Sha256::digest(document));
    [
        &document[..place(edit.range.start)],
        &edit.replacement,
        &document[place(edit.range.end)..],
    ]
    .concat()
}

/// Asserts that `xml` becomes what the operation on the whole document makes
/// of it, however its bytes arrive and wherever they go.
fn same_as_whole(xml: &str, builder: &SignatureBuilder, parent: Option<&str>) -> String {
    let expected = whole(xml, builder, policy(), parent).expect("the document is signed");
    for piece in [1, 7, usize::MAX] {
        let sign = |output: StreamedOutput<'_>| {
            let mut source = Bytes::new(xml.as_bytes(), piece);
            let signing = with_context(&Counting::new(), policy(), parent, |context| {
                context.sign_streamed(StreamedInput::Rereadable(&mut source), builder, output)
            })
            .expect("the document is signed");
            assert_eq!(source.restarts, 0, "a second reading needs permission");
            assert!(!signing.reread);
            signing
        };
        let (mut published, mut draft) = (Vec::new(), Vec::new());
        sign(StreamedOutput::Observed(&mut published));
        sign(StreamedOutput::Staged(&mut draft));
        let signing = sign(StreamedOutput::Edit);
        for signed in [published, draft, applied(xml.as_bytes(), &signing.edit)] {
            assert_eq!(String::from_utf8(signed).expect("UTF-8"), expected);
        }
    }
    expected
}

fn verify(xml: &str) {
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let resources = resources();
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let context = VerifyContext::new()
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .key(&key)
        .external_resources(&resources);
    let result = context.verify(xml).expect("the document is processed");
    assert_eq!(result.status, DsigStatus::Valid, "{xml}");
    let mut source = xml.as_bytes();
    let read = context
        .verify_streamed(StreamedInput::Once(&mut source))
        .expect("the document is processed");
    assert_eq!(read.result.status, DsigStatus::Valid, "{xml}");
}

const DOCUMENT: &str = "<?xml version='1.0'?>\n<!--c--><?p i?>\n\
     <r xmlns='u:r' xmlns:p='u:p' xml:lang='en'><before ID='before'>1<!--b--></before>\
     <around ID='around' p:q='&lt;&quot;'><p:a ID='inner'/>\u{e9}</around>\
     <after ID='after'><!--a--><p:b p:z='1'>&#13;&lt;</p:b></after>\
     <e ID='encoded'>cGxh<i>aW4</i>=</e><e ID='twice'>Y0d4aGFXND0=</e></r>\n<!--d--><?q?>\n";

/// Every transform that is streamed, for the whole document and its parts, for
/// resources and for parts of the signature itself, wherever that goes.
#[test]
fn a_document_is_signed_as_a_whole_one_is() {
    let inclusive = || canonical(C14nMode::Inclusive1_0, false);
    let whole = builder([
        reference("", [Transform::Enveloped]),
        reference("", [Transform::Enveloped, inclusive()]),
        reference("", [Transform::Enveloped, exclusive()]),
        reference(
            "",
            [
                Transform::Enveloped,
                canonical(C14nMode::Inclusive1_1, false),
            ],
        ),
        reference(
            "#xpointer(/)",
            [
                Transform::Enveloped,
                canonical(C14nMode::Inclusive1_0, true),
            ],
        ),
    ]);
    let parts = builder([
        reference("#before", [exclusive()]),
        reference("#after", [inclusive()]),
        reference("#object", []),
        reference(
            "#xpointer(id('after'))",
            [canonical(C14nMode::Inclusive1_0, true)],
        ),
        reference("#encoded", [Transform::Base64Decode]),
        reference("#twice", [Transform::Base64Decode, Transform::Base64Decode]),
        reference("http://h/plain", []),
        reference("http://h/encoded", [Transform::Base64Decode]),
        reference("#around", [Transform::Enveloped, exclusive()]),
    ])
    .ns_prefix("ds")
    .signature_id("signature")
    .add_object(ObjectBuilder::new(ObjectContent::Text("o<".into())).id("object"));
    for builder in [whole, parts] {
        for parent in [None, Some("around"), Some("inner")] {
            verify(&same_as_whole(DOCUMENT, &builder, parent));
        }
    }
}

/// An empty-element tag is opened, and what the signature inherits there is
/// what its canonical form has.
#[test]
fn an_empty_element_takes_the_signature() {
    for (xml, parent, end) in [
        ("<p:q xmlns:p='u:p'/>", None, "</p:q>"),
        (
            "<r xmlns='u:r' xml:space='preserve'><p:q xmlns:p='u:p' p:a='/>' ID='t' /><!--/>--></r>",
            Some("t"),
            "</p:q><!--/>--></r>",
        ),
        (
            "<r xmlns:p='u:1'><s xmlns:p='u:2' xmlns=''><t ID='t'></t></s></r>",
            Some("t"),
            "</t></s></r>",
        ),
    ] {
        let builder = SignatureBuilder::new(
            C14nAlgorithm::new(C14nMode::Inclusive1_0, false),
            SignatureAlgorithm::HmacSha256,
        )
        .add_reference(reference("", [Transform::Enveloped]));
        let signed = same_as_whole(xml, &builder, parent);
        assert!(signed.ends_with(&format!("</Signature>{end}")), "{signed}");
        verify(&signed);
    }
}

/// The signature is written in the encoding of the document, without another
/// byte order mark, and places are counted in its own bytes.
#[test]
fn a_utf16_document_stays_one() {
    let xml = "<r>\u{1F600}<p:q xmlns:p='u:\u{e9}' ID='t'/>\u{20ac}</r>";
    let expected = whole(xml, &enveloped(), policy(), Some("t")).expect("the document is signed");
    for encode in [u16::to_le_bytes, u16::to_be_bytes] {
        let encoded = |xml: &str| -> Vec<u8> {
            [0xFEFF]
                .into_iter()
                .chain(xml.encode_utf16())
                .flat_map(encode)
                .collect()
        };
        let document = encoded(xml);
        let (signed, signing) =
            observed(&document, &enveloped(), policy(), Some("t")).expect("the document is signed");
        assert_eq!(signed, encoded(&expected));
        assert_eq!(applied(&document, &signing.edit), signed);
        assert_eq!(signing.edit.range.end - signing.edit.range.start, 4);
    }
}

/// Evidence names the elements of the document that were signed.
#[test]
fn signed_elements_are_named() {
    let builder = builder([
        reference("", [Transform::Enveloped]),
        reference("#after", []),
        reference("#object", []),
        reference("http://h/plain", []),
    ])
    .add_object(ObjectBuilder::new(ObjectContent::Text("o".into())).id("object"));
    let (_, signing) =
        observed(DOCUMENT.as_bytes(), &builder, policy(), None).expect("the document is signed");
    let named: Vec<_> = signing
        .references
        .iter()
        .map(|element| {
            element.as_ref().map(|element| {
                let place = |byte| usize::try_from(byte).expect("small");
                &DOCUMENT[place(element.bytes.start)..place(element.bytes.end)]
            })
        })
        .collect();
    assert_eq!(
        named,
        [
            None,
            Some("<after ID='after'><!--a--><p:b p:z='1'>&#13;&lt;</p:b></after>"),
            None,
            None
        ]
    );
}

/// What cannot be signed is refused as in the whole document: an ID that no
/// element or several have, in the document, the signature or both, and a
/// Reference that covers its own signature.
#[test]
fn what_no_one_can_sign_is_refused_alike() {
    let object = || ObjectBuilder::new(ObjectContent::Text("o".into())).id("o");
    let target = |uri: &str| builder([reference(uri, [exclusive()])]);
    for (xml, builder, parent) in [
        ("<r><a/></r>", target("#t"), None),
        ("<r><a ID='t'/><b ID='t'/></r>", target("#t"), None),
        (
            "<r><a ID='o'/></r>",
            target("#o").add_object(object()),
            None,
        ),
        ("<r><a ID='t'/></r>", target("#t"), Some("missing")),
        (
            "<r><a ID='t'/><b ID='p'/><c ID='p'/></r>",
            target("#t"),
            Some("p"),
        ),
        ("<r><a ID='t'/></r>", target(""), None),
        ("<r><a ID='t'/></r>", target("#t"), Some("t")),
        ("<r ID='t'><a ID='p'/></r>", target("#t"), Some("p")),
        ("<r/>", target("#s").signature_id("s"), None),
    ] {
        let expected = whole(xml, &builder, policy(), parent).expect_err(xml);
        let error = refusal(xml, &builder, policy(), parent);
        assert_eq!(error.to_string(), expected.to_string(), "{xml}");
    }
}

/// The template's own ID may not name the place it goes to.
#[test]
fn the_parent_is_not_named_like_a_part_of_the_signature() {
    let builder = enveloped().signature_id("t");
    let error = refusal("<r><a ID='t'/></r>", &builder, policy(), Some("t"));
    assert_eq!(
        error.to_string(),
        refusal("<r/>", &enveloped(), policy(), Some("t")).to_string()
    );
}

fn not_streamable(error: SigningError) -> NotStreamable {
    match error {
        SigningError::NotStreamable(refusal) => refusal,
        error => panic!("{error:?}"),
    }
}

/// A Manifest of the signature matters only if its References are to be
/// digested; those of the document never do.
#[test]
fn a_manifest_to_digest_is_refused() {
    let manifest = ManifestBuilder::new("m")
        .add_reference(reference("#t", [exclusive()]))
        .build_with_policy(&policy())
        .expect("the Manifest is valid");
    let builder = |object: bool| {
        let builder = builder([reference("#t", [exclusive()])]);
        if object {
            builder.add_object(ObjectBuilder::new(ObjectContent::Element(manifest.clone())))
        } else {
            builder
        }
    };
    let xml = "<r><a ID='t'/></r>";
    let mut processing = policy();
    processing.manifest_processing = ManifestProcessing::Process;
    assert_eq!(
        not_streamable(refusal(xml, &builder(true), processing.clone(), None)),
        NotStreamable::Manifest
    );
    let mut ignoring = policy();
    ignoring.manifest_processing = ManifestProcessing::Ignore;
    observed(xml.as_bytes(), &builder(true), ignoring, None).expect("the Manifest is content");
    let foreign = "<r><a ID='t'/><Manifest xmlns='http://www.w3.org/2000/09/xmldsig#'/></r>";
    observed(foreign.as_bytes(), &builder(false), processing, None)
        .expect("the Manifest is content");
}

/// What needs the tree is refused by name before the source is read.
#[test]
fn an_unsuitable_request_reads_nothing() {
    let check = |unsuited: &dyn for<'c> Fn(SignContext<'c>) -> SignContext<'c>,
                 builder: &SignatureBuilder,
                 expected: NotStreamable| {
        let key = Counting::new();
        let mut source = Bytes::new(b"<r/>", usize::MAX);
        let mut draft = Vec::new();
        let error = with_context(&key, policy(), None, |context| {
            unsuited(context).sign_streamed(
                StreamedInput::Rereadable(&mut source),
                builder,
                StreamedOutput::Staged(&mut draft),
            )
        })
        .expect_err("the request is not streamable");
        assert_eq!(not_streamable(error), expected);
        assert_eq!((source.reads, key.uses(), draft.len()), (0, 0, 0));
    };
    let twice = builder([
        reference("", [Transform::Enveloped]),
        reference(
            "",
            [
                Transform::Enveloped,
                exclusive(),
                canonical(C14nMode::Inclusive1_0, false),
            ],
        ),
    ]);
    check(
        &|context| context,
        &twice,
        NotStreamable::Transforms {
            reference: 1,
            algorithm: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315".into(),
        },
    );
    check(
        &|context| context.provider(&SerialDigests),
        &enveloped(),
        NotStreamable::Provider("serial-digests"),
    );
    #[cfg(feature = "xml-backend-roxmltree")]
    for backend in [XmlBackend::Roxmltree, XmlBackend::Differential] {
        check(
            &|context| context.xml_backend(backend),
            &enveloped(),
            NotStreamable::Backend(backend),
        );
    }
}

/// A document with much before or after the place of the signature.
fn long(before: usize, after: usize) -> String {
    format!(
        "<r><a>{}</a><p ID='p'/><b>{}</b></r>",
        "x".repeat(before),
        "y".repeat(after)
    )
}

/// An observed sink gets the document only if all of it is held first, except
/// the `/>` that the signature replaces.
#[test]
fn an_observed_document_fits_in_the_prefix() {
    let xml = long(100_000, 100_000);
    let kept = xml.len() - "/>".len();
    for (prefix, fits) in [(kept, true), (kept - 1, false)] {
        let mut limited = policy();
        limited.resources.max_streamed_prefix_bytes = prefix;
        // It does not help an observed sink to read the source again.
        limited.xml.streaming_source_replay = StreamingSourceReplay::AllowOnce;
        if fits {
            let (signed, _) = observed(xml.as_bytes(), &enveloped(), limited, Some("p"))
                .expect("the document is held");
            verify(&String::from_utf8(signed).expect("UTF-8"));
        } else {
            let error = refusal(&xml, &enveloped(), limited, Some("p"));
            assert!(matches!(
                error,
                SigningError::Policy(PolicyViolation::ResourceLimitExceeded { maximum, .. })
                    if maximum == prefix
            ));
        }
    }
}

fn staged(
    input: StreamedInput<'_>,
    key: &Counting,
    prefix: usize,
    replay: StreamingSourceReplay,
) -> (Result<StreamedSigning, SigningError>, Vec<u8>) {
    let mut limited = policy();
    limited.resources.max_streamed_prefix_bytes = prefix;
    limited.xml.streaming_source_replay = replay;
    let mut draft = Vec::new();
    let outcome = with_context(key, limited, Some("p"), |context| {
        context.sign_streamed(input, &enveloped(), StreamedOutput::Staged(&mut draft))
    });
    (outcome, draft)
}

/// A draft needs room only for what follows the signature. If that does not
/// fit, the source is read again if it can be and the policy permits it.
#[test]
fn a_draft_holds_what_follows_the_signature() {
    let xml = long(200_000, 100_000);
    let expected = whole(&xml, &enveloped(), policy(), Some("p")).expect("the document is signed");
    let tail = xml.len() - xml.find("<b>").expect("the place is there");

    let key = Counting::new();
    let mut source = xml.as_bytes();
    let (outcome, draft) = staged(
        StreamedInput::Once(&mut source),
        &key,
        tail,
        StreamingSourceReplay::Forbid,
    );
    assert!(!outcome.expect("the rest is held").reread);
    assert_eq!(draft, expected.as_bytes());

    for (prefix, replay, rereadable) in [
        (tail - 1, StreamingSourceReplay::Forbid, true),
        (tail - 1, StreamingSourceReplay::AllowOnce, false),
        (tail - 1, StreamingSourceReplay::AllowOnce, true),
        (0, StreamingSourceReplay::AllowOnce, true),
    ] {
        let key = Counting::new();
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        let input = if rereadable {
            StreamedInput::Rereadable(&mut source)
        } else {
            StreamedInput::Once(&mut source)
        };
        let (outcome, draft) = staged(input, &key, prefix, replay);
        match (replay, rereadable) {
            (StreamingSourceReplay::Forbid, _) => assert!(matches!(
                outcome,
                Err(SigningError::Policy(
                    PolicyViolation::SourceReplayForbidden { maximum }
                )) if maximum == prefix
            )),
            (_, false) => assert!(matches!(
                outcome,
                Err(SigningError::SourceReadOnce { maximum }) if maximum == prefix
            )),
            (_, true) => {
                assert!(outcome.expect("the source is read again").reread);
                assert_eq!(draft, expected.as_bytes());
                assert_eq!((source.restarts, key.uses()), (1, 1));
                continue;
            }
        }
        assert_eq!((source.restarts, key.uses()), (0, 0));
    }
}

/// The work limit covers the second reading before the key is used: the draft
/// is not left with a signature and without what follows it.
#[test]
fn the_work_of_a_second_reading_is_admitted_before_the_key_is_used() {
    let xml = long(10, 100_000);
    let sign = |work| {
        let mut limited = policy();
        limited.resources.max_streamed_prefix_bytes = 0;
        limited.resources.max_streaming_work_bytes = work;
        limited.xml.streaming_source_replay = StreamingSourceReplay::AllowOnce;
        let key = Counting::new();
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        let mut draft = Vec::new();
        let outcome = with_context(&key, limited, Some("p"), |context| {
            context.sign_streamed(
                StreamedInput::Rereadable(&mut source),
                &enveloped(),
                StreamedOutput::Staged(&mut draft),
            )
        });
        (outcome, key.uses(), source.restarts, draft)
    };
    let exact = least(policy().resources.max_streaming_work_bytes, |work| {
        sign(work).0.is_ok()
    });
    let (outcome, uses, restarts, draft) = sign(exact);
    assert!(outcome.expect("the work suffices").reread);
    assert_eq!((uses, restarts), (1, 1));
    verify(&String::from_utf8(draft).expect("UTF-8"));

    // Less by up to the whole second reading: the first one succeeds.
    for missing in [1, xml.len()] {
        let (outcome, uses, restarts, draft) = sign(exact - missing);
        let error = outcome.expect_err("the work does not suffice");
        assert!(matches!(error, SigningError::Policy(_)), "{error:?}");
        assert_eq!((uses, restarts), (0, 0), "{missing} missing");
        assert!(xml.as_bytes().starts_with(&draft), "{missing} missing");
    }
}

/// A source with other bytes at its second reading gives no signed document,
/// even if only a comment before the signature differs.
#[test]
fn a_source_that_changes_is_refused() {
    let xml = long(10, 100_000);
    let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
    source
        .readings
        .push(xml.replace("xxxxxxxxxx", "xxx<!---->").into_bytes());
    let key = Counting::new();
    let (outcome, _) = staged(
        StreamedInput::Rereadable(&mut source),
        &key,
        1000,
        StreamingSourceReplay::AllowOnce,
    );
    assert!(matches!(outcome, Err(SigningError::SourceChanged)));
    assert_eq!(key.uses(), 1);
}

/// A source that is longer at its second reading is reported as changed, not
/// as a limit that the document reaches: those are decided before the key is
/// used, for the document that was read then.
#[test]
fn a_source_that_grows_is_reported_as_changed() {
    let xml = long(10, 100_000);
    let grown = xml.replace("xxxxxxxxxx", &"x".repeat(200_000));
    let sign = |document, work, second: &str| {
        let mut limited = policy();
        limited.resources.max_streamed_prefix_bytes = 0;
        limited.resources.max_streamed_document_bytes = document;
        limited.resources.max_streaming_work_bytes = work;
        limited.xml.streaming_source_replay = StreamingSourceReplay::AllowOnce;
        let key = Counting::new();
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        source.readings.push(second.as_bytes().to_vec());
        let mut draft = Vec::new();
        let outcome = with_context(&key, limited, Some("p"), |context| {
            context.sign_streamed(
                StreamedInput::Rereadable(&mut source),
                &enveloped(),
                StreamedOutput::Staged(&mut draft),
            )
        });
        (outcome, key.uses())
    };
    let ample = policy().resources;
    let (documents, works) = (
        ample.max_streamed_document_bytes,
        ample.max_streaming_work_bytes,
    );
    let document = least(documents, |value| sign(value, works, &xml).0.is_ok());
    let work = least(works, |value| sign(documents, value, &xml).0.is_ok());
    for (document, work) in [(documents, works), (document, works), (documents, work)] {
        let (outcome, uses) = sign(document, work, &grown);
        assert!(
            matches!(outcome, Err(SigningError::SourceChanged)),
            "{document} and {work} bytes: {outcome:?}"
        );
        assert_eq!(uses, 1);
    }
}

/// An application that makes the change itself needs no room for the document.
#[test]
fn an_edit_holds_nothing() {
    let xml = long(100_000, 100_000);
    let mut limited = policy();
    limited.resources.max_streamed_prefix_bytes = 0;
    let mut source = xml.as_bytes();
    let signing = with_context(&Counting::new(), limited, Some("p"), |context| {
        context.sign_streamed(
            StreamedInput::Once(&mut source),
            &enveloped(),
            StreamedOutput::Edit,
        )
    })
    .expect("the document is signed");
    let expected = whole(&xml, &enveloped(), policy(), Some("p")).expect("the document is signed");
    assert_eq!(applied(xml.as_bytes(), &signing.edit), expected.as_bytes());
}

/// Nothing is signed or published of a document that is broken at its end or
/// whose key refuses.
#[test]
fn a_failure_publishes_nothing() {
    for broken in ["<r><a/>", "<r><a></r>", "<r/><r/>", "<r a='1' a='2'/>"] {
        let expected = whole(broken, &enveloped(), policy(), None).expect_err(broken);
        let error = refusal(broken, &enveloped(), policy(), None);
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected),
            "{error:?} {expected:?}"
        );
    }

    let mut key = Counting::new();
    key.refuses = true;
    let mut source: &[u8] = b"<r/>";
    let mut written = Vec::new();
    let error = with_context(&key, policy(), None, |context| {
        context.sign_streamed(
            StreamedInput::Once(&mut source),
            &enveloped(),
            StreamedOutput::Observed(&mut written),
        )
    })
    .expect_err("the key refuses");
    assert!(matches!(
        error,
        SigningError::Key(SigningKeyError::InvalidKeyDer)
    ));
    assert_eq!(key.uses(), 1);
    assert_eq!(written, b"");
}

/// A sink that fails ends the operation with its own reason. The key is not
/// used a second time.
#[test]
fn a_sink_that_fails_is_reported() {
    let xml = long(100_000, 10);
    for (room, observed, uses) in [(5, true, 1), (100_100, true, 1), (5, false, 0)] {
        let key = Counting::new();
        let mut source = xml.as_bytes();
        let mut sink = Full {
            taken: Vec::new(),
            room,
        };
        let error = with_context(&key, policy(), Some("p"), |context| {
            let output = if observed {
                StreamedOutput::Observed(&mut sink)
            } else {
                StreamedOutput::Staged(&mut sink)
            };
            context.sign_streamed(StreamedInput::Once(&mut source), &enveloped(), output)
        })
        .expect_err("the sink fails");
        match error {
            SigningError::Destination(error) => {
                assert_eq!(error.to_string(), "the disk is full");
            }
            error => panic!("{error:?}"),
        }
        assert_eq!(sink.taken.len(), room);
        assert_eq!(key.uses(), uses);
    }
}

/// The limits of a tree apply to the signature, not to the document; those of
/// streaming apply to the document and are exact.
#[test]
fn limits_bound_what_they_name() {
    let xml = format!("<r>{}</r>", "<b/>".repeat(5000));
    let mut small = policy();
    small.resources.max_xml_nodes = 100;
    small.resources.max_xml_document_bytes = 5000;
    assert!(matches!(
        whole(&xml, &enveloped(), small.clone(), None),
        Err(SigningError::Policy(_))
    ));
    observed(xml.as_bytes(), &enveloped(), small.clone(), None).expect("no tree is made of it");
    small.resources.max_xml_nodes = 5;
    let error = refusal(&xml, &enveloped(), small, None);
    assert!(matches!(error, SigningError::Policy(_)), "{error:?}");

    let mut limited = policy();
    limited.resources.max_streamed_document_bytes = xml.len() - 1;
    let error = refusal(&xml, &enveloped(), limited, None);
    assert!(matches!(
        error,
        SigningError::Policy(PolicyViolation::ResourceLimit { maximum, .. })
            if maximum == xml.len() - 1
    ));
}

/// The deepest document a policy can admit is signed within the stack of a
/// thread.
#[test]
fn the_deepest_document_is_signed() {
    let mut deepest = policy();
    deepest.resources.max_xml_depth = 256;
    let start: Vec<_> = (0..256)
        .map(|level| format!("<a xmlns:n='u:{level}'>"))
        .collect();
    let xml = start.concat() + &"</a>".repeat(256);
    let (signed, _) =
        observed(xml.as_bytes(), &enveloped(), deepest, None).expect("the document is signed");
    assert!(signed.ends_with(b"</Signature></a>"));
}

/// Whether a verifier with the limits that `limit` sets finds `signed` valid.
fn verified_within(
    signed: &[u8],
    limit: impl FnOnce(&mut ResourcePolicy),
) -> Result<DsigStatus, DsigError> {
    let mut verification = VerificationPolicy::default();
    verification.uris.references = UriTypeSet::ALL;
    limit(&mut verification.resources);
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("test key");
    let resources = resources();
    let mut source = signed;
    VerifyContext::new()
        .policy(verification)
        .xml_backend(XmlBackend::Xmloxide)
        .key(&key)
        .external_resources(&resources)
        .verify_streamed(StreamedInput::Once(&mut source))
        .map(|verification| verification.result.status)
}

/// The limit on one security element admits what a verifier holds with the
/// completed signature: the tags around it as they are written, and before it
/// the start tags open at any place. What is signed under a limit is verified
/// under the same one, and one byte more is refused before the key is used.
#[test]
fn a_completed_signature_fits_the_limit_of_its_verifier() {
    let builder = builder([reference("http://h/plain", [])]);
    let long = format!("<b a='{}'/>", "x".repeat(4000));
    for (xml, exact) in [
        ("<r/>".to_owned(), None),
        ("<r ID='r'></r>".to_owned(), None),
        ("<r\r\n  b = '&lt;'\r\n/>".to_owned(), None),
        (
            "<p:r xmlns:p='u:p' xmlns:q='u:q' xml:lang='en'></p:r >".to_owned(),
            Some(-1),
        ),
        // Longer than the signature, so this tag is the most that is held.
        (format!("<r>{long}</r>"), Some(0)),
    ] {
        let (signed, _) =
            observed(xml.as_bytes(), &builder, policy(), None).expect("no limit is reached");
        let exact = match exact {
            // The elements around the signature are all there is.
            None => signed.len(),
            // The end tags held are written without white space.
            Some(-1) => signed.len() - 1,
            Some(_) => "<r>".len() + long.len(),
        };

        let mut limited = policy();
        limited.resources.max_streamed_element_bytes = exact;
        let (fitting, _) =
            observed(xml.as_bytes(), &builder, limited.clone(), None).expect("it fits");
        assert_eq!(fitting, signed, "{xml}");
        let status = verified_within(&signed, |resources| {
            resources.max_streamed_element_bytes = exact;
        });
        assert_eq!(status.expect("the same limit admits it"), DsigStatus::Valid);

        verified_within(&signed, |resources| {
            resources.max_streamed_element_bytes = exact - 1;
        })
        .expect_err("a verifier holds one byte more");
        limited.resources.max_streamed_element_bytes = exact - 1;
        let error = refusal(&xml, &builder, limited, None);
        assert!(
            matches!(
                error,
                SigningError::Policy(PolicyViolation::ResourceLimit {
                    resource: "retained streamed security element bytes",
                    maximum,
                    actual,
                }) if (maximum, actual) == (exact - 1, exact)
            ),
            "{xml}: {error:?}"
        );
    }
}

/// The least limit up to `fits` that `accepted` holds for.
fn least(mut fits: usize, accepted: impl Fn(usize) -> bool) -> usize {
    let mut refused = 0;
    assert!(accepted(fits), "{fits} is not reached");
    while fits - refused > 1 {
        let middle = refused.midpoint(fits);
        if accepted(middle) {
            fits = middle;
        } else {
            refused = middle;
        }
    }
    fits
}

/// Every limit on the form of a document applies to the signature too: the
/// least one that signs a document is the least one that verifies the result,
/// wherever that goes. A limit asked of the source only would let a signature
/// be handed over that a verifier with the same policy refuses.
#[test]
fn a_signature_is_held_to_the_limits_on_its_form() {
    type Limit = fn(&mut ResourcePolicy) -> &mut usize;
    let limits: [(&str, Limit); 5] = [
        ("markup", |resources| {
            &mut resources.max_streamed_markup_bytes
        }),
        ("element", |resources| {
            &mut resources.max_streamed_element_bytes
        }),
        ("document", |resources| {
            &mut resources.max_streamed_document_bytes
        }),
        ("depth", |resources| &mut resources.max_xml_depth),
        ("namespaces", |resources| {
            &mut resources.max_xml_namespace_bindings
        }),
    ];
    let mut unequal = Vec::new();
    for (xml, parent) in [
        ("<r/>", None),
        ("<r>content</r>", None),
        (
            "<r xmlns:p='u:p'><p:s><t ID='t' xmlns='u:t'/></p:s></r>",
            Some("t"),
        ),
    ] {
        let sign = |policy, output| handed_over(xml, policy, parent, output);
        let signed = sign(policy(), Output::Observed).expect("no limit is reached");
        for (name, limit) in limits {
            let most = *limit(&mut policy().resources);
            let verifies = least(most, |value| {
                let status = verified_within(&signed, |resources| *limit(resources) = value);
                matches!(status, Ok(DsigStatus::Valid))
            });
            let limited = |value| {
                let mut policy = policy();
                *limit(&mut policy.resources) = value;
                policy
            };
            for output in [Output::Observed, Output::Staged, Output::Edit] {
                let signs = least(most, |value| match sign(limited(value), output) {
                    Ok(handed_over) => {
                        assert_eq!(handed_over, signed, "{output:?}, {name} of {xml}");
                        true
                    }
                    Err(_) => false,
                });
                if signs != verifies {
                    unequal.push((xml, name, output, signs, verifies));
                }

                let refused =
                    sign(limited(signs - 1), output).expect_err("one less than the least signs");
                assert!(
                    matches!(refused.error, SigningError::Policy(_)),
                    "{output:?}, {name} of {xml}: {refused:?}"
                );
                assert_eq!(refused.key_uses, 0, "{output:?}, {name} of {xml}");
                match output {
                    // A draft may have the beginning of the document already.
                    Output::Staged => assert!(
                        xml.as_bytes().starts_with(&refused.written),
                        "a refused draft has a signature: {name} of {xml}"
                    ),
                    Output::Observed | Output::Edit => assert!(
                        refused.written.is_empty(),
                        "{output:?} wrote a refused document: {name} of {xml}"
                    ),
                }
            }
        }
    }
    assert!(unequal.is_empty(), "signs, verifies: {unequal:?}");
}

/// The tags that a writer puts into `KeyInfo` are held to the limits too,
/// before the key is used.
#[test]
fn key_information_is_held_to_the_limits_on_its_form() {
    struct Writer(String);

    impl KeyInfoWriter for Writer {
        fn write_key_info(&self, _: &dyn SigningKey) -> Result<String, KeyInfoWriteError> {
            Ok(self.0.clone())
        }
    }

    let tag = format!("<k:n xmlns:k='u:k' a='{}'>", "x".repeat(1000));
    let writer = Writer(format!("{tag}\u{444}</k:n>"));
    let builder = enveloped().key_info(true);
    let sign = |policy| {
        let key = Counting::new();
        let mut source: &[u8] = b"<r/>";
        let mut written = Vec::new();
        let outcome = with_context(&key, policy, None, |context| {
            context.key_info_writer(&writer).sign_streamed(
                StreamedInput::Once(&mut source),
                &builder,
                StreamedOutput::Observed(&mut written),
            )
        });
        (outcome, key.uses(), written)
    };
    let (outcome, uses, signed) = sign(policy());
    outcome.expect("no limit is reached");
    assert_eq!(uses, 1);

    let verified = least(policy().resources.max_streamed_markup_bytes, |value| {
        let status = verified_within(&signed, |resources| {
            resources.max_streamed_markup_bytes = value;
        });
        matches!(status, Ok(DsigStatus::Valid))
    });
    assert!(verified >= tag.len(), "the longest tag is that of KeyInfo");
    for (markup, document, fits) in [
        (verified, signed.len(), true),
        (verified - 1, signed.len(), false),
        (verified, signed.len() - 1, false),
    ] {
        let mut limited = policy();
        limited.resources.max_streamed_markup_bytes = markup;
        limited.resources.max_streamed_document_bytes = document;
        let (outcome, uses, written) = sign(limited);
        if fits {
            outcome.expect("both limits are exact");
            assert_eq!((uses, written), (1, signed.clone()));
        } else {
            let error = outcome.expect_err("a limit is reached");
            assert!(matches!(error, SigningError::Policy(_)), "{error:?}");
            assert_eq!((uses, written.len()), (0, 0));
        }
    }
}

/// The limit on a streamed document admits the signed one, in the bytes of its
/// encoding: nothing is written or returned that a verifier with the same
/// limit refuses.
#[test]
fn a_signed_document_fits_the_limit_of_its_verifier() {
    let utf16 = |xml: &str| -> Vec<u8> {
        [0xFEFF]
            .into_iter()
            .chain(xml.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    for (document, builder) in [
        (b"<r>content</r>".to_vec(), enveloped()),
        (b"<r/>".to_vec(), enveloped()),
        (utf16("<r>content</r>"), enveloped()),
        (utf16("<r/>"), enveloped()),
        // The end tags that the values get take fewer bytes than twice their
        // UTF-8 length.
        (utf16("<r/>"), enveloped().ns_prefix("\u{444}")),
    ] {
        let (signed, _) =
            observed(&document, &builder, policy(), None).expect("no limit is reached");
        let exact = signed.len();
        let status = verified_within(&signed, |resources| {
            resources.max_streamed_document_bytes = exact;
        });
        assert_eq!(status.expect("the limit admits it"), DsigStatus::Valid);

        for (maximum, fits) in [(exact, true), (exact - 1, false)] {
            let mut limited = policy();
            limited.resources.max_streamed_document_bytes = maximum;
            let key = Counting::new();
            let (mut whole, mut draft) = (Vec::new(), Vec::new());
            for output in [
                StreamedOutput::Observed(&mut whole),
                StreamedOutput::Staged(&mut draft),
                StreamedOutput::Edit,
            ] {
                let mut source = document.as_slice();
                let outcome = with_context(&key, limited.clone(), None, |context| {
                    context.sign_streamed(StreamedInput::Once(&mut source), &builder, output)
                });
                match outcome {
                    Ok(signing) => {
                        assert!(fits);
                        assert_eq!(applied(&document, &signing.edit), signed);
                    }
                    Err(SigningError::Policy(PolicyViolation::ResourceLimit {
                        resource: "streamed document bytes",
                        maximum: reported,
                        actual,
                    })) => {
                        assert!(!fits);
                        assert_eq!((reported, actual), (maximum, exact));
                    }
                    Err(error) => panic!("{error:?}"),
                }
            }
            assert_eq!(whole == signed, fits);
            assert_eq!(key.uses(), if fits { 3 } else { 0 });
            if !fits {
                assert!(whole.is_empty(), "an observed sink got nothing");
            }
        }
    }
}
