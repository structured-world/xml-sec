//! A document that is encrypted while it is read becomes the document that the
//! operation on the whole document makes, or the refusal names the reason.

#![cfg(all(feature = "xmlenc", feature = "xml-backend-xmloxide"))]

#[path = "support/miscounting_encryption.rs"]
mod miscounting_encryption;

use std::sync::Arc;

use miscounting_encryption::{Miscount, MiscountingEncryption};
use structured_asn1::memory::{Memory, MemoryAccount};
use xml_sec::policy::{
    DecryptionPolicy, EncryptionPolicy, PolicyViolation, ResourcePolicy, StreamingSourceReplay,
};
use xml_sec::provider::{
    MAX_ENCRYPTION_OVERHEAD, ProviderError, ProviderInputError, default_provider,
};
use xml_sec::xmldsig::{
    DocumentSink, DocumentSource, NotStreamable, RereadableSource, SinkError, SourceError,
    StreamedInput, StreamedOutput,
};
use xml_sec::xmlenc::{
    ChaChaParameters, DataEncryptionAlgorithm as Algorithm, DecryptContext,
    DocumentEncryptionOptions, EncryptedDataBuilder, EncryptedDataType, KekDecryptor,
    KeyWrapAlgorithm, StreamedEncryption, SymmetricKeyDecryptor, XmlEncError,
};
use xml_sec::{ParseError, XmlBackend};

const KEY: [u8; 32] = [0x17; 32];
const PREFIX: &str = "retained streamed document prefix bytes";

/// Bytes handed out in pieces, counting how often they are read again.
struct Bytes {
    /// What each reading returns; the last one repeats.
    readings: Vec<Vec<u8>>,
    piece: usize,
    offset: usize,
    restarts: usize,
}

impl Bytes {
    fn new(bytes: &[u8], piece: usize) -> Self {
        Self {
            readings: vec![bytes.to_vec()],
            piece,
            offset: 0,
            restarts: 0,
        }
    }
}

impl DocumentSource for Bytes {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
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

/// A sink that takes nothing.
struct Full;

impl DocumentSink for Full {
    fn write_bytes(&mut self, _bytes: &[u8]) -> Result<(), SinkError> {
        Err("the disk is full".into())
    }
}

/// Every algorithm, with the parameters it needs.
fn algorithms() -> Vec<(Algorithm, Option<ChaChaParameters>)> {
    let chacha = |counter| {
        Some(ChaChaParameters {
            nonce: Some([3; 12]),
            counter,
            aad: None,
        })
    };
    vec![
        (Algorithm::Aes128Cbc, None),
        (Algorithm::Aes256Cbc, None),
        (Algorithm::Aes128Gcm, None),
        (Algorithm::Aes256Gcm, None),
        (Algorithm::Camellia128Cbc, None),
        (Algorithm::Camellia192Cbc, None),
        (Algorithm::Camellia256Cbc, None),
        #[cfg(feature = "legacy-algorithms")]
        (Algorithm::TripleDesCbc, None),
        #[cfg(feature = "legacy-algorithms")]
        (Algorithm::Aes192Cbc, None),
        #[cfg(feature = "legacy-algorithms")]
        (Algorithm::Aes192Gcm, None),
        (Algorithm::ChaCha20, chacha(Some([1, 0, 0, 0]))),
        (Algorithm::ChaCha20Poly1305, chacha(None)),
    ]
}

/// A builder whose output depends on nothing random.
fn builder() -> EncryptedDataBuilder {
    EncryptedDataBuilder::new(Algorithm::ChaCha20Poly1305)
        .direct_key(KEY)
        .chacha_parameters(ChaChaParameters {
            nonce: Some([3; 12]),
            counter: None,
            aad: None,
        })
        .policy(policy(|_| {}))
        .xml_backend(XmlBackend::Xmloxide)
}

fn policy(change: impl FnOnce(&mut EncryptionPolicy)) -> EncryptionPolicy {
    let mut policy = EncryptionPolicy {
        data_algorithms: Some(algorithms().into_iter().map(|(own, _)| own).collect()),
        ..Default::default()
    };
    change(&mut policy);
    policy
}

type Run = fn(&EncryptedDataBuilder, &[u8], Option<&str>) -> Result<Vec<u8>, XmlEncError>;

fn options(element_id: Option<&str>) -> DocumentEncryptionOptions<'_> {
    DocumentEncryptionOptions { element_id }
}

fn whole(
    builder: &EncryptedDataBuilder,
    xml: &str,
    id: Option<&str>,
) -> Result<String, XmlEncError> {
    builder
        .encrypt_document(xml, options(id))
        .map(|audited| audited.output)
}

fn staged(
    builder: &EncryptedDataBuilder,
    document: &[u8],
    piece: usize,
    id: Option<&str>,
) -> Result<Vec<u8>, XmlEncError> {
    let mut draft = Vec::new();
    let encryption = builder.encrypt_streamed(
        StreamedInput::Once(&mut Bytes::new(document, piece)),
        options(id),
        StreamedOutput::Staged(&mut draft),
    )?;
    assert!(encryption.edit.is_none() && !encryption.reread);
    Ok(draft)
}

/// What an observable sink got, which a refused operation gives nothing.
fn observed(
    builder: &EncryptedDataBuilder,
    document: &[u8],
    id: Option<&str>,
) -> Result<Vec<u8>, XmlEncError> {
    let mut written = Vec::new();
    let outcome = builder.encrypt_streamed(
        StreamedInput::Once(&mut Bytes::new(document, 7)),
        options(id),
        StreamedOutput::Observed(&mut written),
    );
    match outcome {
        Ok(encryption) => {
            assert!(encryption.edit.is_none());
            Ok(written)
        }
        Err(error) => {
            assert_eq!(written, b"", "a refused operation wrote something");
            Err(error)
        }
    }
}

fn edited(
    builder: &EncryptedDataBuilder,
    document: &[u8],
    id: Option<&str>,
) -> Result<Vec<u8>, XmlEncError> {
    let StreamedEncryption { edit, .. } = builder.encrypt_streamed(
        StreamedInput::Once(&mut Bytes::new(document, 7)),
        options(id),
        StreamedOutput::Edit,
    )?;
    let edit = edit.expect("the edit is left to the caller");
    let place = |place: u64| usize::try_from(place).expect("a small document");
    assert_eq!(edit.source_length, document.len() as u64);
    Ok([
        &document[..place(edit.range.start)],
        &edit.replacement,
        &document[place(edit.range.end)..],
    ]
    .concat())
}

/// All outputs get the document the tree makes, however the bytes arrive.
fn same_as_whole(builder: &EncryptedDataBuilder, xml: &str, id: Option<&str>) {
    let expected = whole(builder, xml, id).unwrap_or_else(|error| panic!("{error}: {xml}"));
    let text = |bytes: Result<Vec<u8>, XmlEncError>| {
        String::from_utf8(bytes.unwrap_or_else(|error| panic!("{error}: {xml}"))).expect("UTF-8")
    };
    for piece in [1, 7, 4096] {
        assert_eq!(text(staged(builder, xml.as_bytes(), piece, id)), expected);
    }
    assert_eq!(text(observed(builder, xml.as_bytes(), id)), expected);
    assert_eq!(text(edited(builder, xml.as_bytes(), id)), expected);
}

fn same_refusal(builder: &EncryptedDataBuilder, xml: &str, id: Option<&str>) -> XmlEncError {
    let expected = whole(builder, xml, id).expect_err("the whole document is refused");
    let error = observed(builder, xml.as_bytes(), id).expect_err("so is the stream");
    assert_eq!(error.to_string(), expected.to_string());
    error
}

/// The element or its content is replaced wherever it stands and whatever it
/// holds; an empty-element tag gets an end tag for new content.
#[test]
fn the_tree_makes_the_same_document() {
    let long = format!("<a>{}</a>", "<r k='1>/'>é</r>\n".repeat(3000));
    let documents = [
        "<a/>",
        "<a ></a >",
        "<p:a xmlns:p='urn:p' k=\"/>\" />",
        "<?xml version='1.0'?>\n<!-- c --><a>t&amp;<b/><![CDATA[</a>]]><?pi v?></a>\n<!-- d -->",
        long.as_str(),
    ];
    for encrypted_type in [EncryptedDataType::Element, EncryptedDataType::Content] {
        let builder = builder().encryption_type(encrypted_type);
        for document in documents {
            same_as_whole(&builder, document, None);
        }
        let nested = "<a><b Id='x'/><b ID='y'>1<b/>2</b><q:b xmlns:q='urn:q' id='z' /></a>";
        for id in ["x", "y", "z"] {
            same_as_whole(&builder.clone().id("data"), nested, Some(id));
        }
    }
}

/// Each algorithm frames a plaintext of any length so that it decrypts.
#[test]
fn every_algorithm_encrypts() {
    for (algorithm, parameters) in algorithms() {
        let mut builder = EncryptedDataBuilder::new(algorithm)
            .encryption_type(EncryptedDataType::Content)
            .recipient_aes_kw([0x2c; 16], KeyWrapAlgorithm::AesKw128)
            .policy(policy(|_| {}))
            .xml_backend(XmlBackend::Xmloxide);
        if let Some(parameters) = parameters {
            builder = builder.chacha_parameters(parameters);
        }
        for length in (0..=33).chain([8191, 8192, 8193, 30_000]) {
            let xml = format!("<a>{}</a>", "x".repeat(length));
            let encrypted = staged(&builder, xml.as_bytes(), 4096, None)
                .unwrap_or_else(|error| panic!("{algorithm:?}, {length}: {error}"));
            let encrypted = String::from_utf8(encrypted).expect("UTF-8");
            let resolver = KekDecryptor::new([0x2c; 16]);
            let decrypted = DecryptContext::new(&resolver)
                .policy(DecryptionPolicy {
                    data_algorithms: Some([algorithm].into()),
                    ..Default::default()
                })
                .decrypt_document(&encrypted, None)
                .unwrap_or_else(|error| panic!("{algorithm:?}, {length}: {error}"));
            assert_eq!(decrypted.output, xml, "{algorithm:?}");
        }
    }
}

/// The provider returns one ciphertext whether the plaintext is given whole
/// or in pieces, and says so when there is no memory for the state.
#[test]
fn a_provider_encrypts_in_any_pieces() {
    let provider = default_provider();
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 16, 1 << 20)));
    let plaintext: Vec<u8> = (0..70).collect();
    for (algorithm, parameters) in algorithms() {
        let key = vec![0x31; algorithm.key_len()];
        let parameters = parameters.as_ref().map(ChaChaParameters::borrowed);
        for first in 0..=plaintext.len() {
            let mut state = provider
                .begin_encryption(algorithm, &key, parameters, &memory)
                .expect("the state begins");
            let mut ciphertext = Vec::new();
            for piece in [&plaintext[..first], &plaintext[first..]] {
                let mut output = vec![0; piece.len() + MAX_ENCRYPTION_OVERHEAD];
                let written = state.update(piece, &mut output).expect("it encrypts");
                ciphertext.extend_from_slice(&output[..written]);
            }
            let mut rest = [0; MAX_ENCRYPTION_OVERHEAD];
            let written = state.finalize(&mut rest).expect("it ends");
            ciphertext.extend_from_slice(&rest[..written]);
            let decrypted = provider
                .decrypt_data_with_parameters(algorithm, &key, &ciphertext, parameters)
                .unwrap_or_else(|error| panic!("{algorithm:?} split at {first}: {error}"));
            assert_eq!(decrypted, plaintext, "{algorithm:?} split at {first}");
        }
        let none = Memory::new(Arc::new(MemoryAccount::new(0, 1 << 20)));
        assert!(matches!(
            provider.begin_encryption(algorithm, &key, parameters, &none),
            Err(ProviderError::Resource(_))
        ));
        assert!(matches!(
            provider.begin_encryption(algorithm, &key[1..], parameters, &memory),
            Err(ProviderError::InvalidKeySize { .. })
        ));
    }
}

/// A state writes nothing beyond the buffer it is given.
#[test]
fn a_buffer_too_small_for_the_ciphertext_is_refused() {
    let provider = default_provider();
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 16, 1 << 20)));
    for (algorithm, parameters) in algorithms() {
        let key = vec![0x31; algorithm.key_len()];
        let parameters = parameters.as_ref().map(ChaChaParameters::borrowed);
        let mut state = provider
            .begin_encryption(algorithm, &key, parameters, &memory)
            .expect("the state begins");
        let error = state.update(&[0; 64], &mut [0; 63]).expect_err("no room");
        assert!(
            matches!(
                error,
                ProviderError::InvalidInput(ProviderInputError::PrimitiveInitialization(
                    "ciphertext buffer"
                ))
            ),
            "{algorithm:?}: {error:?}"
        );
    }
}

/// A provider that returns too much or leaves out the tag makes no document.
#[test]
fn a_provider_that_miscounts_is_refused() {
    // ChaCha20-Poly1305: the nonce is a parameter, the tag has 16 octets.
    let whole = "<a/>".len() + 16;
    let piece = "<a/>".len() + MAX_ENCRYPTION_OVERHEAD;
    for (miscount, lengths) in [
        (Miscount::Piece, (piece, piece + 1)),
        (
            Miscount::End,
            (MAX_ENCRYPTION_OVERHEAD, MAX_ENCRYPTION_OVERHEAD + 1),
        ),
        (Miscount::NoEnd, (whole, whole - 16)),
    ] {
        let error = builder()
            .provider(Arc::new(MiscountingEncryption(miscount)))
            .encrypt_streamed(
                StreamedInput::Once(&mut "<a/>".as_bytes()),
                options(None),
                StreamedOutput::Edit,
            )
            .expect_err("the ciphertext has a wrong length");
        assert!(
            matches!(
                error,
                XmlEncError::Provider(ProviderError::InvalidOutputSize { expected, actual, .. })
                    if (expected, actual) == lengths
            ),
            "{error:?}"
        );
    }
}

/// An ID selects one element, or the document is refused.
#[test]
fn the_id_has_to_select_one_element() {
    let error = same_refusal(&builder(), "<a Id='b'/>", Some("a"));
    assert!(matches!(error, XmlEncError::EncryptionTargetNotFound));
    for xml in [
        "<a><b Id='x'/><b Id='x'/></a>",
        "<a><b Id='x'><c id='x'/></b></a>",
    ] {
        let error = same_refusal(&builder(), xml, Some("x"));
        assert!(matches!(error, XmlEncError::AmbiguousEncryptionTarget));
    }
}

/// A document that turns out to be malformed after the element is refused,
/// and an observable sink got nothing.
#[test]
fn a_malformed_document_is_refused() {
    for xml in ["<a><b Id='x'/></c>", "<a><b Id='x'>", "<a><b Id='x'/>"] {
        whole(&builder(), xml, Some("x")).expect_err("the whole document is refused");
        let error = observed(&builder(), xml.as_bytes(), Some("x")).expect_err("so is the stream");
        assert!(matches!(error, XmlEncError::XmlParse(_)), "{error:?}");
    }
}

/// The configuration is checked as for a whole document.
#[test]
fn a_wrong_configuration_is_refused() {
    let other = builder().encryption_type(EncryptedDataType::Other("urn:t".into()));
    same_refusal(&other, "<a/>", None);
    let keyless = EncryptedDataBuilder::new(Algorithm::Aes128Gcm).xml_backend(XmlBackend::Xmloxide);
    same_refusal(&keyless, "<a/>", None);
}

/// Both operations take a plaintext of the allowed length and no longer one.
#[test]
fn the_length_of_the_plaintext_is_limited() {
    let xml = format!("<b><a Id='x'>{}</a></b>", "x".repeat(20_000));
    let length = xml.len() - "<b></b>".len();
    let limited = |maximum| {
        builder().policy(policy(|policy| {
            policy.resources.max_encryption_plaintext_bytes = maximum;
        }))
    };
    same_as_whole(&limited(length), &xml, Some("x"));
    whole(&limited(length - 1), &xml, Some("x")).expect_err("the whole document is refused");
    let error =
        observed(&limited(length - 1), xml.as_bytes(), Some("x")).expect_err("so is the stream");
    assert!(
        matches!(
            &error,
            XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded { maximum, .. })
                if *maximum == length - 1
        ),
        "{error:?}"
    );
}

/// The encrypted document may be as deep as the policy lets a document be.
#[test]
fn the_depth_of_the_result_is_limited() {
    let xml = "<a><b><c Id='x'>1</c></b></a>";
    for encrypted_type in [EncryptedDataType::Element, EncryptedDataType::Content] {
        let mut outcomes = Vec::new();
        for depth in 3..12 {
            let builder = builder()
                .encryption_type(encrypted_type.clone())
                .policy(policy(|policy| policy.resources.max_xml_depth = depth));
            if whole(&builder, xml, Some("x")).is_ok() {
                same_as_whole(&builder, xml, Some("x"));
                outcomes.push(true);
            } else {
                same_refusal(&builder, xml, Some("x"));
                outcomes.push(false);
            }
        }
        assert!(outcomes.contains(&true) && outcomes.contains(&false));
    }
}

/// The key of [`builder`].
fn decryptor() -> SymmetricKeyDecryptor {
    SymmetricKeyDecryptor::with_kind(KEY, Algorithm::ChaCha20Poly1305.key_kind())
}

/// Whether a limit refuses the document. The parser has its own error for the
/// depth.
fn is_limit(error: &XmlEncError) -> bool {
    matches!(
        error,
        XmlEncError::Policy(_) | XmlEncError::XmlParse(ParseError::DepthLimitReached { .. })
    )
}

/// Whether the stream decrypts `encrypted` to `expected` within a limit.
fn decrypts_within(
    encrypted: &[u8],
    expected: &str,
    limit: impl FnOnce(&mut ResourcePolicy),
) -> bool {
    let mut policy = DecryptionPolicy {
        data_algorithms: Some([Algorithm::ChaCha20Poly1305].into()),
        ..Default::default()
    };
    limit(&mut policy.resources);
    let mut decrypted = Vec::new();
    let outcome = DecryptContext::new(&decryptor())
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed(
            StreamedInput::Once(&mut &*encrypted),
            xml_sec::xmlenc::EncryptedDataSelection::Only,
            StreamedOutput::Observed(&mut decrypted),
        );
    match outcome {
        Ok(_) => {
            assert_eq!(decrypted, expected.as_bytes());
            true
        }
        Err(error) if is_limit(&error) => false,
        Err(error) => panic!("no limit refuses this: {error:?}"),
    }
}

/// The least limit up to `fits` that is accepted.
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

/// Documents with the ID of the element to encrypt.
fn documents() -> Vec<(String, Option<&'static str>)> {
    let key = |attributes: &str| {
        let value = "A".repeat(2_000);
        format!(
            "<e:EncryptedKey xmlns:e='http://www.w3.org/2001/04/xmlenc#'{attributes}>\
             <e:CipherData><e:CipherValue>{value}</e:CipherValue></e:CipherData>\
             </e:EncryptedKey>"
        )
    };
    let named = key(" Id='k'");
    let unnamed = key("");
    let derived = "<d:DerivedKey xmlns:d='http://www.w3.org/2009/xmlenc11#'>\
                   <d:DerivedKeyName>n</d:DerivedKeyName></d:DerivedKey>";
    let selected = |xml: &str| (xml.to_owned(), Some("t"));
    vec![
        ("<a/>".into(), None),
        ("<a>content</a>".into(), None),
        selected("<a xmlns:p='u:p' xmlns:q='u:q'><p:s xmlns='u:s'><t Id='t'>1</t><t/></p:s></a>"),
        selected("<p:a xmlns:p='u:p'><p:t Id='t' xmlns:q='u:q'/></p:a>"),
        // Longer than the end tags that follow the encrypted data.
        selected("<a><t Id='t'/><next to='the encrypted data'><is k='another'/></next ></a >"),
        // Keys may belong to the encrypted data wherever they stand.
        selected(&format!("<a><t Id='t'/>{unnamed}</a>")),
        selected(&format!("<a>{unnamed}<t Id='t'/></a>")),
        selected(&format!("<a><t Id='t'/><b>{named}</b>{derived}</a>")),
        selected(&format!("<a><b>{named}</b><t Id='t'/>{derived}</a>")),
        // An ID that selects nothing, once in the plaintext.
        selected(&format!("<a>{named}<t Id='t'/><b Id='k'/><b Id='k'/></a>")),
        selected(&format!("<a>{named}<t Id='t'><b Id='k'/></t></a>")),
        // Text that must not become the end of a CDATA section.
        selected("<a>]]<t Id='t'/>></a>"),
    ]
}

/// Every limit on the form of a document lets a stream encrypt exactly where
/// it lets a stream decrypt the result.
#[test]
fn the_result_is_held_to_the_limits_on_its_form() {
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
    let runs: [(&str, Run); 3] = [
        ("staged", |builder, document, id| {
            staged(builder, document, 7, id)
        }),
        ("observed", observed),
        ("edited", edited),
    ];
    let most = |limit: Limit| *limit(&mut ResourcePolicy::default());
    let mut unequal = Vec::new();
    for encrypted_type in [EncryptedDataType::Element, EncryptedDataType::Content] {
        for (xml, id) in documents() {
            let unlimited = builder().encryption_type(encrypted_type.clone());
            let encrypted = whole(&unlimited, &xml, id).expect("no limit is reached");
            // Only an empty element that got content has an end tag now.
            let decrypted = DecryptContext::new(&decryptor())
                .policy(DecryptionPolicy {
                    data_algorithms: Some([Algorithm::ChaCha20Poly1305].into()),
                    ..Default::default()
                })
                .decrypt_document(&encrypted, None)
                .expect("the document decrypts")
                .output;
            for (name, limit) in limits {
                let decrypts = least(most(limit), |value| {
                    decrypts_within(encrypted.as_bytes(), &decrypted, |resources| {
                        *limit(resources) = value;
                    })
                });
                for (output, run) in runs {
                    let encrypts = least(most(limit), |value| {
                        let limited = unlimited
                            .clone()
                            .policy(policy(|policy| *limit(&mut policy.resources) = value));
                        match run(&limited, xml.as_bytes(), id) {
                            Ok(made) => {
                                assert_eq!(made, encrypted.as_bytes(), "{output}, {name}: {xml}");
                                true
                            }
                            Err(error) if is_limit(&error) => false,
                            Err(error) => panic!("{output}, {name}: {error:?}"),
                        }
                    });
                    if encrypts != decrypts {
                        unequal.push((xml.clone(), name, output, encrypts, decrypts));
                    }
                }
            }
        }
    }
    assert!(unequal.is_empty(), "encrypts, decrypts: {unequal:#?}");
}

/// What an observable sink or the caller gets at the end has to fit in
/// memory; a private draft takes the ciphertext at once.
#[test]
fn what_is_held_is_limited() {
    let xml = format!("<a><b Id='x'>{}</b><c/></a>", "x".repeat(50_000));
    let limited = |maximum| {
        builder().policy(policy(|policy| {
            policy.resources.max_streamed_prefix_bytes = maximum;
        }))
    };
    let expected = whole(&builder(), &xml, Some("x")).expect("the document encrypts");
    let around = "<a><c/></a>".len();
    let draft = staged(&limited(around), xml.as_bytes(), 512, Some("x")).expect("a draft is made");
    assert_eq!(draft, expected.as_bytes());

    let runs: [(Run, usize); 2] = [
        (observed, expected.len()),
        (edited, expected.len() - around),
    ];
    for (run, fits) in runs {
        let made = run(&limited(fits), xml.as_bytes(), Some("x")).expect("it fits");
        assert_eq!(made, expected.as_bytes());
        let error = run(&limited(fits - 1), xml.as_bytes(), Some("x")).expect_err("too long");
        assert!(
            matches!(
                error,
                XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                    resource: PREFIX,
                    maximum,
                }) if maximum == fits - 1
            ),
            "{error:?}"
        );
    }
}

/// The `EncryptedData` is held without its ciphertext, within the limit that
/// decryption has for it.
#[test]
fn the_markup_of_the_encrypted_data_is_limited() {
    let limited = |maximum| {
        builder().policy(policy(|policy| {
            policy.resources.max_streamed_element_bytes = maximum;
        }))
    };
    let expected = whole(&builder(), "<a/>", None).expect("the document encrypts");
    let value = "<xenc:CipherValue>";
    let start = expected.rfind(value).expect("a ciphertext") + value.len();
    let end = expected.rfind("</xenc:CipherValue>").expect("its end");
    let fits = expected.len() - (end - start);
    let runs: [Run; 3] = [
        |builder, document, id| staged(builder, document, 7, id),
        observed,
        edited,
    ];
    for run in runs {
        let made = run(&limited(fits), b"<a/>", None).expect("it fits");
        assert_eq!(made, expected.as_bytes());
        let error = run(&limited(fits - 1), b"<a/>", None).expect_err("too long");
        assert!(
            matches!(
                error,
                XmlEncError::Policy(PolicyViolation::ResourceLimit {
                    resource: "retained streamed security element bytes",
                    maximum,
                    actual,
                }) if (maximum, actual) == (fits - 1, fits)
            ),
            "{error:?}"
        );
    }
}

/// Reading, encrypting and encoding count as work.
#[test]
fn the_total_work_is_limited() {
    let xml = format!("<a>{}</a>", "x".repeat(50_000));
    let limited = |maximum| {
        builder().policy(policy(|policy| {
            policy.resources.max_streaming_work_bytes = maximum;
        }))
    };
    observed(&limited(xml.len() * 6), xml.as_bytes(), None).expect("the work is allowed");
    let error = observed(&limited(xml.len() * 4), xml.as_bytes(), None).expect_err("too much");
    assert!(
        matches!(
            error,
            XmlEncError::Policy(PolicyViolation::ResourceLimit { .. })
        ),
        "{error:?}"
    );
}

/// What follows the element is read again only if the policy permits it, and
/// has to be the same.
#[test]
fn a_long_rest_is_read_again_only_if_permitted() {
    let xml = format!("<a><b Id='x'/>{}</a>", "<r/>".repeat(1000));
    let stage = |replay, source: &mut Bytes| {
        let mut draft = Vec::new();
        builder()
            .policy(policy(|policy| {
                policy.resources.max_streamed_prefix_bytes = 1000;
                policy.xml.streaming_source_replay = replay;
            }))
            .encrypt_streamed(
                StreamedInput::Rereadable(source),
                options(Some("x")),
                StreamedOutput::Staged(&mut draft),
            )
            .map(|encryption| (draft, encryption.reread))
    };

    let mut source = Bytes::new(xml.as_bytes(), 512);
    let error = stage(StreamingSourceReplay::Forbid, &mut source).expect_err("no replay");
    assert!(
        matches!(
            error,
            XmlEncError::Policy(PolicyViolation::SourceReplayForbidden { maximum: 1000 })
        ),
        "{error:?}"
    );
    assert_eq!(source.restarts, 0);

    let mut source = Bytes::new(xml.as_bytes(), 512);
    let (draft, reread) =
        stage(StreamingSourceReplay::AllowOnce, &mut source).expect("it is read again");
    let expected = whole(&builder(), &xml, Some("x")).expect("the document encrypts");
    assert_eq!(String::from_utf8(draft).expect("UTF-8"), expected);
    assert_eq!((source.restarts, reread), (1, true));

    let mut source = Bytes::new(xml.as_bytes(), 512);
    source.readings.push(xml.replacen("<r/>", "<s/>", 1).into());
    let error = stage(StreamingSourceReplay::AllowOnce, &mut source).expect_err("it changed");
    assert!(matches!(error, XmlEncError::SourceChanged), "{error:?}");
}

/// A failing sink is no failure of the encryption.
#[test]
fn a_failing_sink_is_reported_as_such() {
    for output in [
        StreamedOutput::Observed(&mut Full),
        StreamedOutput::Staged(&mut Full),
    ] {
        let error = builder()
            .encrypt_streamed(
                StreamedInput::Once(&mut "<a/>".as_bytes()),
                options(None),
                output,
            )
            .expect_err("the sink fails");
        assert!(matches!(error, XmlEncError::Destination(_)), "{error:?}");
    }
}

/// The plaintext is UTF-8 whatever the encoding of the document (XML
/// Encryption 1.1 section 4.1), which the encrypted data takes.
#[test]
fn the_document_keeps_its_encoding() {
    let utf16 = |text: &str| -> Vec<u8> {
        std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_be_bytes)
            .collect()
    };
    for encrypted_type in [EncryptedDataType::Element, EncryptedDataType::Content] {
        let builder = builder().encryption_type(encrypted_type);
        for xml in ["<a><x Id='x'>é𝄞</x>é</a>", "<a><x Id='x'/></a>"] {
            let expected = whole(&builder, xml, Some("x")).expect("the document encrypts");
            let document = utf16(xml);
            for made in [
                staged(&builder, &document, 3, Some("x")),
                observed(&builder, &document, Some("x")),
                edited(&builder, &document, Some("x")),
            ] {
                assert_eq!(made.expect("the stream encrypts"), utf16(&expected));
            }
        }
    }
}

/// The key of the builder decrypts what a stream made of a document element.
#[test]
fn a_stream_decrypts_what_a_stream_encrypted() {
    let xml = format!("<a>{}</a>", "<r>1</r>".repeat(5000));
    let builder = EncryptedDataBuilder::new(Algorithm::Aes256Gcm)
        .direct_key(KEY)
        .xml_backend(XmlBackend::Xmloxide);
    let encrypted = staged(&builder, xml.as_bytes(), 4096, None).expect("the stream encrypts");
    let mut decrypted = Vec::new();
    DecryptContext::new(&SymmetricKeyDecryptor::new(KEY))
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed(
            StreamedInput::Once(&mut encrypted.as_slice()),
            xml_sec::xmlenc::EncryptedDataSelection::Only,
            StreamedOutput::Observed(&mut decrypted),
        )
        .expect("the stream decrypts");
    assert_eq!(decrypted, xml.as_bytes());
}

/// A provider that encrypts at once only is named, before anything is read.
#[cfg(feature = "aws-lc-fips")]
#[test]
fn a_provider_without_the_capability_is_refused() {
    use xml_sec::provider::{AwsLcFipsProvider, CryptoProvider as _};
    let name = AwsLcFipsProvider.name();
    let mut source = Bytes::new(b"<a/>", 512);
    let error = EncryptedDataBuilder::new(Algorithm::Aes256Gcm)
        .direct_key(KEY)
        .xml_backend(XmlBackend::Xmloxide)
        .provider(Arc::new(AwsLcFipsProvider))
        .encrypt_streamed(
            StreamedInput::Once(&mut source),
            options(None),
            StreamedOutput::Edit,
        )
        .expect_err("the provider encrypts at once only");
    assert!(
        matches!(
            &error,
            XmlEncError::NotStreamable(NotStreamable::Encryption { provider, algorithm })
                if *provider == name && *algorithm == Algorithm::Aes256Gcm.uri()
        ),
        "{error:?}"
    );
    assert_eq!(source.offset, 0);
}

/// Only the selected parser reads the document.
#[test]
fn another_backend_is_refused() {
    for backend in [XmlBackend::Roxmltree, XmlBackend::Differential] {
        if !backend.is_available() {
            continue;
        }
        let error = builder()
            .xml_backend(backend)
            .encrypt_streamed(
                StreamedInput::Once(&mut "<a/>".as_bytes()),
                options(None),
                StreamedOutput::Edit,
            )
            .expect_err("the backend needs a tree");
        assert!(matches!(
            error,
            XmlEncError::NotStreamable(NotStreamable::Backend(refused)) if refused == backend
        ));
    }
}
