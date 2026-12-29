//! A document that is decrypted while it is read becomes the document that the
//! operation on the whole document makes, or the refusal names the reason.

#![cfg(all(feature = "xmlenc", feature = "xml-backend-xmloxide"))]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Cursor;

use xml_sec::XmlBackend;
use xml_sec::policy::{DecryptionPolicy, EncryptionPolicy, PolicyViolation, StreamingSourceReplay};
use xml_sec::provider::CryptoProvider;
use xml_sec::xmldsig::{
    DocumentSink, DocumentSource, NotStreamable, RereadableSource, SinkError, SourceError,
    StreamedInput, StreamedOutput, UriTypeSet,
};
use xml_sec::xmlenc::{
    ChaChaParameters, DataEncryptionAlgorithm, DecryptContext, DecryptionKeyResolver,
    DecryptionStorage, EncryptedDataBuilder, EncryptedDataSelection as Select, EncryptedDataType,
    EncryptedKey, KekDecryptor, KeyWrapAlgorithm, StreamedDecryption, SymmetricKeyDecryptor,
    XmlEncError,
};

const KEY: [u8; 32] = [0x17; 32];
const KEK: [u8; 16] = [0x2c; 16];
const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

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

/// Counts how often a key is asked for.
struct Counting {
    key: Vec<u8>,
    asked: Cell<usize>,
}

impl Counting {
    fn new(key: Vec<u8>) -> Self {
        Self {
            key,
            asked: Cell::new(0),
        }
    }
}

impl DecryptionKeyResolver for Counting {
    fn consults_encrypted_keys(&self) -> bool {
        false
    }

    fn resolve_key(
        &self,
        _provider: &dyn CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.asked.set(self.asked.get() + 1);
        Ok(self.key.clone())
    }
}

fn encrypt(builder: &EncryptedDataBuilder, plaintext: &str) -> String {
    builder
        .encrypt_xml(plaintext)
        .expect("the fixture encrypts")
        .encrypted_data_xml
}

fn builder() -> EncryptedDataBuilder {
    EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm).direct_key(KEY)
}

/// An `EncryptedData` with the given content key.
fn encrypted(plaintext: &str) -> String {
    encrypt(&builder(), plaintext)
}

fn encrypted_as(id: &str, plaintext: &str) -> String {
    encrypt(&builder().id(id), plaintext)
}

/// An `EncryptedData` with the ID `data`, and the `EncryptedKey` it needs
/// taken out of it. The key names the data if `listed`, and has the ID `key`.
fn detached(listed: bool) -> (String, String) {
    let whole = encrypt(
        &EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
            .id("data")
            .recipient_aes_kw(KEK, KeyWrapAlgorithm::AesKw128),
        "<secret/>",
    );
    let start = whole.find("<xenc:EncryptedKey").expect("a wrapped key");
    let end_tag = "</xenc:EncryptedKey>";
    let end = whole.find(end_tag).expect("a wrapped key") + end_tag.len();
    let list = if listed {
        "<xenc:ReferenceList><xenc:DataReference URI=\"#data\"/></xenc:ReferenceList>"
    } else {
        ""
    };
    let key = whole[start..end]
        .replacen(
            "<xenc:EncryptedKey",
            &format!("<xenc:EncryptedKey xmlns:xenc=\"{XENC}\" xmlns:ds=\"{DS}\" Id=\"key\""),
            1,
        )
        .replace(end_tag, &format!("{list}{end_tag}"));
    let data = format!("{}{}", &whole[..start], &whole[end..]);
    (data, key)
}

/// `data` with `info` in the place of its `KeyInfo`.
fn with_key_info(data: &str, info: &str) -> String {
    let end_tag = "</ds:KeyInfo>";
    let start = data.find("<ds:KeyInfo").expect("a KeyInfo");
    let end = data.find(end_tag).expect("a KeyInfo") + end_tag.len();
    format!(
        "{}<ds:KeyInfo xmlns:ds=\"{DS}\">{info}</ds:KeyInfo>{}",
        &data[..start],
        &data[end..]
    )
}

fn retrieval(uri: &str) -> String {
    format!("<ds:RetrievalMethod Type=\"{XENC}EncryptedKey\" URI=\"{uri}\"/>")
}

fn context(resolver: &dyn DecryptionKeyResolver, policy: DecryptionPolicy) -> DecryptContext<'_> {
    DecryptContext::new(resolver)
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
}

/// The outcome of the operation on the whole document.
fn whole(
    context: &DecryptContext<'_>,
    xml: &str,
    selection: Select<'_>,
) -> Result<String, XmlEncError> {
    let audited = match selection {
        Select::Only => context.decrypt_document(xml, None),
        Select::Id(id) => context.decrypt_document(xml, Some(id)),
        Select::OnlyUnder(id) => context.decrypt_document_from_start_node(xml, Some(id)),
        Select::First => context.decrypt_first_document_from_start_node(xml, None),
        Select::FirstUnder(id) => context.decrypt_first_document_from_start_node(xml, Some(id)),
        other => panic!("an unknown selection: {other:?}"),
    };
    audited.map(|audited| audited.output)
}

/// Decrypts `document` for an observed sink. A refusal must have written
/// nothing.
fn observed(
    context: &DecryptContext<'_>,
    document: &[u8],
    piece: usize,
    selection: Select<'_>,
) -> Result<(Vec<u8>, StreamedDecryption), XmlEncError> {
    let mut written = Vec::new();
    let outcome = context.decrypt_streamed(
        StreamedInput::Once(&mut Bytes::new(document, piece)),
        selection,
        StreamedOutput::Observed(&mut written),
    );
    match outcome {
        Ok(decryption) => Ok((written, decryption)),
        Err(error) => {
            assert_eq!(written, b"", "a refused operation wrote something");
            Err(error)
        }
    }
}

/// Three stores.
#[derive(Default)]
struct Storage {
    ciphertext: Cursor<Vec<u8>>,
    plaintext: Cursor<Vec<u8>>,
    rest: Cursor<Vec<u8>>,
}

impl Storage {
    fn lend(&mut self) -> DecryptionStorage<'_> {
        DecryptionStorage {
            ciphertext: &mut self.ciphertext,
            plaintext: &mut self.plaintext,
            rest: &mut self.rest,
        }
    }
}

/// [`observed`], with everything that may be stored in storage.
fn stored(
    context: &DecryptContext<'_>,
    document: &[u8],
    piece: usize,
    selection: Select<'_>,
) -> Result<Vec<u8>, XmlEncError> {
    let mut written = Vec::new();
    let outcome = context.decrypt_streamed_with_storage(
        StreamedInput::Once(&mut Bytes::new(document, piece)),
        selection,
        StreamedOutput::Observed(&mut written),
        Storage::default().lend(),
    );
    if outcome.is_err() {
        assert_eq!(written, b"", "a refused operation wrote something");
    }
    outcome.map(|_| written)
}

/// Both operations make the same document, however the bytes arrive.
fn same_as_whole(resolver: &dyn DecryptionKeyResolver, xml: &str, selection: Select<'_>) -> String {
    same_document(
        &context(resolver, DecryptionPolicy::default()),
        xml,
        selection,
    )
}

fn same_document(context: &DecryptContext<'_>, xml: &str, selection: Select<'_>) -> String {
    let expected = whole(context, xml, selection).expect("the whole document decrypts");
    for piece in [1, 7, 4096] {
        let (written, decryption) = observed(context, xml.as_bytes(), piece, selection)
            .unwrap_or_else(|error| panic!("pieces of {piece}: {error}\n{xml}"));
        assert_eq!(String::from_utf8(written).expect("UTF-8"), expected);
        assert!(decryption.edit.is_none(), "the change was made");

        let decryption = context
            .decrypt_streamed(
                StreamedInput::Once(&mut Bytes::new(xml.as_bytes(), piece)),
                selection,
                StreamedOutput::Edit,
            )
            .expect("the change is returned");
        assert_eq!(applied(xml.as_bytes(), &decryption), expected.as_bytes());

        let written = stored(context, xml.as_bytes(), piece, selection)
            .unwrap_or_else(|error| panic!("stored, pieces of {piece}: {error}\n{xml}"));
        assert_eq!(String::from_utf8(written).expect("UTF-8"), expected);
        let decryption = context
            .decrypt_streamed_with_storage(
                StreamedInput::Once(&mut Bytes::new(xml.as_bytes(), piece)),
                selection,
                StreamedOutput::Edit,
                Storage::default().lend(),
            )
            .expect("the change is returned from storage");
        assert_eq!(applied(xml.as_bytes(), &decryption), expected.as_bytes());
    }
    expected
}

fn applied(document: &[u8], decryption: &StreamedDecryption) -> Vec<u8> {
    let place = |place: u64| usize::try_from(place).expect("a small document");
    let edit = decryption.edit.as_ref().expect("the change to make");
    assert_eq!(edit.source_length, document.len() as u64);
    [
        &document[..place(edit.range.start)],
        &edit.replacement,
        &document[place(edit.range.end)..],
    ]
    .concat()
}

/// Why a document is refused. Where a parser stops, and whether a construct
/// that the plaintext leaves open is closed by what follows it, depends on how
/// much of the document it was given.
fn reason(error: &XmlEncError) -> String {
    let text = error.to_string();
    if matches!(error, XmlEncError::XmlParse(_)) || text.contains("escaped its structural") {
        return "something is not closed where it was opened".into();
    }
    text
}

/// Both operations refuse the document with the same words.
fn same_refusal(
    resolver: &dyn DecryptionKeyResolver,
    xml: &str,
    selection: Select<'_>,
) -> XmlEncError {
    let context = context(resolver, DecryptionPolicy::default());
    let expected = whole(&context, xml, selection).expect_err("the whole document is refused");
    let error = observed(&context, xml.as_bytes(), 7, selection).expect_err("so is the stream");
    assert_eq!(reason(&error), reason(&expected));
    let from_storage =
        stored(&context, xml.as_bytes(), 7, selection).expect_err("so is the stored content");
    assert_eq!(reason(&from_storage), reason(&expected), "stored: {xml}");
    error
}

/// An `EncryptedData` of the XML type `kind` with `plaintext`, which the
/// builder would refuse as XML.
fn unchecked(kind: &str, plaintext: &[u8]) -> String {
    let binary = builder()
        .encrypt_binary(plaintext)
        .expect("the fixture encrypts")
        .encrypted_data_xml;
    binary.replacen(
        "<xenc:EncryptedData",
        &format!("<xenc:EncryptedData Type=\"{XENC}{kind}\""),
        1,
    )
}

fn refusal(
    resolver: &dyn DecryptionKeyResolver,
    xml: &str,
    policy: DecryptionPolicy,
) -> XmlEncError {
    observed(
        &context(resolver, policy),
        xml.as_bytes(),
        usize::MAX,
        Select::Only,
    )
    .expect_err("the document is refused")
}

/// Every content algorithm, with a plaintext on each side of a block.
#[test]
fn every_algorithm_decrypts_as_in_the_whole_document() {
    use DataEncryptionAlgorithm as Algorithm;
    for (algorithm, key) in [
        (Algorithm::Aes128Gcm, 16),
        (Algorithm::Aes256Gcm, 32),
        (Algorithm::ChaCha20Poly1305, 32),
        (Algorithm::ChaCha20, 32),
        (Algorithm::Aes128Cbc, 16),
        (Algorithm::Aes256Cbc, 32),
        (Algorithm::Camellia128Cbc, 16),
        (Algorithm::Camellia192Cbc, 24),
        (Algorithm::Camellia256Cbc, 32),
        #[cfg(feature = "legacy-algorithms")]
        (Algorithm::Aes192Gcm, 24),
        #[cfg(feature = "legacy-algorithms")]
        (Algorithm::Aes192Cbc, 24),
    ] {
        let key = vec![9; key];
        let resolver = Counting::new(key.clone());
        let policy = DecryptionPolicy {
            data_algorithms: Some([algorithm].into()),
            ..Default::default()
        };
        let context = context(&resolver, policy);
        let mut builder = EncryptedDataBuilder::new(algorithm)
            .policy(EncryptionPolicy {
                data_algorithms: Some([algorithm].into()),
                ..Default::default()
            })
            .direct_key(key);
        if algorithm == Algorithm::ChaCha20 {
            builder = builder.chacha_parameters(ChaChaParameters {
                nonce: Some([3; 12]),
                counter: Some([1, 0, 0, 0]),
                aad: None,
            });
        }
        for length in [0, 1, 8, 9, 10, 5000] {
            let plaintext = format!("<p>{}</p>", "x".repeat(length));
            let data = encrypt(&builder, &plaintext);
            let xml =
                format!("<?xml version=\"1.0\"?><a é=\"1\"><b/>{data}<c>&amp;</c></a><!--e-->");
            let expected = same_document(&context, &xml, Select::Only);
            assert!(expected.contains(&plaintext));
        }
    }
}

/// The encrypted element may be the document element, and encrypted content
/// may be several nodes, or none.
#[test]
fn elements_and_content_are_replaced_in_place() {
    let key = SymmetricKeyDecryptor::new(KEY);
    assert_eq!(
        same_as_whole(&key, &encrypted("<only/>"), Select::Only),
        "<only/>"
    );
    for content in ["text<b/>more<!--c-->", "only text", ""] {
        let data = encrypt(
            &builder().encryption_type(EncryptedDataType::Content),
            content,
        );
        let xml = format!("<a>before{data}after</a>");
        assert_eq!(
            same_as_whole(&key, &xml, Select::Only),
            format!("<a>before{content}after</a>")
        );
    }
}

/// The plaintext may use the prefixes that are declared around it, and is
/// refused where it cannot stand.
#[test]
fn the_plaintext_has_to_fit_where_the_data_stood() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let data = |plaintext: &str| unchecked("Element", plaintext.as_bytes());
    let prefixed = data("<p:x/>");
    let xml = format!("<a xmlns:p=\"urn:p\"><b>{prefixed}</b></a>");
    same_as_whole(&key, &xml, Select::Only);

    same_refusal(&key, &format!("<a><b>{prefixed}</b></a>"), Select::Only);
    for malformed in ["<x>", "<x/><y/>", "text", ""] {
        let xml = format!("<a>{}</a>", data(malformed));
        same_refusal(&key, &xml, Select::Only);
    }
}

/// `]]>` may not stand in text (XML 1.0, 2.4), so the plaintext and the text
/// beside it may not form it together, wherever it is divided.
#[test]
fn the_plaintext_forms_no_section_end_with_its_neighbours() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let around = |before: &str, plaintext: &str, after: &str| {
        let data = unchecked("Content", plaintext.as_bytes());
        format!("<a><b>{before}{data}{after}</b></a>")
    };
    for (before, plaintext, after) in [
        ("]]", ">", ""),
        ("x]]", ">x", "x"),
        ("]", "]>", ""),
        ("]", "]", ">"),
        ("]]", "", ">x"),
        ("]", "", "]>"),
        ("", "]]", ">"),
        ("", "]", "]>"),
    ] {
        same_refusal(&key, &around(before, plaintext, after), Select::Only);
    }
    for (before, plaintext, after) in [
        ("]]<!---->", ">", ""),
        ("]]&#32;", ">", ""),
        ("]", ">", ""),
        ("", "]]", "&gt;"),
        ("", "]]", "x>"),
        ("<![CDATA[x]]>", ">", ">"),
        ("]", "<c/>", "]>"),
    ] {
        same_as_whole(&key, &around(before, plaintext, after), Select::Only);
    }
}

/// The plaintext is a whole number of constructs, all of them closed in it.
#[test]
fn the_plaintext_closes_what_it_opens() {
    let key = SymmetricKeyDecryptor::new(KEY);
    for plaintext in [
        "</b><b>",
        "<c>",
        "</c>",
        "<c",
        "<!--",
        "<![CDATA[x",
        "]]>",
        "&#6",
        "&amp",
        "&unknown;",
        "<?xml version=\"1.0\"?><c/>",
        "<!DOCTYPE c><c/>",
        "<c/><c",
        "\u{1}",
    ] {
        for (before, after) in [("", ""), ("x", ";"), ("<!--x-->", "-->")] {
            let data = unchecked("Content", plaintext.as_bytes());
            let xml = format!("<a><b>{before}{data}{after}</b></a>");
            same_refusal(&key, &xml, Select::Only);
        }
    }
    for plaintext in [
        "<![CDATA[<c>&]]>",
        "<![CDATA[]]>",
        "<!--c--><?p i?>",
        "x<c>y<d/></c>z&lt;&#x20;",
        "<c></c><c/>",
        " \r\n\t",
        "é𝄞",
    ] {
        for (before, after) in [("", ""), ("x", "y"), ("<c/>", "<c/>")] {
            let data = unchecked("Content", plaintext.as_bytes());
            let xml = format!("<a><b>{before}{data}{after}</b></a>");
            same_as_whole(&key, &xml, Select::Only);
        }
    }
}

/// An element may have white space beside it, and nothing else.
#[test]
fn an_element_stands_alone() {
    let key = SymmetricKeyDecryptor::new(KEY);
    for (plaintext, fits) in [
        (" <c/>\n", true),
        ("<c><d/>x</c>", true),
        ("x<c/>", false),
        ("<c/>&#120;", false),
        ("<c/><c/>", false),
        (" ", false),
    ] {
        let xml = format!("<a>{}</a>", unchecked("Element", plaintext.as_bytes()));
        if fits {
            same_as_whole(&key, &xml, Select::Only);
        } else {
            same_refusal(&key, &xml, Select::Only);
        }
    }
}

/// White space beside an element may be written as references, also when the
/// text around the encrypted data joins it.
#[test]
fn referenced_white_space_stands_beside_an_element() {
    let key = SymmetricKeyDecryptor::new(KEY);
    for (before, after) in [
        ("]", ""),
        ("x]]", "]>"),
        ("&#93;", "]"),
        ("", ">"),
        ("", ""),
    ] {
        for (plaintext, fits) in [
            ("&#32;<c/>", true),
            ("<c/>&#x20;&#10;", true),
            ("&#9; <c/> &#13;", true),
            ("&#65;<c/>", false),
            ("<c/>&#32;&amp;", false),
        ] {
            let data = unchecked("Element", plaintext.as_bytes());
            let xml = format!("<a>{before}{data}{after}</a>");
            if fits {
                same_as_whole(&key, &xml, Select::Only);
            } else {
                same_refusal(&key, &xml, Select::Only);
            }
        }
    }
}

/// Octets that are no characters are no XML, also when a character is cut off
/// at the end.
#[test]
fn the_plaintext_is_utf8() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let mut long = vec![b'x'; 40_000];
    long.push(0xff);
    for octets in [
        &b"<c>\xff</c>"[..],
        b"<c/>\xe2\x82",
        b"\xf0\x9f\x92x",
        &long,
    ] {
        let xml = format!("<a>{}</a>", unchecked("Content", octets));
        let context = context(&key, DecryptionPolicy::default());
        for outcome in [
            whole(&context, &xml, Select::Only).map(drop),
            observed(&context, xml.as_bytes(), 7, Select::Only).map(drop),
            stored(&context, xml.as_bytes(), 7, Select::Only).map(drop),
        ] {
            let error = outcome.expect_err("this is no UTF-8");
            assert!(matches!(error, XmlEncError::Utf8(_)), "{error:?}");
        }
    }
}

/// Without an XML type there is nothing to put into the document.
#[test]
fn data_without_an_xml_type_is_refused() {
    let data = builder()
        .encrypt_binary(b"octets")
        .expect("the fixture encrypts")
        .encrypted_data_xml;
    let error = same_refusal(
        &SymmetricKeyDecryptor::new(KEY),
        &format!("<a>{data}</a>"),
        Select::Only,
    );
    assert!(matches!(error, XmlEncError::ReplacementRequiresXml));
}

/// Each selection takes the element that the whole-document operation takes.
#[test]
fn selections_take_the_same_element() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let xml = format!(
        "<a><b ID=\"b\">{}</b><c ID=\"c\">{}{}</c></a>",
        encrypted_as("one", "<one/>"),
        encrypted_as("two", "<two/>"),
        encrypted_as("three", "<three/>"),
    );
    for (selection, plaintext) in [
        (Select::Id("two"), "<two/>"),
        (Select::OnlyUnder("b"), "<one/>"),
        (Select::OnlyUnder("three"), "<three/>"),
        (Select::First, "<one/>"),
        (Select::FirstUnder("c"), "<two/>"),
    ] {
        let expected = same_as_whole(&key, &xml, selection);
        assert!(expected.contains(plaintext), "{selection:?}");
    }
    for selection in [Select::Only, Select::OnlyUnder("c")] {
        assert!(matches!(
            same_refusal(&key, &xml, selection),
            XmlEncError::AmbiguousEncryptedData
        ));
    }
    assert!(matches!(
        same_refusal(&key, &xml, Select::Id("four")),
        XmlEncError::EncryptedDataNotFound
    ));
    assert!(matches!(
        same_refusal(&key, "<a><b/></a>", Select::First),
        XmlEncError::EncryptedDataNotFound
    ));
    for selection in [Select::OnlyUnder("d"), Select::FirstUnder("d")] {
        assert!(matches!(
            same_refusal(&key, &xml, selection),
            XmlEncError::SelectedNodeUnavailable { id } if id == "d"
        ));
    }
}

/// An ID that two elements have selects neither, also if the second one comes
/// after the encrypted data.
#[test]
fn a_repeated_id_selects_nothing() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let data = encrypted("<x/>");
    let xml = format!("<a><b ID=\"b\">{data}</b><c ID=\"b\"/></a>");
    assert!(matches!(
        same_refusal(&key, &xml, Select::FirstUnder("b")),
        XmlEncError::SelectedNodeUnavailable { id } if id == "b"
    ));
    let twice = encrypted_as("x", "<x/>");
    assert!(matches!(
        same_refusal(&key, &format!("<a>{twice}{twice}</a>"), Select::Id("x")),
        XmlEncError::AmbiguousEncryptedData
    ));
}

/// An `EncryptedKey` that lists the data, or that the data refers to, is found
/// wherever it stands.
#[test]
fn keys_outside_the_data_are_found_on_both_sides() {
    let kek = KekDecryptor::new(KEK);
    for (listed, info) in [(true, String::new()), (false, retrieval("#key"))] {
        let (data, key) = detached(listed);
        let data = with_key_info(&data, &info);
        for xml in [
            format!("<a><h><k>{key}</k></h><b>{data}</b></a>"),
            format!("<a><b>{data}</b><h><k>{key}</k><l/></h></a>"),
        ] {
            let expected = same_as_whole(&kek, &xml, Select::Only);
            assert!(expected.contains("<secret/>"), "{expected}");
        }
    }
}

/// Two elements with the ID of the key make the reference ambiguous, though
/// only one of them is a key.
#[test]
fn a_reference_to_a_repeated_id_is_refused() {
    let (data, key) = detached(false);
    let data = with_key_info(&data, &retrieval("#key"));
    let xml = format!("<a>{data}{key}<other ID=\"key\"/></a>");
    let kek = KekDecryptor::new(KEK);
    whole(
        &context(&kek, DecryptionPolicy::default()),
        &xml,
        Select::Only,
    )
    .expect_err("the whole document is refused");
    assert!(matches!(
        refusal(&kek, &xml, DecryptionPolicy::default()),
        XmlEncError::NotStreamable(NotStreamable::KeyReference { uri }) if uri == "#key"
    ));
}

/// Key material in an element that is not held is refused by name, and not
/// taken for missing.
#[test]
fn a_reference_to_other_elements_needs_the_tree() {
    let (data, key) = detached(false);
    let data = with_key_info(&data, &retrieval("#around"));
    let xml = format!("<a><k ID=\"around\">{key}</k>{data}</a>");
    assert!(matches!(
        refusal(&KekDecryptor::new(KEK), &xml, DecryptionPolicy::default()),
        XmlEncError::NotStreamable(NotStreamable::KeyReference { uri }) if uri == "#around"
    ));
}

/// `data` with a reference in the place of its only `CipherValue`, and what
/// that held.
fn referring(data: &str, uri: &str, transforms: &str) -> (String, Vec<u8>) {
    let start_tag = "<xenc:CipherValue>";
    let end_tag = "</xenc:CipherValue>";
    let start = data.find(start_tag).expect("a value");
    let end = data.find(end_tag).expect("a value");
    let referring = format!(
        "{}<xenc:CipherReference URI=\"{uri}\">{transforms}</xenc:CipherReference>{}",
        &data[..start],
        &data[end + end_tag.len()..]
    );
    (referring, data[start + start_tag.len()..end].into())
}

fn base64_transform() -> String {
    format!(
        "<xenc:Transforms><ds:Transform xmlns:ds=\"{DS}\" Algorithm=\"{DS}base64\"/></xenc:Transforms>"
    )
}

/// A policy that lets a ciphertext be a resource.
fn external() -> DecryptionPolicy {
    let mut policy = DecryptionPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy
}

/// The `CipherValue` of a key that follows the data is not taken for the
/// ciphertext, which is a resource.
#[test]
fn a_key_after_a_referenced_ciphertext_keeps_its_value() {
    let kek = KekDecryptor::new(KEK);
    for (listed, info) in [(true, String::new()), (false, retrieval("#key"))] {
        let (data, key) = detached(listed);
        let (data, value) = referring(&data, "http://h/c", &base64_transform());
        let data = with_key_info(&data, &info);
        let resources: BTreeMap<String, Vec<u8>> = [("http://h/c".into(), value)].into();
        let context = context(&kek, external()).external_resources(&resources);
        for xml in [
            format!("<a>{data}{key}</a>"),
            format!("<a>{key}{data}</a>"),
            format!("<a><b>{data}</b><b>{key}</b></a>"),
        ] {
            let expected = whole(&context, &xml, Select::Only).expect("the document decrypts");
            let (written, _) = observed(&context, xml.as_bytes(), 7, Select::Only)
                .unwrap_or_else(|error| panic!("{error}: {xml}"));
            assert_eq!(String::from_utf8(written).expect("UTF-8"), expected);
        }
    }
}

/// The document that is made can be streamed under the same policy: its tags
/// and its length are within the limits, also when the ciphertext, which is
/// longer than the plaintext, did not count toward the length of the source.
#[test]
fn the_decrypted_document_is_held_to_the_limits_on_its_form() {
    type Limit = fn(&mut DecryptionPolicy) -> &mut usize;
    let key = SymmetricKeyDecryptor::new(KEY);
    let utf16 = |text: &str| -> Vec<u8> {
        std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let content = format!("<c k='{}'/>é𝄞", "x".repeat(5000));
    let data = encrypt(
        &builder().encryption_type(EncryptedDataType::Content),
        &content,
    );
    let (data, value) = referring(&data, "http://h/c", &base64_transform());
    let resources: BTreeMap<String, Vec<u8>> = [("http://h/c".into(), value)].into();
    let source = format!("<a>{data}</a>");
    let expected = format!("<a>{content}</a>");
    let markup: Limit = |policy| &mut policy.resources.max_streamed_markup_bytes;
    let length: Limit = |policy| &mut policy.resources.max_streamed_document_bytes;
    for (source, expected) in [
        (source.clone().into_bytes(), expected.clone().into_bytes()),
        (utf16(&source), utf16(&expected)),
    ] {
        let limits = [
            (markup, content.len() - "é𝄞".len()),
            (length, expected.len()),
        ];
        for (limit, least) in limits {
            for (value, fits) in [(least, true), (least - 1, false)] {
                let mut policy = external();
                *limit(&mut policy) = value;
                let limited = context(&key, policy).external_resources(&resources);
                let made = observed(&limited, &source, 512, Select::Only);
                let edited = limited.decrypt_streamed(
                    StreamedInput::Once(&mut source.as_slice()),
                    Select::Only,
                    StreamedOutput::Edit,
                );
                if fits {
                    assert_eq!(made.expect("the limit fits").0, expected);
                    edited.expect("the limit fits");
                    continue;
                }
                for error in [
                    made.map(drop).expect_err("one byte too many"),
                    edited.map(drop).expect_err("one byte too many"),
                ] {
                    assert!(matches!(error, XmlEncError::Policy(_)), "{error:?}");
                }
            }
        }
    }
}

/// The ciphertext may be a resource, as it is or in Base64; a part of the
/// document may not.
#[test]
fn a_cipher_reference_to_a_resource_is_taken() {
    let data = encrypted("<x/>");
    let base64 = base64_transform();
    let (referred, value) = referring(&data, "http://h/c", &base64);
    let resources: BTreeMap<String, Vec<u8>> = [("http://h/c".into(), value)].into();
    let key = SymmetricKeyDecryptor::new(KEY);
    let context = context(&key, external()).external_resources(&resources);

    let xml = format!("<a>{referred}</a>");
    let expected = whole(&context, &xml, Select::Only).expect("the whole document decrypts");
    assert_eq!(expected, "<a><x/></a>");
    let (written, _) =
        observed(&context, xml.as_bytes(), 7, Select::Only).expect("the stream decrypts");
    assert_eq!(written, expected.as_bytes());

    for (uri, transforms) in [
        ("#value".to_owned(), base64.clone()),
        (
            "http://h/c".to_owned(),
            base64.replace(
                "</xenc:Transforms>",
                &format!(
                    "<ds:Transform xmlns:ds=\"{DS}\" Algorithm=\"{DS}base64\"/></xenc:Transforms>"
                ),
            ),
        ),
    ] {
        let (referred, _) = referring(&data, &uri, &transforms);
        let xml = format!("<a>{referred}</a>");
        let error =
            observed(&context, xml.as_bytes(), 7, Select::Only).expect_err("the tree is needed");
        assert!(
            matches!(
                &error,
                XmlEncError::NotStreamable(NotStreamable::CipherReference { uri: refused })
                    if *refused == uri
            ),
            "{error}"
        );
    }
}

/// A changed ciphertext releases nothing, not even what comes before it.
#[test]
fn a_wrong_tag_releases_nothing() {
    let data = encrypted("<secret/>");
    let end = data.find("</xenc:CipherValue>").expect("a value");
    // Not the last character: its unused bits must be zero.
    let flipped = if data.as_bytes()[end - 6] == b'A' {
        "B"
    } else {
        "A"
    };
    let changed = format!("{}{flipped}{}", &data[..end - 6], &data[end - 5..]);
    let xml = format!("<a><b/>{changed}</a>");
    let key = SymmetricKeyDecryptor::new(KEY);
    let error = same_refusal(&key, &xml, Select::Only);
    assert!(
        matches!(error, XmlEncError::AeadAuthenticationFailed),
        "{error}"
    );

    // A staged sink has only what stood before the encrypted data.
    let mut staged = Vec::new();
    context(&key, DecryptionPolicy::default())
        .decrypt_streamed(
            StreamedInput::Once(&mut xml.as_bytes()),
            Select::Only,
            StreamedOutput::Staged(&mut staged),
        )
        .expect_err("the tag is wrong");
    assert_eq!(staged, b"<a><b/>");
}

/// What is wrong with the encrypted element is said as for the whole document.
#[test]
fn malformed_data_is_refused_with_the_same_words() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let data = encrypted("<x/>");
    let value = "<xenc:CipherValue>";
    for changed in [
        data.replacen(value, "<xenc:CipherValue>*", 1),
        data.replacen(value, "<xenc:CipherValue><x/>", 1),
        data.replacen(
            value,
            "<xenc:CipherValue></xenc:CipherValue><xenc:CipherValue>",
            1,
        ),
        data.replacen("<xenc:CipherData>", "<x/><xenc:CipherData>", 1),
        data.replacen("aes256-gcm", "aes256-gone", 1),
    ] {
        assert_ne!(changed, data);
        same_refusal(&key, &format!("<a>{changed}</a>"), Select::Only);
    }
    let start = data.find(value).expect("a value") + value.len();
    let end = data.find("</xenc:CipherValue>").expect("a value");
    for replaced in ["", "QUJD"] {
        let changed = format!("{}{replaced}{}", &data[..start], &data[end..]);
        same_refusal(&key, &format!("<a>{changed}</a>"), Select::Only);
    }
}

/// No key is asked for before the whole document was read and found well
/// formed.
#[test]
fn keys_are_asked_for_after_the_end_of_the_document() {
    let counting = Counting::new(KEY.to_vec());
    let data = encrypted("<x/>");
    refusal(
        &counting,
        &format!("<a>{data}</b>"),
        DecryptionPolicy::default(),
    );
    assert_eq!(counting.asked.get(), 0);
    let xml = format!("<a>{data}</a>");
    observed(
        &context(&counting, DecryptionPolicy::default()),
        xml.as_bytes(),
        7,
        Select::Only,
    )
    .expect("the document decrypts");
    assert_eq!(counting.asked.get(), 1);
}

/// The ciphertext counts toward the prefix together with what is held of the
/// document, and exactly the limit fits.
#[test]
fn the_ciphertext_shares_the_limit_of_the_prefix() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let plaintext = format!("<p>{}</p>", "x".repeat(3000));
    let ciphertext = plaintext.len() + 12 + 16;
    let xml = format!("<a>{}</a>", encrypted(&plaintext));
    let around = "<a></a>".len();
    let with_limit = |maximum: usize| {
        let mut policy = DecryptionPolicy::default();
        policy.resources.max_streamed_prefix_bytes = maximum;
        policy
    };
    observed(
        &context(&key, with_limit(ciphertext + around)),
        xml.as_bytes(),
        usize::MAX,
        Select::Only,
    )
    .expect("the limit itself fits");
    for maximum in [ciphertext + around - 1, ciphertext - 1] {
        let error = refusal(&key, &xml, with_limit(maximum));
        assert!(
            matches!(
                &error,
                XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                    resource: "retained streamed document prefix bytes",
                    maximum: reported,
                }) if *reported == maximum
            ),
            "{error:?}"
        );
    }
}

/// The work of the stream is limited, and so is each attempt to decrypt.
#[test]
fn the_total_work_is_limited() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let xml = format!("<a>{}</a>", encrypted("<x/>"));
    let mut policy = DecryptionPolicy::default();
    policy.resources.max_streaming_work_bytes = xml.len();
    let error = refusal(&key, &xml, policy);
    assert!(
        matches!(
            error,
            XmlEncError::Policy(PolicyViolation::ResourceLimit { .. })
        ),
        "{error:?}"
    );
}

/// Not even a draft gets any plaintext of an operation that fails, so what
/// follows the encrypted data has to be held: a source that is read again may
/// turn out to have changed when the plaintext was written.
#[test]
fn a_draft_gets_no_plaintext_before_the_document_is_accepted() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let data = encrypted("<secret/>");
    let xml = format!("<a>{data}{}</a>", "<r/>".repeat(1000));
    let rest = xml.len() - "<a>".len() - data.len();
    let ciphertext = "<secret/>".len() + 12 + 16;
    let stage = |maximum, source: &mut Bytes| {
        let mut policy = DecryptionPolicy::default();
        policy.resources.max_streamed_prefix_bytes = maximum;
        policy.xml.streaming_source_replay = StreamingSourceReplay::AllowOnce;
        let mut draft = Vec::new();
        let outcome = context(&key, policy).decrypt_streamed(
            StreamedInput::Rereadable(source),
            Select::Only,
            StreamedOutput::Staged(&mut draft),
        );
        (String::from_utf8(draft).expect("UTF-8"), outcome)
    };

    let mut source = Bytes::new(xml.as_bytes(), 512);
    let (draft, outcome) = stage(rest + ciphertext, &mut source);
    outcome.expect("the rest is held");
    assert_eq!(draft, format!("<a><secret/>{}</a>", "<r/>".repeat(1000)));
    assert_eq!(source.restarts, 0);

    let mut source = Bytes::new(xml.as_bytes(), 512);
    source.readings.push(xml.replacen("<r/>", "<s/>", 1).into());
    let (draft, outcome) = stage(rest + ciphertext - 1, &mut source);
    assert_eq!(draft, "<a>", "a refused operation wrote plaintext");
    assert_eq!(source.restarts, 0);
    let error = outcome.expect_err("the rest does not fit");
    assert!(
        matches!(
            error,
            XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                resource: "retained streamed document prefix bytes",
                maximum,
            }) if maximum == rest + ciphertext - 1
        ),
        "{error:?}"
    );
}

/// A failing sink is no failure of the decryption.
#[test]
fn a_failing_sink_is_reported_as_such() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let xml = format!("<a>{}</a>", encrypted("<x/>"));
    let error = context(&key, DecryptionPolicy::default())
        .decrypt_streamed(
            StreamedInput::Once(&mut xml.as_bytes()),
            Select::Only,
            StreamedOutput::Observed(&mut Full),
        )
        .expect_err("the sink fails");
    assert!(matches!(error, XmlEncError::Destination(_)), "{error:?}");
}

/// A document in UTF-16 stays in UTF-16.
#[test]
fn the_plaintext_takes_the_encoding_of_the_document() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let utf16 = |text: &str| -> Vec<u8> {
        std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let xml = utf16(&format!("<a>{}</a>", encrypted("<x>é𝄞</x>")));
    let (written, _) = observed(
        &context(&key, DecryptionPolicy::default()),
        &xml,
        3,
        Select::Only,
    )
    .expect("the document decrypts");
    assert_eq!(written, utf16("<a><x>é𝄞</x></a>"));
}

/// Only the selected parser reads the document.
#[test]
fn another_backend_is_refused() {
    let key = SymmetricKeyDecryptor::new(KEY);
    for backend in [XmlBackend::Roxmltree, XmlBackend::Differential] {
        if !backend.is_available() {
            continue;
        }
        let error = DecryptContext::new(&key)
            .xml_backend(backend)
            .decrypt_streamed(
                StreamedInput::Once(&mut "<a/>".as_bytes()),
                Select::Only,
                StreamedOutput::Edit,
            )
            .expect_err("the backend needs a tree");
        assert!(matches!(
            error,
            XmlEncError::NotStreamable(NotStreamable::Backend(refused)) if refused == backend
        ));
    }
}
