//! Backend-neutral XML byte encoding detection and strict transcoding.
//!
//! Disable the default `std` feature for an alloc-only decoder and lexical scanner. The
//! `std::io::Write`-based lexical writer is available only when `std` is enabled.

use alloc::{borrow::Cow, string::String};
use core::ops::Range;

/// Storage strategy for the shared decoder. Resource-aware callers retain their
/// actual allocator and execution domain; ordinary callers retain `Cow<str>`.
#[doc(hidden)]
pub trait DecodeStorage {
    type Text: AsRef<str>;
    type Buffer;
    type Error: From<Error>;
    fn label_error(&self, kind: LabelError, label: &str) -> Self::Error;
    fn charge(&self, bytes: usize) -> Result<(), Self::Error>;
    fn buffer(&self) -> Self::Buffer;
    fn len(&self, buffer: &Self::Buffer) -> usize;
    fn append(&self, buffer: &mut Self::Buffer, text: &str) -> Result<(), Self::Error>;
    fn finish(&self, buffer: Self::Buffer) -> Result<Self::Text, Self::Error>;
    fn replace(
        &self,
        text: Self::Text,
        range: Range<usize>,
        replacement: &str,
    ) -> Result<Self::Text, Self::Error>;
}

/// Encoding failures whose diagnostic retains an input label.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum LabelError {
    Unsupported,
    Forbidden,
    Conflicting,
}

/// Borrowed UTF-8 or a caller-owned transcoding buffer.
#[doc(hidden)]
pub enum Decoded<'a, T> {
    Borrowed(&'a str),
    Owned(T),
}

impl<T: AsRef<str>> AsRef<str> for Decoded<'_, T> {
    fn as_ref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text.as_ref(),
        }
    }
}

pub(crate) struct NativeStorage;

impl DecodeStorage for NativeStorage {
    type Text = String;
    type Buffer = String;
    type Error = Error;
    fn label_error(&self, kind: LabelError, label: &str) -> Error {
        match kind {
            LabelError::Unsupported => Error::UnsupportedEncoding(label.into()),
            LabelError::Forbidden => Error::ForbiddenEncoding(label.into()),
            LabelError::Conflicting => Error::ConflictingEncoding(label.into()),
        }
    }
    fn charge(&self, _: usize) -> Result<(), Error> {
        Ok(())
    }
    fn buffer(&self) -> String {
        String::new()
    }
    fn len(&self, buffer: &String) -> usize {
        buffer.len()
    }
    fn append(&self, buffer: &mut String, text: &str) -> Result<(), Error> {
        buffer.push_str(text);
        Ok(())
    }
    fn finish(&self, buffer: String) -> Result<String, Error> {
        Ok(buffer)
    }
    fn replace(
        &self,
        mut text: String,
        range: Range<usize>,
        replacement: &str,
    ) -> Result<String, Error> {
        text.replace_range(range, replacement);
        Ok(text)
    }
}

fn native_text(text: Decoded<'_, String>) -> Cow<'_, str> {
    match text {
        Decoded::Borrowed(text) => Cow::Borrowed(text),
        Decoded::Owned(text) => Cow::Owned(text),
    }
}

#[path = "lexical.rs"]
pub mod lexical;

/// Failure while converting external bytes into the Unicode XML parser contract.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error<L: core::fmt::Display = String> {
    /// The byte signature selected an encoding that this implementation cannot decode.
    #[error("unsupported XML byte encoding `{0}`")]
    UnsupportedByteEncoding(&'static str),
    /// An encoding label was not recognized.
    #[error("unsupported XML encoding `{0}`")]
    UnsupportedEncoding(L),
    /// The consuming XML format disallows the detected or declared encoding.
    #[error("XML format does not permit encoding `{0}`")]
    ForbiddenEncoding(L),
    /// Resolver metadata, a byte signature, and the XML declaration disagreed.
    #[error("XML byte encoding conflicts with declared or selected encoding `{0}`")]
    ConflictingEncoding(L),
    /// The XML declaration was malformed before parsing could begin.
    #[error("malformed XML encoding declaration: {0}")]
    MalformedDeclaration(&'static str),
    /// The selected decoder rejected malformed input instead of replacing it.
    #[error("XML input contains invalid {0} bytes")]
    InvalidBytes(&'static str),
    /// A BOM-less UTF-16 document did not identify its byte order.
    #[error("BOM-less UTF-16 XML input requires an explicit UTF-16LE or UTF-16BE declaration")]
    MissingUtf16ByteOrder,
    /// A UTF-32 document did not identify its byte order through metadata or its signature.
    #[error("UTF-32 XML input requires a UTF-32LE/UTF-32BE encoding or byte-order signature")]
    MissingUtf32ByteOrder,
    /// A non-UTF-8/UTF-16 entity omitted both external encoding metadata and its declaration.
    #[error("{0} XML input requires an encoding declaration or trusted external encoding metadata")]
    MissingEncodingDeclaration(&'static str),
    /// A UTF-16 code unit was truncated.
    #[error("{0} XML input has an odd byte length")]
    InvalidUtf16Length(&'static str),
    /// A UTF-32 code unit was truncated.
    #[error("{0} XML input byte length is not divisible by four")]
    InvalidUtf32Length(&'static str),
    /// Decoded UTF-8 would exceed the caller's materialization ceiling.
    #[error("decoded XML exceeds the maximum size of {maximum} bytes: at least {actual} bytes")]
    DecodedLimit {
        /// Configured maximum decoded size.
        maximum: usize,
        /// Minimum decoded size required by the input.
        actual: usize,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedEncoding {
    Standard(&'static encoding_rs::Encoding),
    Utf32Le,
    Utf32Be,
    Ascii,
    Registered(IanaSingleByteEncoding),
}

impl SelectedEncoding {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Standard(encoding) => encoding.name(),
            Self::Utf32Le => "UTF-32LE",
            Self::Utf32Be => "UTF-32BE",
            Self::Ascii => "US-ASCII",
            Self::Registered(encoding) => encoding.name(),
        }
    }

    fn is_utf8(self) -> bool {
        matches!(self, Self::Standard(encoding) if encoding == encoding_rs::UTF_8)
    }
}

/// Strict IANA single-byte repertoire shared by XML input and XSLT output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IanaSingleByteEncoding {
    /// ISO-8859-1 (Latin-1).
    Latin1,
    /// ISO-8859-9 (Latin-5).
    Latin5,
    /// ISO-8859-11 Thai encoding.
    Iso8859_11,
    /// TIS-620 Thai encoding.
    Tis620,
}

impl IanaSingleByteEncoding {
    #[must_use]
    /// Return the registered encoding name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Latin1 => "ISO-8859-1",
            Self::Latin5 => "ISO-8859-9",
            Self::Iso8859_11 => "ISO-8859-11",
            Self::Tis620 => "TIS-620",
        }
    }

    #[must_use]
    /// Decode one byte, or return `None` for an undefined mapping.
    pub fn decode_byte(self, byte: u8) -> Option<char> {
        match self {
            Self::Latin1 => Some(char::from(byte)),
            Self::Latin5 => Some(match byte {
                0xD0 => '\u{011E}',
                0xDD => '\u{0130}',
                0xDE => '\u{015E}',
                0xF0 => '\u{011F}',
                0xFD => '\u{0131}',
                0xFE => '\u{015F}',
                _ => char::from(byte),
            }),
            Self::Iso8859_11 | Self::Tis620 => match byte {
                0x00..=0x7F => Some(char::from(byte)),
                0xA0 if self == Self::Iso8859_11 => Some('\u{00A0}'),
                0xA1..=0xDA | 0xE0..=0xFB => char::from_u32(u32::from(byte) + 0x0D60),
                0xDF => Some('\u{0E3F}'),
                _ => None,
            },
        }
    }

    #[must_use]
    /// Encode one character, or return `None` if it is not representable.
    pub fn encode_char(self, character: char) -> Option<u8> {
        match self {
            Self::Latin1 => u8::try_from(u32::from(character)).ok(),
            Self::Latin5 => match character {
                '\u{011E}' => Some(0xD0),
                '\u{0130}' => Some(0xDD),
                '\u{015E}' => Some(0xDE),
                '\u{011F}' => Some(0xF0),
                '\u{0131}' => Some(0xFD),
                '\u{015F}' => Some(0xFE),
                _ => u8::try_from(u32::from(character))
                    .ok()
                    .filter(|byte| !matches!(byte, 0xD0 | 0xDD | 0xDE | 0xF0 | 0xFD | 0xFE)),
            },
            Self::Iso8859_11 | Self::Tis620 => match u32::from(character) {
                value @ 0x00..=0x7F => u8::try_from(value).ok(),
                0xA0 if self == Self::Iso8859_11 => Some(0xA0),
                value @ (0x0E01..=0x0E3A | 0x0E40..=0x0E5B) => u8::try_from(value - 0x0D60).ok(),
                0x0E3F => Some(0xDF),
                _ => None,
            },
        }
    }
}

/// Resolve labels whose IANA meaning differs from WHATWG-compatible decoders.
#[must_use]
pub fn registered_single_byte_encoding(label: &str) -> Option<IanaSingleByteEncoding> {
    if is_latin1_encoding_label(label) {
        return Some(IanaSingleByteEncoding::Latin1);
    }
    if matches_ascii_case(
        label,
        &[
            "iso-ir-148",
            "iso88599",
            "iso-8859-9",
            "iso_8859-9",
            "latin5",
            "csisolatin5",
            "iso_8859-9:1989",
        ],
    ) {
        return Some(IanaSingleByteEncoding::Latin5);
    }
    if matches_ascii_case(label, &["iso8859-11", "iso-8859-11"]) {
        return Some(IanaSingleByteEncoding::Iso8859_11);
    }
    label
        .eq_ignore_ascii_case("tis-620")
        .then_some(IanaSingleByteEncoding::Tis620)
}

/// Return whether a WHATWG label lookup preserves the caller's requested legacy encoding.
///
/// WHATWG redirects many ISO labels to Windows code pages. Callers that promise exact IANA
/// semantics must either implement those repertoires explicitly or reject the redirected label.
#[must_use]
pub fn legacy_label_matches_encoding(
    label: &str,
    encoding: &'static encoding_rs::Encoding,
) -> bool {
    let canonical = encoding.name();
    let Some(code_page) = canonical.strip_prefix("windows-") else {
        return true;
    };
    label.eq_ignore_ascii_case(canonical)
        || label
            .get(2..)
            .is_some_and(|suffix| label[..2].eq_ignore_ascii_case("cp") && suffix == code_page)
        || label
            .get(4..)
            .is_some_and(|suffix| label[..4].eq_ignore_ascii_case("x-cp") && suffix == code_page)
}

/// Decode XML bytes according to XML 1.0 encoding detection rules.
///
/// `explicit_encoding` is trusted resolver metadata. It is checked against the
/// byte signature and XML declaration rather than silently overriding either.
/// UTF-8 input is borrowed when no declaration rewrite is required; other
/// encodings are strictly transcoded and their declaration is normalized.
///
/// # Errors
/// Returns an error for malformed bytes or declarations, unsupported encodings,
/// conflicting metadata, or a missing required byte-order signature.
pub fn decode_xml<'a>(
    bytes: &'a [u8],
    explicit_encoding: Option<&str>,
) -> Result<Cow<'a, str>, Error> {
    decode_xml_bounded(bytes, explicit_encoding, usize::MAX)
}

/// Decode XML while preventing either the transcoded or normalized UTF-8
/// representation from growing beyond `maximum_decoded_bytes`.
///
/// # Errors
/// Returns an error for malformed bytes or declarations, unsupported encodings,
/// conflicting metadata, or a missing required byte-order signature. Returns
/// [`Error::DecodedLimit`] before retaining output beyond the supplied ceiling.
pub fn decode_xml_bounded<'a>(
    bytes: &'a [u8],
    explicit_encoding: Option<&str>,
    maximum_decoded_bytes: usize,
) -> Result<Cow<'a, str>, Error> {
    decode_xml_bounded_inner(
        bytes,
        explicit_encoding,
        maximum_decoded_bytes,
        true,
        |_, _| Ok(()),
        &NativeStorage,
    )
    .map(native_text)
}

/// Decode XML with a format-specific check of detected and declared encodings.
///
/// The guard receives the selected physical decoder name and the declaration
/// label, when present, as borrowed strings. It runs before transcoding and again
/// when a non-ASCII declaration becomes readable, before declaration rewriting.
/// Returning an error prevents parsing; the ordinary decoder remains unrestricted.
///
/// # Errors
/// Returns guard refusals unchanged, decoding/declaration errors, or
/// [`Error::DecodedLimit`] if transcoding or normalization exceeds the ceiling.
pub fn decode_xml_bounded_with_encoding_guard(
    bytes: &[u8],
    maximum_decoded_bytes: usize,
    guard: impl Fn(&str, Option<&str>) -> Result<(), Error>,
) -> Result<Cow<'_, str>, Error> {
    decode_xml_bounded_inner(
        bytes,
        None,
        maximum_decoded_bytes,
        true,
        guard,
        &NativeStorage,
    )
    .map(native_text)
}

/// Decode through the same grammar using caller-owned fallible storage.
#[doc(hidden)]
pub fn decode_xml_in<'a, S: DecodeStorage>(
    bytes: &'a [u8],
    maximum_decoded_bytes: usize,
    guard: impl Fn(&str, Option<&str>) -> Result<(), S::Error>,
    storage: &S,
) -> Result<Decoded<'a, S::Text>, S::Error> {
    decode_xml_bounded_inner(bytes, None, maximum_decoded_bytes, true, guard, storage)
}

/// Detect XML-media-type text encoding without changing the included text's declaration.
///
/// `XInclude` `parse="text"` uses XML encoding detection for XML media types, but includes the
/// decoded characters as text rather than reparsing or rewriting an XML declaration.
///
/// # Errors
/// Returns encoding/declaration errors as in [`decode_xml`] or
/// [`Error::DecodedLimit`] when the decoded text exceeds the ceiling.
pub fn decode_xml_text_bounded<'a>(
    bytes: &'a [u8],
    explicit_encoding: Option<&str>,
    maximum_decoded_bytes: usize,
) -> Result<Cow<'a, str>, Error> {
    decode_xml_bounded_inner(
        bytes,
        explicit_encoding,
        maximum_decoded_bytes,
        false,
        |_, _| Ok(()),
        &NativeStorage,
    )
    .map(native_text)
}

fn decode_xml_bounded_inner<'a, S: DecodeStorage>(
    bytes: &'a [u8],
    explicit_encoding: Option<&str>,
    maximum_decoded_bytes: usize,
    normalize_declaration: bool,
    encoding_guard: impl Fn(&str, Option<&str>) -> Result<(), S::Error>,
    storage: &S,
) -> Result<Decoded<'a, S::Text>, S::Error> {
    // Admission precedes declaration detection, label lookup and UTF validation,
    // including their malformed-input paths. Transcoding/output work is separate.
    storage.charge(bytes.len())?;
    let selection =
        EncodingSelection::from_head(bytes, explicit_encoding, &encoding_guard, storage)?;
    let selected = selection.selected;
    let decoded = decode_selected_in(
        &bytes[selection.bom_len()..],
        selected,
        maximum_decoded_bytes,
        storage,
    )?;
    storage.charge(decoded.as_ref().len())?;
    let declaration = selection.check_declaration(decoded.as_ref(), &encoding_guard, storage)?;

    if normalize_declaration && !selected.is_utf8() {
        return normalize_encoding_declaration(
            decoded,
            declaration,
            maximum_decoded_bytes,
            storage,
        );
    }
    Ok(decoded)
}

/// How a document's bytes become characters, decided from its first bytes.
#[derive(Clone, Copy)]
pub(crate) struct EncodingSelection {
    pub(crate) selected: SelectedEncoding,
    /// What the first bytes show by themselves, with the length of their BOM.
    physical: Option<(SelectedEncoding, usize)>,
    explicit: bool,
}

impl EncodingSelection {
    /// Selects from `head`, which holds the whole XML declaration if an
    /// ASCII-compatible document has one.
    pub(crate) fn from_head<S: DecodeStorage>(
        head: &[u8],
        explicit_encoding: Option<&str>,
        encoding_guard: &impl Fn(&str, Option<&str>) -> Result<(), S::Error>,
        storage: &S,
    ) -> Result<Self, S::Error> {
        let physical = physical_encoding(head)?;
        let ascii_declaration = if physical.is_none() {
            declaration_from_ascii_bytes(head)?
        } else {
            None
        };
        let explicit_utf16 = explicit_encoding.is_some_and(is_generic_utf16);
        let explicit_utf32 = explicit_encoding.is_some_and(is_generic_utf32);
        let explicit = explicit_encoding
            .filter(|_| !explicit_utf16 && !explicit_utf32)
            .map(|label| parse_encoding_in(label, storage))
            .transpose()?;
        if explicit_utf16
            && !physical
                .is_some_and(|(encoding, bom_len)| is_utf16_encoding(encoding) && bom_len > 0)
        {
            // XML 1.0 section 4.3.3 requires an entity labeled as generic UTF-16 to begin with a
            // BOM; a declaration discovered after decoding cannot replace that byte-order
            // signature. https://www.w3.org/TR/xml/#charencoding
            return Err(Error::MissingUtf16ByteOrder.into());
        }
        if explicit_utf32 && !physical.is_some_and(|(encoding, _)| is_utf32_encoding(encoding)) {
            return Err(Error::MissingUtf32ByteOrder.into());
        }
        let declared_before_decode = ascii_declaration
            .as_ref()
            .map(|(_, label)| parse_encoding_in(label, storage))
            .transpose()?;
        let selected = explicit
            .or(physical.map(|(encoding, _)| encoding))
            .or(declared_before_decode)
            .unwrap_or(SelectedEncoding::Standard(encoding_rs::UTF_8));

        if let Some((physical, _)) = physical
            && !encodings_compatible(selected, physical, true)
        {
            return Err(storage.label_error(LabelError::Conflicting, selected.name()));
        }
        if let Some(declared) = declared_before_decode
            && !encodings_compatible(selected, declared, false)
        {
            return Err(storage.label_error(LabelError::Conflicting, declared.name()));
        }
        encoding_guard(
            selected.name(),
            ascii_declaration.as_ref().map(|(_, label)| *label),
        )?;
        Ok(Self {
            selected,
            physical,
            explicit: explicit_encoding.is_some(),
        })
    }

    pub(crate) fn bom_len(&self) -> usize {
        self.physical.map_or(0, |(_, bom_len)| bom_len)
    }

    /// Checks the declaration `decoded` starts with, if any, against the
    /// selection, and returns where its encoding label stands.
    pub(crate) fn check_declaration<S: DecodeStorage>(
        &self,
        decoded: &str,
        encoding_guard: &impl Fn(&str, Option<&str>) -> Result<(), S::Error>,
        storage: &S,
    ) -> Result<Option<Range<usize>>, S::Error> {
        let declaration = declaration_from_text(decoded)?;
        if self.physical.is_some() {
            encoding_guard(
                self.selected.name(),
                declaration.as_ref().map(|range| &decoded[range.clone()]),
            )?;
        }
        if !self.explicit
            && declaration.is_none()
            && self.physical.is_some_and(|(encoding, bom_len)| {
                is_utf32_encoding(encoding) || (bom_len == 0 && is_utf16_encoding(encoding))
            })
        {
            // XML 1.0 section 4.3.3 permits declarationless entities only for UTF-8 and UTF-16. A
            // UTF-32 BOM identifies byte order but does not make UTF-32 one of those two
            // exceptions. https://www.w3.org/TR/xml/#charencoding
            return Err(if self
                .physical
                .is_some_and(|(encoding, _)| is_utf32_encoding(encoding))
            {
                Error::MissingEncodingDeclaration("UTF-32")
            } else {
                Error::MissingUtf16ByteOrder
            }
            .into());
        }
        if let Some(range) = &declaration {
            let label = &decoded[range.clone()];
            validate_declared_encoding(label, self.selected, self.physical, storage)?;
        }
        Ok(declaration)
    }
}

fn validate_declared_encoding<S: DecodeStorage>(
    label: &str,
    selected: SelectedEncoding,
    physical: Option<(SelectedEncoding, usize)>,
    storage: &S,
) -> Result<(), S::Error> {
    if is_generic_utf16(label) {
        let has_utf16_bom = physical.is_some_and(|(encoding, bom_len)| {
            bom_len > 0
                && matches!(encoding, SelectedEncoding::Standard(value)
                    if value == encoding_rs::UTF_16LE || value == encoding_rs::UTF_16BE)
        });
        if !has_utf16_bom {
            return Err(Error::MissingUtf16ByteOrder.into());
        }
    } else if is_generic_utf32(label) {
        if !physical.is_some_and(|(encoding, _)| is_utf32_encoding(encoding)) {
            return Err(Error::MissingUtf32ByteOrder.into());
        }
    } else {
        let declared = parse_encoding_in(label, storage)?;
        if !encodings_compatible(selected, declared, false) {
            return Err(storage.label_error(LabelError::Conflicting, label));
        }
    }
    Ok(())
}

fn normalize_encoding_declaration<'a, S: DecodeStorage>(
    decoded: Decoded<'a, S::Text>,
    declaration: Option<Range<usize>>,
    maximum_decoded_bytes: usize,
    storage: &S,
) -> Result<Decoded<'a, S::Text>, S::Error> {
    if let Some(range) = declaration {
        let normalized_len = decoded
            .as_ref()
            .len()
            .saturating_sub(range.len())
            .saturating_add("UTF-8".len());
        if normalized_len > maximum_decoded_bytes {
            return Err(Error::DecodedLimit {
                maximum: maximum_decoded_bytes,
                actual: normalized_len,
            }
            .into());
        }
        return Ok(Decoded::Owned(match decoded {
            Decoded::Owned(text) => storage.replace(text, range, "UTF-8")?,
            Decoded::Borrowed(text) => {
                let mut buffer = storage.buffer();
                storage.append(&mut buffer, &text[..range.start])?;
                storage.append(&mut buffer, "UTF-8")?;
                storage.append(&mut buffer, &text[range.end..])?;
                storage.finish(buffer)?
            }
        }));
    }
    Ok(decoded)
}

/// Decode a non-XML text resource using an explicit character encoding.
///
/// # Errors
/// Returns an error for unsupported encodings, invalid bytes, or missing or
/// conflicting byte-order signatures.
pub fn decode_text<'a>(bytes: &'a [u8], encoding: &str) -> Result<Cow<'a, str>, Error> {
    decode_text_bounded(bytes, encoding, usize::MAX)
}

/// Decode a non-XML text resource under a retained-byte ceiling.
///
/// # Errors
/// Returns decoding errors as in [`decode_text`] or [`Error::DecodedLimit`]
/// before retaining text beyond `maximum_decoded_bytes`.
pub fn decode_text_bounded<'a>(
    bytes: &'a [u8],
    encoding: &str,
    maximum_decoded_bytes: usize,
) -> Result<Cow<'a, str>, Error> {
    if is_generic_utf16(encoding) {
        // RFC 2781 section 3.3 requires a byte-order signature when the generic UTF-16
        // label is used. Consume that signature before exposing text to the caller.
        // https://www.rfc-editor.org/rfc/rfc2781.html#section-3.3
        if let Some(payload) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            return decode_selected(
                payload,
                SelectedEncoding::Standard(encoding_rs::UTF_16LE),
                maximum_decoded_bytes,
            );
        }
        if let Some(payload) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            return decode_selected(
                payload,
                SelectedEncoding::Standard(encoding_rs::UTF_16BE),
                maximum_decoded_bytes,
            );
        }
        return Err(Error::MissingUtf16ByteOrder);
    }
    let selected = parse_encoding(encoding)?;
    let bytes = match selected {
        // XInclude 1.0 section 4.3 retains an initial U+FEFF for explicit-endian text;
        // only generic UTF-16 treats it as a BOM. The opposite-order signature is invalid.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
        SelectedEncoding::Standard(value) if value == encoding_rs::UTF_16LE => {
            if bytes.starts_with(&[0xFE, 0xFF]) {
                return Err(Error::ConflictingEncoding(selected.name().into()));
            }
            bytes
        }
        SelectedEncoding::Standard(value) if value == encoding_rs::UTF_16BE => {
            if bytes.starts_with(&[0xFF, 0xFE]) {
                return Err(Error::ConflictingEncoding(selected.name().into()));
            }
            bytes
        }
        // XInclude 1.0 section 4.3 uses this signature to identify UTF-8, not as included text.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
        SelectedEncoding::Standard(value) if value == encoding_rs::UTF_8 => {
            bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
        }
        _ => bytes,
    };
    decode_selected(bytes, selected, maximum_decoded_bytes)
}

fn physical_encoding(bytes: &[u8]) -> Result<Option<(SelectedEncoding, usize)>, Error> {
    let prefix = bytes.get(..4).unwrap_or(bytes);
    // XML 1.0 Appendix F defines UCS-4 BOMs and initial `<` signatures. The two
    // unusual octet orders are recognized but intentionally unsupported.
    // https://www.w3.org/TR/xml/#sec-guessing
    match prefix {
        [0x00, 0x00, 0xFE, 0xFF] => return Ok(Some((SelectedEncoding::Utf32Be, 4))),
        [0xFF, 0xFE, 0x00, 0x00] => return Ok(Some((SelectedEncoding::Utf32Le, 4))),
        [0x00, 0x00, 0x00, b'<'] => return Ok(Some((SelectedEncoding::Utf32Be, 0))),
        [b'<', 0x00, 0x00, 0x00] => return Ok(Some((SelectedEncoding::Utf32Le, 0))),
        [0x00, 0x00, 0xFF, 0xFE]
        | [0xFE, 0xFF, 0x00, 0x00]
        | [0x00, 0x00, b'<', 0x00]
        | [0x00, b'<', 0x00, 0x00] => {
            return Err(Error::UnsupportedByteEncoding("UTF-32 unusual byte order"));
        }
        _ => {}
    }
    if prefix == [0x4C, 0x6F, 0xA7, 0x94] {
        return Err(Error::UnsupportedByteEncoding("EBCDIC"));
    }
    if let Some((encoding, length)) = encoding_rs::Encoding::for_bom(bytes) {
        return Ok(Some((SelectedEncoding::Standard(encoding), length)));
    }
    Ok(match prefix {
        [0x00, b'<', 0x00, b'?'] => Some((SelectedEncoding::Standard(encoding_rs::UTF_16BE), 0)),
        [b'<', 0x00, b'?', 0x00] => Some((SelectedEncoding::Standard(encoding_rs::UTF_16LE), 0)),
        _ => None,
    })
}

fn parse_encoding(label: &str) -> Result<SelectedEncoding, Error> {
    parse_encoding_in(label, &NativeStorage)
}

fn parse_encoding_in<S: DecodeStorage>(
    label: &str,
    storage: &S,
) -> Result<SelectedEncoding, S::Error> {
    if matches_ascii_case(label, &["utf-32le", "utf32le"]) {
        return Ok(SelectedEncoding::Utf32Le);
    }
    if matches_ascii_case(label, &["utf-32be", "utf32be"]) {
        return Ok(SelectedEncoding::Utf32Be);
    }
    if matches_ascii_case(label, &["us-ascii", "ascii"]) {
        return Ok(SelectedEncoding::Ascii);
    }
    // The IANA-registered labels below name the same ISO-8859-1 repertoire;
    // WHATWG-style lookup would incorrectly map them to Windows-1252. `latin-1`
    // is retained as the already-supported punctuation variant.
    // https://www.iana.org/assignments/character-sets/character-sets.xhtml
    if let Some(encoding) = registered_single_byte_encoding(label) {
        return Ok(SelectedEncoding::Registered(encoding));
    }
    // `encoding_rs` exposes some registered ISO repertoires directly (including
    // ISO-8859-2). Reject only lookups whose canonical result proves that the
    // requested IANA label was redirected to a Windows extension with different C1 bytes.
    // XML 1.0 section 4.3.3 requires registered labels to retain their IANA meaning.
    // https://www.w3.org/TR/xml/#charencoding
    // XInclude 1.0 sections 4.2-4.3 make an unsupported text encoding a resource error.
    // Decoder-only WHATWG labels must therefore not select the replacement decoder.
    // https://www.w3.org/TR/xinclude/#text_included
    let encoding = encoding_rs::Encoding::for_label_no_replacement(label.as_bytes())
        .ok_or_else(|| storage.label_error(LabelError::Unsupported, label))?;
    if !legacy_label_matches_encoding(label, encoding) {
        return Err(storage.label_error(LabelError::Unsupported, label));
    }
    Ok(SelectedEncoding::Standard(encoding))
}

/// Return whether `label` selects strict ISO-8859-1 semantics.
///
/// This intentionally does not use WHATWG label matching, which maps these
/// XML encoding names to Windows-1252 instead of the registered repertoire.
#[must_use]
pub fn is_latin1_encoding_label(label: &str) -> bool {
    matches_ascii_case(
        label,
        &[
            "iso_8859-1:1987",
            "iso-ir-100",
            "iso_8859-1",
            "iso-8859-1",
            "latin1",
            "latin-1",
            "l1",
            "ibm819",
            "cp819",
            "csisolatin1",
        ],
    )
}

fn decode_selected(
    bytes: &[u8],
    encoding: SelectedEncoding,
    maximum: usize,
) -> Result<Cow<'_, str>, Error> {
    decode_selected_in(bytes, encoding, maximum, &NativeStorage).map(native_text)
}

fn decode_selected_in<'a, S: DecodeStorage>(
    bytes: &'a [u8],
    encoding: SelectedEncoding,
    maximum: usize,
    storage: &S,
) -> Result<Decoded<'a, S::Text>, S::Error> {
    if matches!(
        encoding,
        SelectedEncoding::Utf32Le | SelectedEncoding::Utf32Be
    ) {
        return decode_utf32(bytes, encoding, maximum, storage).map(Decoded::Owned);
    }
    if encoding == SelectedEncoding::Ascii {
        // The text is as long as the bytes, so the limit refuses before a scan.
        if bytes.len() > maximum {
            return Err(Error::DecodedLimit {
                maximum,
                actual: bytes.len(),
            }
            .into());
        }
        if bytes.iter().any(|byte| !byte.is_ascii()) {
            return Err(Error::InvalidBytes("US-ASCII").into());
        }
        let decoded =
            core::str::from_utf8(bytes).expect("seven-bit US-ASCII is always valid UTF-8");
        return Ok(Decoded::Borrowed(decoded));
    }
    if matches!(encoding, SelectedEncoding::Registered(_)) {
        return decode_registered_single_byte(bytes, encoding, maximum, storage)
            .map(Decoded::Owned);
    }
    let SelectedEncoding::Standard(encoding) = encoding else {
        unreachable!("special-case encodings returned above")
    };
    if encoding == encoding_rs::UTF_8 {
        // As for US-ASCII: UTF-8 text is its bytes, validated only once it fits.
        if bytes.len() > maximum {
            return Err(Error::DecodedLimit {
                maximum,
                actual: bytes.len(),
            }
            .into());
        }
        let decoded = core::str::from_utf8(bytes).map_err(|_| Error::InvalidBytes("UTF-8"))?;
        return Ok(Decoded::Borrowed(decoded));
    }
    if (encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE)
        && !bytes.len().is_multiple_of(2)
    {
        return Err(Error::InvalidUtf16Length(encoding.name()).into());
    }

    let mut transcoder = encoding.new_decoder_without_bom_handling();
    let mut remaining = bytes;
    let mut decoded = storage.buffer();
    let mut buffer = [0_u8; 4096];
    loop {
        // Bound input as well as output: stateful escapes can consume a long
        // input without output. Charging the entire tail on each output chunk
        // would turn a linear decoder into quadratic admitted work.
        let input_length = remaining.len().min(buffer.len());
        let last = input_length == remaining.len();
        storage.charge(input_length)?;
        let (result, read, written) = transcoder.decode_to_utf8_without_replacement(
            &remaining[..input_length],
            &mut buffer,
            last,
        );
        let actual = storage.len(&decoded).saturating_add(written);
        if actual > maximum {
            return Err(Error::DecodedLimit { maximum, actual }.into());
        }
        storage.charge(written)?;
        storage.append(
            &mut decoded,
            core::str::from_utf8(&buffer[..written])
                .expect("encoding_rs emits valid UTF-8 into the output buffer"),
        )?;
        remaining = &remaining[read..];
        match result {
            encoding_rs::DecoderResult::InputEmpty if last => {
                return storage.finish(decoded).map(Decoded::Owned);
            }
            encoding_rs::DecoderResult::InputEmpty | encoding_rs::DecoderResult::OutputFull => {}
            encoding_rs::DecoderResult::Malformed(_, _) => {
                return Err(Error::InvalidBytes(encoding.name()).into());
            }
        }
    }
}

fn decode_registered_single_byte<S: DecodeStorage>(
    bytes: &[u8],
    encoding: SelectedEncoding,
    maximum: usize,
    storage: &S,
) -> Result<S::Text, S::Error> {
    storage.charge(bytes.len())?;
    let mut decoded = storage.buffer();
    for &byte in bytes {
        let character = match encoding {
            SelectedEncoding::Registered(encoding) => encoding
                .decode_byte(byte)
                .ok_or_else(|| Error::InvalidBytes(encoding.name()))?,
            _ => unreachable!("registered single-byte decoder receives a matching encoding"),
        };
        let actual = storage.len(&decoded).saturating_add(character.len_utf8());
        if actual > maximum {
            return Err(Error::DecodedLimit { maximum, actual }.into());
        }
        storage.append(&mut decoded, character.encode_utf8(&mut [0; 4]))?;
    }
    storage.finish(decoded)
}

fn decode_utf32<S: DecodeStorage>(
    bytes: &[u8],
    encoding: SelectedEncoding,
    maximum: usize,
    storage: &S,
) -> Result<S::Text, S::Error> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::InvalidUtf32Length(encoding.name()).into());
    }
    storage.charge(bytes.len())?;
    let mut decoded = storage.buffer();
    let (units, remainder) = bytes.as_chunks::<4>();
    debug_assert_eq!(remainder, b"");
    for &unit in units {
        let scalar = match encoding {
            SelectedEncoding::Utf32Le => u32::from_le_bytes(unit),
            SelectedEncoding::Utf32Be => u32::from_be_bytes(unit),
            _ => unreachable!("UTF-32 decoder receives an explicit byte order"),
        };
        let character = char::from_u32(scalar).ok_or(Error::InvalidBytes(encoding.name()))?;
        let actual = storage.len(&decoded).saturating_add(character.len_utf8());
        if actual > maximum {
            return Err(Error::DecodedLimit { maximum, actual }.into());
        }
        storage.append(&mut decoded, character.encode_utf8(&mut [0; 4]))?;
    }
    storage.finish(decoded)
}

fn encodings_compatible(
    selected: SelectedEncoding,
    candidate: SelectedEncoding,
    physical: bool,
) -> bool {
    selected == candidate
        || (physical
            && matches!(selected, SelectedEncoding::Standard(value) if value == encoding_rs::UTF_8)
            && matches!(candidate, SelectedEncoding::Standard(value) if value == encoding_rs::UTF_8))
}

fn is_utf16_encoding(encoding: SelectedEncoding) -> bool {
    matches!(encoding, SelectedEncoding::Standard(value)
        if value == encoding_rs::UTF_16LE || value == encoding_rs::UTF_16BE)
}

fn is_utf32_encoding(encoding: SelectedEncoding) -> bool {
    matches!(
        encoding,
        SelectedEncoding::Utf32Le | SelectedEncoding::Utf32Be
    )
}

// XML 1.0 section 2.3 production [3] defines S as exactly these four bytes.
// https://www.w3.org/TR/xml/#NT-S
pub(crate) const fn is_xml_s_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn declaration_from_ascii_bytes(bytes: &[u8]) -> Result<Option<(Range<usize>, &str)>, Error> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if !bytes.starts_with(b"<?xml") || !bytes.get(5).copied().is_some_and(is_xml_s_byte) {
        return Ok(None);
    }
    let end = bytes
        .windows(2)
        .position(|window| window == b"?>")
        .map(|index| index + 2)
        .ok_or(Error::MalformedDeclaration("unterminated declaration"))?;
    // XML encoding declarations are ASCII for every supported
    // ASCII-compatible encoding, regardless of the following document bytes.
    let prefix = core::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::MalformedDeclaration("declaration is not ASCII-compatible"))?;
    declaration_from_text(prefix).map(|range| {
        range.map(|range| {
            let label = &prefix[range.clone()];
            (range, label)
        })
    })
}

fn declaration_from_text(xml: &str) -> Result<Option<Range<usize>>, Error> {
    let Some(rest) = xml.strip_prefix("<?xml") else {
        return Ok(None);
    };
    if !rest.as_bytes().first().copied().is_some_and(is_xml_s_byte) {
        return Ok(None);
    }
    let end = rest
        .find("?>")
        .ok_or(Error::MalformedDeclaration("unterminated declaration"))?;
    let declaration = &rest.as_bytes()[..end];
    let mut cursor = 0;
    let mut encoding_range = None;
    while cursor < declaration.len() {
        while declaration.get(cursor).copied().is_some_and(is_xml_s_byte) {
            cursor += 1;
        }
        if cursor == declaration.len() {
            break;
        }
        let name_start = cursor;
        while declaration.get(cursor).is_some_and(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-' | b'.')
        }) {
            cursor += 1;
        }
        if cursor == name_start {
            return Err(Error::MalformedDeclaration("invalid pseudo-attribute"));
        }
        let name = &declaration[name_start..cursor];
        while declaration.get(cursor).copied().is_some_and(is_xml_s_byte) {
            cursor += 1;
        }
        if declaration.get(cursor) != Some(&b'=') {
            return Err(Error::MalformedDeclaration("missing `=`"));
        }
        cursor += 1;
        while declaration.get(cursor).copied().is_some_and(is_xml_s_byte) {
            cursor += 1;
        }
        let &quote @ (b'\'' | b'"') = declaration
            .get(cursor)
            .ok_or(Error::MalformedDeclaration("missing quoted value"))?
        else {
            return Err(Error::MalformedDeclaration("value is not quoted"));
        };
        let value_start = cursor + 1;
        let value_end = value_start
            + declaration[value_start..]
                .iter()
                .position(|byte| *byte == quote)
                .ok_or(Error::MalformedDeclaration("unterminated value"))?;
        if name == b"encoding" {
            let value = &declaration[value_start..value_end];
            // XML 1.0 section 4.3.3 production [81] requires EncName to start with an ASCII
            // letter and limits the remaining characters. Validate before normalization erases
            // the declaration. https://www.w3.org/TR/xml/#NT-EncName
            if !is_xml_encoding_name_bytes(value) {
                return Err(Error::MalformedDeclaration("invalid encoding name"));
            }
            encoding_range = Some((5 + value_start)..(5 + value_end));
        }
        cursor = value_end + 1;
        if declaration
            .get(cursor)
            .is_some_and(|&byte| !is_xml_s_byte(byte))
        {
            return Err(Error::MalformedDeclaration("missing whitespace"));
        }
    }
    // XML 1.0 section 2.8 production [23] makes EncodingDecl part of one complete XMLDecl;
    // selection is valid only after every following pseudo-attribute has been checked.
    // https://www.w3.org/TR/xml/#NT-XMLDecl
    Ok(encoding_range)
}

/// Return whether a label satisfies XML 1.0's `EncName` production.
///
/// See XML 1.0 section 4.3.3, production \[81\]:
/// <https://www.w3.org/TR/xml/#NT-EncName>
#[must_use]
pub fn is_xml_encoding_name(value: &str) -> bool {
    is_xml_encoding_name_bytes(value.as_bytes())
}

fn is_xml_encoding_name_bytes(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic)
        && value[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn is_generic_utf16(label: &str) -> bool {
    label.eq_ignore_ascii_case("UTF-16") || label.eq_ignore_ascii_case("UTF16")
}

fn is_generic_utf32(label: &str) -> bool {
    label.eq_ignore_ascii_case("UTF-32") || label.eq_ignore_ascii_case("UTF32")
}

fn matches_ascii_case(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[cfg(all(test, feature = "std"))]
#[path = "shared/codec_tests.rs"]
mod codec_tests;

#[cfg(all(test, feature = "std"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::borrow::Cow;

    use super::{
        Error, declaration_from_ascii_bytes, declaration_from_text, decode_text, decode_xml,
        decode_xml_bounded, decode_xml_bounded_with_encoding_guard,
    };

    #[test]
    fn encoding_guard_precedes_conversion_and_preserves_borrowing() {
        // Format rejection must precede conversion, and accepted UTF-8 needs no copy.
        let rejected = decode_xml_bounded_with_encoding_guard(
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root/>",
            0,
            |physical, _| Err(Error::ForbiddenEncoding(physical.into())),
        );
        assert!(matches!(rejected, Err(Error::ForbiddenEncoding(_))));
        let source = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><root/>";
        let accepted =
            decode_xml_bounded_with_encoding_guard(source, source.len(), |physical, declared| {
                assert_eq!(physical, "UTF-8");
                assert_eq!(declared, Some("UTF-8"));
                Ok(())
            })
            .unwrap();
        assert!(matches!(accepted, Cow::Borrowed(_)));
    }

    fn encode_utf32(source: &str, little_endian: bool) -> Vec<u8> {
        source
            .chars()
            .flat_map(|character| {
                let value = u32::from(character);
                if little_endian {
                    value.to_le_bytes()
                } else {
                    value.to_be_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn utf8_without_a_rewritten_declaration_stays_borrowed() {
        let bytes = b"<root>ok</root>";
        assert!(matches!(decode_xml(bytes, None), Ok(Cow::Borrowed(_))));
    }

    #[test]
    fn generic_utf16_uses_the_bom_byte_order() {
        let source = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><root>lambda</root>";
        let mut bytes = vec![0xFE, 0xFF];
        bytes.extend(source.encode_utf16().flat_map(u16::to_be_bytes));
        let decoded = decode_xml(&bytes, Some("UTF-16")).expect("BOM selects UTF-16BE");
        assert!(decoded.contains("encoding=\"UTF-8\""));
        assert!(decoded.contains("<root>lambda</root>"));
    }

    #[test]
    fn xml_declaration_rejects_values_outside_the_enc_name_grammar() {
        // XML 1.0 section 4.3.3 production [81] excludes `:` from EncName.
        // https://www.w3.org/TR/xml/#NT-EncName
        let bytes = b"<?xml version=\"1.0\" encoding=\"iso_8859-1:1987\"?><root/>";
        assert!(matches!(
            decode_xml(bytes, None),
            Err(Error::MalformedDeclaration("invalid encoding name"))
        ));
    }

    #[test]
    fn encoding_selection_requires_a_complete_well_formed_declaration() {
        // XML 1.0 section 2.8 production [23] requires the declaration to match XMLDecl in full;
        // finding EncodingDecl is not permission to ignore malformed trailing pseudo-attributes.
        // https://www.w3.org/TR/xml/#NT-XMLDecl
        let malformed = "<?xml version=\"1.0\" encoding=\"UTF-8\" trailing?><root/>";
        assert!(matches!(
            declaration_from_text(malformed),
            Err(Error::MalformedDeclaration("missing `=`"))
        ));
        assert!(matches!(
            declaration_from_ascii_bytes(malformed.as_bytes()),
            Err(Error::MalformedDeclaration("missing `=`"))
        ));

        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(malformed.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(matches!(
            decode_xml(&utf16, None),
            Err(Error::MalformedDeclaration("missing `=`"))
        ));
    }

    #[test]
    fn xml_declaration_rejects_non_xml_ascii_whitespace() {
        // XML 1.0 section 2.3 production [3] limits S to space, tab, CR, and LF.
        // https://www.w3.org/TR/xml/#NT-S
        for whitespace in *b"\x0b\x0c" {
            let source = [
                b"<?xml".as_slice(),
                &[whitespace],
                b"version=\"1.0\" encoding=\"ISO-8859-1\"?><root>caf\xe9</root>".as_slice(),
            ]
            .concat();
            assert!(matches!(
                decode_xml(&source, None),
                Err(Error::InvalidBytes("UTF-8"))
            ));
        }
    }

    #[test]
    fn xml_prefixed_processing_instruction_is_not_a_declaration() {
        // XML 1.0 sections 2.6 and 2.8 distinguish PI targets from XMLDecl by the mandatory
        // whitespace after `xml`: https://www.w3.org/TR/xml/#sec-prolog-dtd
        let bytes = b"<?xml-stylesheet title='caf\xE9'?><root/>";
        assert_eq!(
            decode_xml(bytes, Some("windows-1252")).expect("PI follows resolver encoding"),
            "<?xml-stylesheet title='caf\u{e9}'?><root/>"
        );
    }

    #[test]
    fn utf32_requires_a_bom_metadata_or_encoding_declaration() {
        // XML 1.0 Appendix F defines both UCS-4 BOMs and the BOM-less `<` signatures.
        // https://www.w3.org/TR/xml/#sec-guessing
        let source = "<?xml version=\"1.0\" encoding=\"UTF-32\"?><root>lambda</root>";
        for (little_endian, bom) in [
            (false, [0x00, 0x00, 0xFE, 0xFF]),
            (true, [0xFF, 0xFE, 0x00, 0x00]),
        ] {
            let mut bytes = bom.to_vec();
            bytes.extend(encode_utf32(source, little_endian));
            let decoded = decode_xml(&bytes, None).expect("UTF-32 BOM selects byte order");
            assert!(decoded.contains("encoding=\"UTF-8\""));
            assert!(decoded.contains("<root>lambda</root>"));

            let mut declarationless = bom.to_vec();
            declarationless.extend(encode_utf32("<root>lambda</root>", little_endian));
            assert!(
                decode_xml(&declarationless, None).is_err(),
                "a UTF-32 BOM identifies byte order but does not replace the encoding declaration"
            );
        }

        for little_endian in [false, true] {
            let declaration = encode_utf32(
                "<?xml version=\"1.0\" encoding=\"UTF-32\"?><root>lambda</root>",
                little_endian,
            );
            assert!(
                decode_xml(&declaration, None)
                    .expect("the initial signature and declaration identify UTF-32")
                    .contains("<root>lambda</root>")
            );
            let declarationless = encode_utf32("<root>lambda</root>", little_endian);
            assert!(matches!(
                decode_xml(&declarationless, None),
                Err(Error::MissingEncodingDeclaration("UTF-32"))
            ));
            assert_eq!(
                decode_xml(
                    &declarationless,
                    Some(if little_endian {
                        "UTF-32LE"
                    } else {
                        "UTF-32BE"
                    })
                )
                .expect("trusted external metadata supplies the encoding"),
                "<root>lambda</root>"
            );
        }
    }

    #[test]
    fn utf32_rejects_truncation_invalid_scalars_and_conflicting_metadata() {
        let mut truncated = vec![0x00, 0x00, 0xFE, 0xFF];
        truncated.extend([0x00, 0x00, 0x00]);
        assert!(decode_xml(&truncated, None).is_err());

        let mut surrogate = vec![0x00, 0x00, 0xFE, 0xFF];
        surrogate.extend(0xD800_u32.to_be_bytes());
        assert!(matches!(
            decode_xml(&surrogate, None),
            Err(Error::InvalidBytes("UTF-32BE"))
        ));

        let mut little_endian = vec![0xFF, 0xFE, 0x00, 0x00];
        little_endian.extend(encode_utf32("<root/>", true));
        assert!(matches!(
            decode_xml(&little_endian, Some("UTF-32BE")),
            Err(Error::ConflictingEncoding(_))
        ));
    }

    #[test]
    fn utf32_decoding_obeys_the_utf8_materialization_limit() {
        let mut bytes = vec![0x00, 0x00, 0xFE, 0xFF];
        bytes.extend(encode_utf32("<root>lambda</root>", false));
        assert!(matches!(
            decode_xml_bounded(&bytes, None, 8),
            Err(Error::DecodedLimit { maximum: 8, .. })
        ));
    }

    #[test]
    fn bomless_generic_utf16_is_rejected_as_ambiguous() {
        let bytes = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><root/>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(matches!(
            decode_xml(&bytes, Some("UTF-16")),
            Err(Error::MissingUtf16ByteOrder)
        ));
    }

    #[test]
    fn generic_utf16_metadata_does_not_replace_the_required_bom() {
        // XML 1.0 section 4.3.3 requires every UTF-16 entity to begin with a BOM; a generic
        // transport label supplies no byte order and cannot relax that document constraint.
        // https://www.w3.org/TR/xml/#charencoding
        let bytes = "<?xml version=\"1.0\"?><root/>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(matches!(
            decode_xml(&bytes, Some("UTF-16")),
            Err(Error::MissingUtf16ByteOrder)
        ));
    }

    #[test]
    fn generic_utf16_metadata_cannot_bypass_the_bom_via_a_specific_declaration() {
        // XML 1.0 section 4.3.3 requires generic UTF-16 entities to begin with a BOM even when
        // their declaration reveals the byte order: https://www.w3.org/TR/xml/#charencoding
        let bytes = "<?xml version=\"1.0\" encoding=\"UTF-16LE\"?><root/>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(matches!(
            decode_xml(&bytes, Some("UTF-16")),
            Err(Error::MissingUtf16ByteOrder)
        ));
    }

    #[test]
    fn explicit_utf16_byte_order_decodes_a_declarationless_resource() {
        let bytes = "<root>lambda</root>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            decode_xml(&bytes, Some("UTF-16LE")).unwrap(),
            "<root>lambda</root>"
        );
    }

    #[test]
    fn endian_specific_utf16_accepts_a_matching_byte_order_mark() {
        // RFC 2781 sections 4.1 and 4.2 require a matching signature to be consumed without
        // affecting deserialization. https://www.rfc-editor.org/rfc/rfc2781#section-4.1
        let mut metadata = vec![0xFF, 0xFE];
        metadata.extend("<root/>".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_xml(&metadata, Some("UTF-16LE")).unwrap(), "<root/>");
        assert_eq!(
            decode_text(&metadata, "UTF-16LE").unwrap(),
            "\u{feff}<root/>"
        );

        let mut big_endian_text = vec![0xFE, 0xFF];
        big_endian_text.extend("body".encode_utf16().flat_map(u16::to_be_bytes));
        assert_eq!(
            decode_text(&big_endian_text, "UTF-16BE").unwrap(),
            "\u{feff}body"
        );

        let mut declaration = vec![0xFE, 0xFF];
        declaration.extend(
            "<?xml version=\"1.0\" encoding=\"UTF-16BE\"?><root/>"
                .encode_utf16()
                .flat_map(u16::to_be_bytes),
        );
        assert_eq!(
            decode_xml(&declaration, None).unwrap(),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root/>"
        );
    }

    #[test]
    fn generic_utf16_text_requires_and_consumes_a_byte_order_mark() {
        let text = "lambda";
        let mut little = vec![0xFF, 0xFE];
        little.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let mut big = vec![0xFE, 0xFF];
        big.extend(text.encode_utf16().flat_map(u16::to_be_bytes));

        assert_eq!(decode_text(&little, "UTF-16").unwrap(), text);
        assert_eq!(decode_text(&big, "UTF-16").unwrap(), text);
        assert!(matches!(
            decode_text(&little[2..], "UTF-16"),
            Err(Error::MissingUtf16ByteOrder)
        ));
    }

    #[test]
    fn utf8_text_consumes_its_signature_without_removing_content_fe_ff() {
        // XInclude 1.0 section 4.3 treats the BOM as an encoding signature, not included text.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
        assert_eq!(decode_text(b"\xef\xbb\xbfbody", "UTF-8").unwrap(), "body");
        assert_eq!(decode_text(b"\xef\xbb\xbfbody", "utf8").unwrap(), "body");
        assert_eq!(
            decode_text(b"body\xef\xbb\xbftail", "UTF-8").unwrap(),
            "body\u{feff}tail"
        );
        assert_eq!(decode_text(b"body", "UTF-8").unwrap(), "body");
    }

    #[test]
    fn trusted_metadata_cannot_conflict_with_a_bom() {
        assert!(matches!(
            decode_xml(&[0xFF, 0xFE, b'A', 0], Some("UTF-8")),
            Err(Error::ConflictingEncoding(_))
        ));
    }

    #[test]
    fn latin1_and_windows_1252_keep_distinct_c1_semantics() {
        // Every IANA label must select the exact registered repertoire rather than the
        // WHATWG replacement decoder used for HTML compatibility.
        for alias in [
            "ISO_8859-1:1987",
            "iso-ir-100",
            "ISO_8859-1",
            "ISO-8859-1",
            "latin1",
            "l1",
            "IBM819",
            "CP819",
            "csISOLatin1",
        ] {
            assert_eq!(
                decode_text(&[0x80], alias).unwrap(),
                "\u{80}",
                "IANA alias {alias} must retain ISO-8859-1 C1 semantics"
            );
        }
        assert_eq!(decode_text(&[0x80], "windows-1252").unwrap(), "€");
    }

    #[test]
    fn iana_single_byte_encodings_do_not_inherit_windows_extensions() {
        // XML 1.0 section 4.3.3 requires IANA labels to retain their registered meaning.
        // https://www.w3.org/TR/xml/#charencoding
        assert_eq!(decode_text(&[0x80], "ISO-8859-9").unwrap(), "\u{80}");
        assert_eq!(decode_text(&[0x80], "iso88599").unwrap(), "\u{80}");
        assert_eq!(decode_text(&[0xD0, 0xFD], "ISO-8859-9").unwrap(), "Ğı");
        assert_eq!(decode_text(&[0x80], "windows-1254").unwrap(), "€");

        assert_eq!(decode_text(&[0xA0], "ISO-8859-11").unwrap(), "\u{A0}");
        assert!(matches!(
            decode_text(&[0x80], "TIS-620"),
            Err(Error::InvalidBytes("TIS-620"))
        ));
        assert!(matches!(
            decode_text(&[0xA0], "TIS-620"),
            Err(Error::InvalidBytes("TIS-620"))
        ));
        assert_eq!(decode_text(&[0xA1, 0xFB], "TIS-620").unwrap(), "ก๛");
        assert_eq!(decode_text(&[0x80], "windows-874").unwrap(), "€");
    }

    #[test]
    fn registered_iana_labels_retain_their_declared_repertoires() {
        // XML 1.0 section 4.3.3 requires an IANA encoding name to retain its registered
        // semantics; ISO-8859-2 therefore must not be confused with Windows-1250.
        // https://www.w3.org/TR/xml/#charencoding
        assert_eq!(decode_text(&[0x80], "ISO-8859-2").unwrap(), "\u{80}");
        assert_eq!(decode_text(&[0xA1], "ISO-8859-2").unwrap(), "Ą");
        assert_eq!(decode_text(&[0x80], "windows-1250").unwrap(), "€");

        let source = b"<?xml version=\"1.0\" encoding=\"ISO-8859-2\"?><root>\xA1</root>";
        assert!(decode_xml(source, None).unwrap().contains("<root>Ą</root>"));
    }

    #[test]
    fn encoding_lookup_selects_the_strict_iso_8859_2_codec() {
        // Keep the dependency contract explicit: this label is not a WHATWG redirect in the
        // encoding_rs release used by the parser, so the standard decoder is the strict codec.
        assert_eq!(
            encoding_rs::Encoding::for_label(b"ISO-8859-2"),
            Some(encoding_rs::ISO_8859_2)
        );
        assert_eq!(encoding_rs::ISO_8859_2.name(), "ISO-8859-2");
    }

    #[test]
    fn decoder_only_labels_are_reported_as_unsupported() {
        // XInclude 1.0 sections 4.2-4.3 classify an unsupported text encoding as a resource
        // error, so decoder-only WHATWG labels must not reach the replacement decoder.
        // https://www.w3.org/TR/xinclude/#text_included
        for label in ["replacement", "ISO-2022-KR"] {
            assert!(matches!(
                decode_text(b"", label),
                Err(Error::UnsupportedEncoding(rejected)) if rejected == label
            ));
        }
    }

    #[test]
    fn us_ascii_rejects_non_ascii_bytes() {
        // WHATWG aliases US-ASCII to Windows-1252, but XML's declared encoding
        // contract permits only seven-bit bytes for this label.
        assert!(matches!(
            decode_text(&[0x80], "US-ASCII"),
            Err(Error::InvalidBytes("US-ASCII"))
        ));
        assert_eq!(
            decode_text(b"plain ASCII", "US-ASCII").unwrap(),
            "plain ASCII"
        );
    }

    #[test]
    fn transcoded_and_normalized_representations_are_both_bounded() {
        let bytes = b"<?xml version=\"1.0\" encoding=\"GBK\"?><root/>";
        let exact = decode_xml(bytes, None).expect("GBK declaration is supported");
        assert!(matches!(
            decode_xml_bounded(bytes, None, exact.len() - 1),
            Err(Error::DecodedLimit { .. })
        ));
        assert_eq!(decode_xml_bounded(bytes, None, exact.len()).unwrap(), exact);
    }

    #[test]
    fn declaration_detection_is_not_limited_to_a_short_prefix() {
        let whitespace = " ".repeat(2_048);
        let source = format!("<?xml{whitespace}encoding=\"ISO-8859-1\"?><root>caf\u{e9}</root>");
        let bytes = source
            .chars()
            .map(|character| u8::try_from(u32::from(character)).unwrap())
            .collect::<Vec<_>>();
        assert!(decode_xml(&bytes, None).unwrap().contains("café"));
    }

    #[test]
    fn declaration_allows_whitespace_before_its_terminator() {
        let source = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\" ?><root>caf\xe9</root>";
        assert!(decode_xml(source, None).unwrap().contains("café"));
    }

    #[test]
    fn unsupported_xml_signatures_fail_explicitly() {
        assert!(matches!(
            decode_xml(&[0x4C, 0x6F, 0xA7, 0x94], None),
            Err(Error::UnsupportedByteEncoding("EBCDIC"))
        ));
    }

    #[test]
    fn truncated_utf16_reports_the_code_unit_boundary() {
        assert!(matches!(
            decode_xml(&[0xff, 0xfe, 0], None),
            Err(Error::InvalidUtf16Length("UTF-16LE"))
        ));
    }
}
