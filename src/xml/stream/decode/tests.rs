use alloc::{format, string::String, vec::Vec};

use super::{Decoder, Refusal, Units};
use crate::xml_input_shared::decode_xml_text_bounded;

/// What the whole-document decoder reads, or its refusal.
fn whole(bytes: &[u8]) -> Result<String, String> {
    decode_xml_text_bounded(bytes, None, usize::MAX)
        .map(Into::into)
        .map_err(|error| format!("{error}"))
}

/// What the decoder reads from `pieces`, or its refusal.
fn pieces<'b>(
    pieces: impl IntoIterator<Item = &'b [u8]>,
) -> Result<(String, (usize, Units)), Refusal> {
    pieces_within(usize::MAX, pieces)
}

/// The same with a declaration of at most `maximum` bytes.
fn pieces_within<'b>(
    maximum: usize,
    pieces: impl IntoIterator<Item = &'b [u8]>,
) -> Result<(String, (usize, Units)), Refusal> {
    let mut decoder = Decoder::new(maximum);
    let mut text = String::new();
    for piece in pieces {
        decoder.decode(piece, false, &mut text)?;
    }
    decoder.decode(&[], true, &mut text)?;
    Ok((text, decoder.layout().expect("the document was read")))
}

fn utf16(text: &str, bytes: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(bytes).collect()
}

/// A character, a surrogate pair, a signature and a declaration may each be
/// cut by the end of a piece; the text is the whole document's all the same.
#[test]
fn a_document_decodes_the_same_wherever_its_pieces_end() {
    let text = "<r>\u{e9}\u{20ac}\u{1F600}</r>";
    let declared = format!("<?xml version='1.0' encoding='UTF-16'?>{text}");
    let little = format!("<?xml version='1.0' encoding='UTF-16LE'?>{text}");
    let with_bom = |bom: &[u8], body: Vec<u8>| [bom, &body].concat();
    for (bytes, layout) in [
        (text.into(), (0, Units::Utf8)),
        (with_bom(b"\xEF\xBB\xBF", text.into()), (3, Units::Utf8)),
        (
            format!("<?xml version='1.0' encoding='utf-8'?>{text}").into(),
            (0, Units::Utf8),
        ),
        ("<a/>".into(), (0, Units::Utf8)),
        ("<?xml-stylesheet a?><r/>".into(), (0, Units::Utf8)),
        (
            with_bom(b"\xFF\xFE", utf16(text, u16::to_le_bytes)),
            (2, Units::Utf16),
        ),
        (
            with_bom(b"\xFE\xFF", utf16(&declared, u16::to_be_bytes)),
            (2, Units::Utf16),
        ),
        (utf16(&little, u16::to_le_bytes), (0, Units::Utf16)),
    ] {
        let expected = whole(&bytes).expect("the document is valid");
        for split in 0..=bytes.len() {
            let read = pieces([&bytes[..split], &bytes[split..]]).expect("the document is valid");
            assert_eq!(read, (expected.clone(), layout), "split at {split}");
        }
        let read = pieces(bytes.chunks(1)).expect("the document is valid");
        assert_eq!(read, (expected, layout), "one byte at a time");
    }
}

/// What the whole-document decoder refuses is refused with the same error.
#[test]
fn malformed_bytes_and_declarations_are_refused_as_in_a_whole_document() {
    let undeclared = "<?xml version='1.0'?><r/>";
    for bytes in [
        b"<r>\xE9</r>".to_vec(),
        b"<r>\xE2\x82".to_vec(),
        b"\xFF\xFE<\0r\0/".to_vec(),
        [b"\xFF\xFE", &utf16("<r>", u16::to_le_bytes)[..], b"\0\xD8"].concat(),
        utf16(undeclared, u16::to_le_bytes),
        [
            b"\xFF\xFE",
            &utf16("<?xml encoding='UTF-8'?>", u16::to_le_bytes)[..],
        ]
        .concat(),
        b"\xEF\xBB\xBF<?xml version='1.0' encoding='UTF-16'?><r/>".to_vec(),
        b"<?xml version='1.0' encoding='UTF-16'?><r/>".to_vec(),
        b"<?xml version='1.0' encoding='none'?><r/>".to_vec(),
        b"<?xml version='1.0' trailing?><r/>".to_vec(),
        b"<?xml version='1.0'".to_vec(),
        b"\x4C\x6F\xA7\x94".to_vec(),
    ] {
        let expected = whole(&bytes).expect_err("the document is malformed");
        for split in 0..=bytes.len() {
            match pieces([&bytes[..split], &bytes[split..]]) {
                Err(Refusal::Input(error)) => {
                    assert_eq!(format!("{error}"), expected, "{bytes:?} split at {split}");
                }
                other => panic!("{bytes:?} split at {split}: {other:?}, not {expected}"),
            }
        }
    }
}

/// A declaration that does not end is refused once more than the longest
/// markup has been held back, however much of it one piece brings.
#[test]
fn an_unended_declaration_is_held_back_only_up_to_the_limit() {
    const MAXIMUM: usize = 3 * super::HEAD_PIECE + 10;
    let unended = format!("<?xml version='1.0' {}", " ".repeat(1 << 20));
    let little = [b"\xFF\xFE", &utf16(&unended, u16::to_le_bytes)[..]].concat();
    for bytes in [unended.as_bytes(), &little] {
        for size in [1 << 21, 1000, 7] {
            let mut decoder = Decoder::new(MAXIMUM);
            let mut text = String::new();
            let refused = bytes
                .chunks(size)
                .find_map(|piece| decoder.decode(piece, false, &mut text).err());
            assert!(matches!(refused, Some(Refusal::Declaration)));
            assert_eq!(text, "");
            let held = match &decoder.stage {
                super::Stage::Head(head) => head.len(),
                super::Stage::Declaration(_, text) => text.len(),
                super::Stage::Body(_) => 0,
            };
            assert!(held > MAXIMUM && held <= MAXIMUM + super::HEAD_PIECE);
        }
    }
}

/// The limit counts the declaration alone, whatever follows it.
#[test]
fn a_declaration_may_be_as_long_as_the_limit() {
    let declaration = "<?xml version='1.0'   ?>";
    let document = format!("{declaration}<r/>");
    for split in 0..=document.len() {
        let split = document.as_bytes().split_at(split);
        let read = pieces_within(declaration.len(), [split.0, split.1]);
        assert_eq!(read.expect("the declaration fits").0, document);
    }
}

/// Every other encoding is a limit of reading in pieces, not of the input:
/// the refusal names it, and the whole document still decodes.
#[test]
fn an_encoding_other_than_utf8_and_utf16_is_refused_by_name() {
    let utf32: Vec<u8> = "<?xml version='1.0' encoding='UTF-32'?><r/>"
        .chars()
        .flat_map(|character| u32::from(character).to_be_bytes())
        .collect();
    for (bytes, name) in [
        (
            b"<?xml version='1.0' encoding='latin1'?><r>\xE9</r>".to_vec(),
            "ISO-8859-1",
        ),
        (
            b"<?xml version='1.0' encoding='US-ASCII'?><r/>".to_vec(),
            "US-ASCII",
        ),
        (
            b"<?xml version='1.0' encoding='windows-1251'?><r/>".to_vec(),
            "windows-1251",
        ),
        (utf32, "UTF-32BE"),
    ] {
        assert!(whole(&bytes).is_ok());
        assert!(matches!(
            pieces([&bytes[..]]),
            Err(Refusal::Encoding(refused)) if refused == name
        ));
    }
}
