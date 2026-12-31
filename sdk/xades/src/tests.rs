//! What makes a document XML before any parser runs.

use super::begins_as_xml;

fn utf16(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(unit).collect()
}

#[test]
fn xml_is_told_in_every_encoding_a_parser_detects() {
    let text = "\r\n\t <a/>";
    let marked = format!("\u{FEFF}{text}");
    for input in [
        text.as_bytes().to_vec(),
        marked.as_bytes().to_vec(),
        utf16(text, u16::to_le_bytes),
        utf16(text, u16::to_be_bytes),
        utf16(&marked, u16::to_le_bytes),
        utf16(&marked, u16::to_be_bytes),
    ] {
        assert!(begins_as_xml(&input), "{input:?}");
    }
}

#[test]
fn other_bytes_are_not_xml() {
    // A PDF and a CMS value carry `<` later on; that makes them no XML.
    for input in [
        &b""[..],
        b" \n",
        b"%PDF-1.7 <<",
        &[0x30, 0x82, 0x3C, 0x00],
        &[0xFF, 0xFE],
        &[0xFE, 0xFF, 0x00],
        &[0x00, 0x3D],
        b"text <a/>",
    ] {
        assert!(!begins_as_xml(input), "{input:?}");
    }
}
