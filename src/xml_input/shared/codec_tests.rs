#[test]
fn registered_codecs_roundtrip_every_defined_byte() {
    // Bounded scalar-to-byte branches preserve every repertoire entry,
    // including C1 controls and the Thai undefined gaps.
    use super::IanaSingleByteEncoding;
    for encoding in [
        IanaSingleByteEncoding::Latin1,
        IanaSingleByteEncoding::Latin5,
        IanaSingleByteEncoding::Iso8859_11,
        IanaSingleByteEncoding::Tis620,
    ] {
        for byte in u8::MIN..=u8::MAX {
            if let Some(character) = encoding.decode_byte(byte) {
                assert_eq!(encoding.encode_char(character), Some(byte));
            }
        }
        assert_eq!(encoding.encode_char('\u{10ffff}'), None);
    }
}

#[test]
fn an_oversized_utf8_or_ascii_input_is_refused_before_it_is_scanned() {
    // UTF-8 and US-ASCII text is as long as its bytes, so an input past the
    // limit is refused by its length without being validated: the invalid
    // byte after the limit is never read, and the refusal is the limit's.
    use super::{Error, decode_text_bounded, decode_xml_bounded};
    let oversized = b"<a/>\xff";
    for decoded in [
        decode_xml_bounded(oversized, None, 4),
        decode_text_bounded(oversized, "UTF-8", 4),
        decode_text_bounded(oversized, "US-ASCII", 4),
    ] {
        assert!(
            matches!(
                decoded,
                Err(Error::DecodedLimit {
                    maximum: 4,
                    actual: 5
                })
            ),
            "{decoded:?}"
        );
    }
    // The byte-order mark is not text: a BOM-led input of the limit fits.
    let fits = decode_xml_bounded(b"\xef\xbb\xbf<a/>", None, 4);
    assert!(matches!(fits.as_deref(), Ok("<a/>")), "{fits:?}");
}
