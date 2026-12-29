use super::*;

fn decode(pieces: &[&str], maximum: usize) -> Result<Vec<u8>, XmlEncError> {
    let mut value = CipherValue::held(maximum);
    for piece in pieces {
        value.push(piece)?;
    }
    value.end()?;
    match value.into_octets()? {
        Ended::Held(octets) => Ok(octets),
        Ended::Stored(_) => panic!("the octets are held"),
    }
}

fn refusal(pieces: &[&str]) -> String {
    let error = decode(pieces, usize::MAX).expect_err("the value is malformed");
    let XmlEncError::Base64(reason) = error else {
        panic!("a malformed value is no {error:?}");
    };
    reason
}

/// The octets do not depend on where the text is split or wrapped, on both
/// sides of a chunk.
#[test]
fn a_value_decodes_the_same_in_any_pieces() {
    for length in [0, 1, 2, 3, 3071, 3072, 3073, 9217] {
        let octets: Vec<u8> = (0..=u8::MAX).cycle().take(length).collect();
        let encoded = structured_base64::STANDARD
            .encode(&octets)
            .expect("the octets encode");
        assert_eq!(decode(&[&encoded], length).expect("one piece"), octets);

        let characters: Vec<String> = encoded.chars().map(|one| format!("{one}\n")).collect();
        let pieces: Vec<&str> = characters.iter().map(String::as_str).collect();
        assert_eq!(
            decode(&pieces, length).expect("a piece per character"),
            octets
        );
    }
}

/// Nothing but XML white space may stand between the characters, and nothing
/// may follow the padding, in whichever chunk it is.
#[test]
fn malformed_values_are_refused_by_reason() {
    assert_eq!(refusal(&["QUI"]), "CipherValue: invalid base64 length");
    assert_eq!(
        refusal(&["QU\u{b}I="]),
        "CipherValue: invalid base64 character or XML whitespace"
    );
    assert_eq!(
        refusal(&["Q-I="]),
        "CipherValue: invalid base64 character or XML whitespace"
    );
    // The bits after the last octet are not zero.
    assert_eq!(
        refusal(&["QUJ="]),
        "CipherValue: invalid base64 padding or trailing bits"
    );
    assert_eq!(
        refusal(&["QUI=", "QUJD"]),
        "CipherValue: invalid base64 padding or trailing bits"
    );
    let padded = format!("{}QUI=", "QUJD".repeat(CHUNK / 4 - 1));
    assert_eq!(
        refusal(&[&padded, "QUJD"]),
        "CipherValue: invalid base64 padding"
    );
}

/// Exactly the permitted octets are held, and their buffer is no larger.
#[test]
fn no_more_than_the_maximum_is_held() {
    let encoded = "QUJD".repeat(2000);
    let octets = decode(&[&encoded], 6000).expect("the maximum");
    assert_eq!((octets.len(), octets.capacity()), (6000, 6000));
    assert!(matches!(
        decode(&[&encoded], 5999),
        Err(XmlEncError::Policy(
            PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::STREAMED_PREFIX_BYTES,
                maximum: 5999,
            }
        ))
    ));
}

/// The fixed bound on a `CipherValue` counts characters, not white space.
#[test]
fn the_text_of_a_value_is_bounded() {
    let mut value = CipherValue::held(usize::MAX);
    value.length = MAX_CIPHER_VALUE_BASE64_LEN - 4;
    value.push(" \n QUJD \t").expect("the last quartet");
    let Err(XmlEncError::Base64(reason)) = value.push("Q") else {
        panic!("one character more is refused");
    };
    assert_eq!(reason, "CipherValue: maximum allowed base64 length");
}
