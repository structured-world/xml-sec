//! The XML adaptation of the shared magnitudes: white space between digits,
//! the limit on the text as written, and budgets that admit every input
//! within the limit, the largest ones included.

use alloc::vec;

use super::*;

fn radix(value: u32) -> Radix {
    Radix::try_from(value).expect("a radix between 2 and 16")
}

#[test]
fn xml_white_space_is_skipped_and_other_bytes_are_refused() {
    // Space, tab, carriage return and line feed vanish anywhere; a sign or a
    // digit past the radix is reported with the radix read.
    let read = |text: &[u8], base: u32| from_digits(text, radix(base), 64).map(|v| v.to_vec());
    assert_eq!(read(b" 1 0\t1\r\n1 ", 2), Ok(vec![0x0b]));
    assert_eq!(read(b" \t\r\n", 16), Ok(vec![0]));
    assert_eq!(read(b"00ff", 16), Ok(vec![0xff]));
    let invalid = |octet, radix| Err(DigitsError::InvalidDigit { octet, radix });
    assert_eq!(read(b"-1", 10), invalid(b'-', 10));
    assert_eq!(read(b"1\x0c2", 10), invalid(0x0c, 10));
    assert_eq!(read(b"2", 2), invalid(b'2', 2));
}

#[test]
fn the_text_limit_counts_white_space() {
    // The limit bounds the text as written, so blanks cannot carry a text
    // past it, and the refusal reports the whole length.
    assert_eq!(
        from_digits(b"1 1", Radix::BINARY, 3).map(|v| v.to_vec()),
        Ok(vec![3])
    );
    assert_eq!(
        from_digits(b"1  1", Radix::BINARY, 3),
        Err(DigitsError::TooLong {
            actual: 4,
            maximum: 3
        })
    );
}

#[test]
fn the_magnitude_limit_counts_leading_zeros() {
    // A value is measured as given, so a padded small value can exceed it.
    assert_eq!(
        to_digits(&[0, 5], Radix::DECIMAL, 2)
            .as_deref()
            .map(str::to_owned),
        Ok("5".to_owned())
    );
    assert_eq!(
        to_digits(&[0, 0, 5], Radix::DECIMAL, 2).map(|t| t.as_str().to_owned()),
        Err(FormatError::TooLong {
            actual: 3,
            maximum: 2
        })
    );
}

#[test]
fn every_length_converts_in_every_radix() {
    // Short values, and the lengths where the result's storage grows, convert
    // in both directions: no budget of the conversion refuses an input within
    // its limit.
    for base in 2..=16 {
        let radix = radix(base);
        for octets in 0..=300 {
            let mut value = vec![0xff_u8; octets];
            if let Some(first) = value.first_mut() {
                *first = 0x80;
            }
            let text = to_digits(&value, radix, octets).expect("a value within its limit writes");
            let back =
                from_digits(text.as_bytes(), radix, text.len()).expect("its digits read back");
            let expected: &[u8] = if octets == 0 { &[0] } else { &value };
            assert_eq!(&*back, expected, "radix {base}, {octets} octets");
        }
    }
    for digits in 250..=600 {
        let text = alloc::vec![b'F'; digits];
        let read = from_digits(&text, Radix::HEXADECIMAL, 2_048);
        assert!(read.is_ok(), "{digits} hexadecimal digits");
    }
}

#[test]
fn the_budget_admits_the_longest_inputs_in_every_radix() {
    // The work and storage of a conversion are derived from its limit: the
    // longest text and the largest value the hard ceilings admit convert in
    // every radix, round trip included.
    let octets = 2_048;
    let value = vec![0xff_u8; octets];
    for base in 2..=16 {
        let radix = radix(base);
        let text = to_digits(&value, radix, octets).expect("the largest value writes");
        let back = from_digits(text.as_bytes(), radix, text.len()).expect("its digits read back");
        assert_eq!(&*back, &value[..], "radix {base}");
    }
    // A text of the longest length, half of it blanks.
    let text: alloc::vec::Vec<u8> = b"f ".repeat(8_192);
    let read = from_digits(&text, Radix::HEXADECIMAL, text.len()).expect("the longest text reads");
    assert_eq!(read.len(), 4_096);
}
