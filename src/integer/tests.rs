//! Big-endian magnitudes: digit strings in every radix with their limits,
//! carries and borrows of the in-place arithmetic, and comparisons that
//! ignore leading zeros.

use alloc::vec;
use core::cmp::Ordering;
use core::num::NonZeroU32;

use super::*;

fn nonzero(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).expect("a nonzero test operand")
}

fn radix(value: u32) -> Radix {
    Radix::try_from(value).expect("a radix between 2 and 16")
}

#[test]
fn radixes_run_from_two_to_sixteen() {
    // Radix 1 has no digits and 17 needs a digit past `F`.
    assert_eq!(Radix::try_from(1), Err(InvalidRadix(1)));
    assert_eq!(Radix::try_from(2), Ok(Radix::BINARY));
    assert_eq!(Radix::try_from(16), Ok(Radix::HEXADECIMAL));
    assert_eq!(Radix::try_from(17), Err(InvalidRadix(17)));
    assert_eq!(Radix::try_from(u32::MAX), Err(InvalidRadix(u32::MAX)));
}

#[test]
fn digit_strings_read_to_canonical_values() {
    // Leading zeros vanish, white space is skipped anywhere, either case is
    // a digit, a carry grows the value, and nothing but blanks is zero.
    let read = |text: &[u8], base: u32| from_digits(text, radix(base), 64);
    assert_eq!(read(b"00ff", 16), Ok(vec![0xff]));
    assert_eq!(read(b"aBcDeF", 16), Ok(vec![0xab, 0xcd, 0xef]));
    assert_eq!(read(b"1 0 1\n1", 2), Ok(vec![0x0b]));
    assert_eq!(read(b"256", 10), Ok(vec![1, 0]));
    assert_eq!(
        read(b"18446744073709551616", 10),
        Ok(vec![1, 0, 0, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(read(b"", 10), Ok(vec![0]));
    assert_eq!(read(b" \t\r\n", 16), Ok(vec![0]));
    assert_eq!(read(b"000", 8), Ok(vec![0]));
}

#[test]
fn a_sign_or_a_digit_past_the_radix_is_refused() {
    // A sign is not a digit, and a digit is valid only below its radix.
    let read = |text: &[u8], base: u32| from_digits(text, radix(base), 64);
    let invalid = |octet, radix| Err(DigitsError::InvalidDigit { octet, radix });
    assert_eq!(read(b"-1", 10), invalid(b'-', 10));
    assert_eq!(read(b"+1", 10), invalid(b'+', 10));
    assert_eq!(read(b"12a", 10), invalid(b'a', 10));
    assert_eq!(read(b"2", 2), invalid(b'2', 2));
    assert_eq!(read(b"g", 16), invalid(b'g', 16));
}

#[test]
fn the_text_limit_admits_its_bound_and_refuses_one_more() {
    // The limit counts every byte, blanks included.
    assert_eq!(from_digits(b"1 1", Radix::BINARY, 3), Ok(vec![3]));
    assert_eq!(
        from_digits(b"1 11", Radix::BINARY, 3),
        Err(DigitsError::TooLong {
            actual: 4,
            maximum: 3
        })
    );
}

#[test]
fn values_write_without_leading_zeros() {
    // Uppercase digits, no leading zeros, zero as one digit.
    let write = |value: &[u8], base: u32| to_digits(value, radix(base), 8);
    assert_eq!(write(&[0, 1, 0xab, 0xff], 16).as_deref(), Ok("1ABFF"));
    assert_eq!(write(&[0, 1, 0xab, 0xff], 10).as_deref(), Ok("109567"));
    assert_eq!(write(&[0x0b], 2).as_deref(), Ok("1011"));
    assert_eq!(write(&[0o7, 0o377], 8).as_deref(), Ok("3777"));
    assert_eq!(write(&[0, 0], 10).as_deref(), Ok("0"));
    assert_eq!(write(&[], 16).as_deref(), Ok("0"));
}

#[test]
fn the_magnitude_limit_counts_leading_zeros() {
    // A value is measured as given, so a padded small value can exceed it.
    assert_eq!(to_digits(&[0, 5], Radix::DECIMAL, 2).as_deref(), Ok("5"));
    assert_eq!(
        to_digits(&[0, 0, 5], Radix::DECIMAL, 2),
        Err(MagnitudeTooLarge {
            actual: 3,
            maximum: 2
        })
    );
}

#[test]
fn digits_round_trip_in_every_radix() {
    // What one radix writes reads back to the same canonical value.
    let value = [0x80, 0x01, 0xfe, 0x00, 0x7f];
    for base in 2..=16 {
        let radix = radix(base);
        let text = to_digits(&value, radix, 8).expect("five octets are within the limit");
        assert_eq!(from_digits(text.as_bytes(), radix, 64), Ok(value.to_vec()));
    }
}

#[test]
fn multiplication_carries_past_the_top_octet() {
    // The carry holds what the octets cannot, most significant first, and
    // nothing carries when the product fits.
    let mut value = [0xff];
    let carry = multiply(&mut value, nonzero(65_536));
    assert_eq!((carry.octets(), value), (&[0xff, 0x00][..], [0x00]));
    let mut value = [0x00, 0x7f];
    let carry = multiply(&mut value, nonzero(2));
    assert_eq!((carry.octets(), value), (&[][..], [0x00, 0xfe]));
    let mut value = [0xff; 4];
    let carry = multiply(&mut value, nonzero(i32::MAX.unsigned_abs()));
    assert_eq!(carry.octets(), [0x7f, 0xff, 0xff, 0xfe]);
    assert_eq!(value, [0x80, 0x00, 0x00, 0x01]);
}

#[test]
fn division_returns_the_remainder() {
    // Each octet of the quotient stays in place; the remainder is below the
    // divider.
    let mut value = [1, 0];
    assert_eq!(divide(&mut value, nonzero(2)), 0);
    assert_eq!(value, [0, 0x80]);
    assert_eq!(divide(&mut value, nonzero(3)), 2);
    assert_eq!(value, [0, 42]);
    assert_eq!(divide(&mut value, nonzero(100)), 42);
    assert_eq!(value, [0, 0]);
    let mut empty: [u8; 0] = [];
    assert_eq!(divide(&mut empty, nonzero(7)), 0);
}

#[test]
fn addition_carries_and_subtraction_borrows() {
    // A carry ripples to a new top octet; a borrow ripples down to zero and
    // fails past it; the largest `int` magnitude is subtracted exactly.
    let mut value = [0xff];
    assert_eq!(add(&mut value, 1).octets(), [1]);
    assert_eq!(value, [0]);
    let mut value = [0x01, 0x02];
    assert_eq!(add(&mut value, 16_909_060).octets(), [0x01, 0x02]);
    assert_eq!(value, [0x04, 0x06]);
    let mut empty: [u8; 0] = [];
    assert_eq!(add(&mut empty, 300).octets(), [1, 44]);

    let mut value = [0x01, 0x00, 0x00];
    assert_eq!(subtract(&mut value, 1), Ok(()));
    assert_eq!(value, [0x00, 0xff, 0xff]);
    let mut value = [0x80, 0, 0, 0];
    assert_eq!(subtract(&mut value, i32::MIN.unsigned_abs()), Ok(()));
    assert_eq!(value, [0, 0, 0, 0]);
    let mut value = [5];
    assert_eq!(subtract(&mut value, 6), Err(Underflow));
}

#[test]
fn comparisons_ignore_leading_zeros() {
    // Lengths decide first, then octets; little-endian operands compare by
    // value too.
    assert_eq!(compare(&[0, 0, 2, 1], &[2, 1]), Ordering::Equal);
    assert_eq!(compare(&[2, 1], &[2, 2]), Ordering::Less);
    assert_eq!(compare(&[2, 1], &[2, 0]), Ordering::Greater);
    assert_eq!(compare(&[2, 1], &[1, 0, 0]), Ordering::Less);
    assert_eq!(compare(&[], &[0]), Ordering::Equal);
    assert_eq!(compare(&[0, 2, 1], &[]), Ordering::Greater);
    assert_eq!(compare_reversed(&[2, 1], &[1, 2, 0, 0]), Ordering::Equal);
    assert_eq!(compare_reversed(&[2, 1], &[2, 2]), Ordering::Less);
    assert_eq!(compare_reversed(&[], &[0, 0]), Ordering::Equal);
}
