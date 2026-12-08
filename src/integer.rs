//! Unsigned integers of any size, kept big-endian, in the forms XML carries
//! them: octet strings such as `ds:CryptoBinary` and digit strings such as
//! the `xsd:integer` of `X509SerialNumber` (`XMLDSig` 1.1 section 4.5.4.1).
//!
//! A value is a magnitude: leading zero octets do not change it, and its
//! canonical form has none, zero being the single octet 0x00. Converting
//! between octets and digits costs the square of the length, so
//! [`from_digits`] and [`to_digits`] take the limit their caller derives from
//! its policy. The in-place arithmetic by a machine word ([`multiply`],
//! [`divide`], [`add`], [`subtract`]) works on the caller's octets and
//! returns what does not fit in them.
//!
//! # Examples
//!
//! ```
//! use xml_sec::integer::{Radix, from_digits, to_digits};
//!
//! let value = from_digits(b"65535", Radix::DECIMAL, 64)?;
//! assert_eq!(value, [0xff, 0xff]);
//! assert_eq!(to_digits(&value, Radix::HEXADECIMAL, 8)?, "FFFF");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::num::NonZeroU32;

#[cfg(test)]
mod tests;

/// The digits of every radix, in order.
const DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// The base of a digit string: 2 to 16, with the digits `0-9` then `A-F`
/// (read in either case).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Radix(u8);

impl Radix {
    /// Base 2.
    pub const BINARY: Self = Self(2);
    /// Base 10, the `xsd:integer` lexical space.
    pub const DECIMAL: Self = Self(10);
    /// Base 16.
    pub const HEXADECIMAL: Self = Self(16);
    /// The largest radix.
    pub const MAX: u32 = 16;

    /// The radix as a number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0 as u32
    }
}

impl TryFrom<u32> for Radix {
    type Error = InvalidRadix;

    /// The radix `value`, from 2 to [`Radix::MAX`].
    fn try_from(value: u32) -> Result<Self, InvalidRadix> {
        match u8::try_from(value) {
            Ok(radix @ 2..=16) => Ok(Self(radix)),
            _ => Err(InvalidRadix(value)),
        }
    }
}

/// A radix outside 2 to 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("radix {0} is outside 2 to 16")]
pub struct InvalidRadix(pub u32);

/// Why a digit string is not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DigitsError {
    /// The string is longer than the caller's limit.
    #[error("digit string of {actual} bytes exceeds the limit of {maximum}")]
    TooLong {
        /// The string's length in bytes.
        actual: usize,
        /// The caller's limit.
        maximum: usize,
    },
    /// The string holds a byte that is neither white space nor a digit of
    /// the radix, a sign included.
    #[error("byte {octet} is not a digit in radix {radix}")]
    InvalidDigit {
        /// The offending byte.
        octet: u8,
        /// The radix read.
        radix: u32,
    },
}

/// A value too long to write as digits under the caller's limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("value of {actual} octets exceeds the limit of {maximum}")]
pub struct MagnitudeTooLarge {
    /// The value's length in octets, leading zeros included.
    pub actual: usize,
    /// The caller's limit.
    pub maximum: usize,
}

/// A subtraction that would go below zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the result would be negative")]
pub struct Underflow;

/// What an in-place operation carries past the most significant octet: the
/// octets the caller prepends to complete the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carry {
    octets: [u8; 8],
    start: usize,
}

impl Carry {
    fn new(value: u64) -> Self {
        let octets = value.to_be_bytes();
        let start = octets
            .iter()
            .position(|octet| *octet != 0)
            .unwrap_or(octets.len());
        Self { octets, start }
    }

    /// The carried octets, most significant first; none when nothing
    /// carries.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        &self.octets[self.start..]
    }
}

/// The value the digit string `text` writes in `radix`, canonical. XML white
/// space (the `S` production of XML 1.0: space, tab, carriage return, line
/// feed) is ignored anywhere, as in pretty-printed content; a string of none
/// but white space is zero.
///
/// # Errors
///
/// [`DigitsError::TooLong`] when `text` is longer than `max_text_bytes`, and
/// [`DigitsError::InvalidDigit`] for any other byte that is not a digit of
/// `radix`.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::{DigitsError, Radix, from_digits};
///
/// assert_eq!(from_digits(b" 1 00\n", Radix::HEXADECIMAL, 16), Ok(vec![1, 0]));
/// assert_eq!(from_digits(b"", Radix::DECIMAL, 16), Ok(vec![0]));
/// assert_eq!(
///     from_digits(b"-1", Radix::DECIMAL, 16),
///     Err(DigitsError::InvalidDigit { octet: b'-', radix: 10 })
/// );
/// ```
pub fn from_digits(
    text: &[u8],
    radix: Radix,
    max_text_bytes: usize,
) -> Result<Vec<u8>, DigitsError> {
    if text.len() > max_text_bytes {
        return Err(DigitsError::TooLong {
            actual: text.len(),
            maximum: max_text_bytes,
        });
    }
    let base = radix.get();
    // Little-endian while it grows, so each carry is a push.
    let mut value: Vec<u8> = Vec::with_capacity(text.len() / 2 + 1);
    for &octet in text {
        if matches!(octet, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let digit = digit_value(octet)
            .filter(|digit| u32::from(*digit) < base)
            .ok_or(DigitsError::InvalidDigit { octet, radix: base })?;
        // `carry < base + 256`, far inside `u32`.
        let mut carry = u32::from(digit);
        for byte in &mut value {
            let current = u32::from(*byte) * base + carry;
            *byte = current.to_le_bytes()[0];
            carry = current / 256;
        }
        while carry > 0 {
            value.push(carry.to_le_bytes()[0]);
            carry /= 256;
        }
    }
    if value.is_empty() {
        value.push(0);
    }
    value.reverse();
    Ok(value)
}

/// The value of the digit `octet` in any radix up to 16, either case.
fn digit_value(octet: u8) -> Option<u8> {
    match octet {
        b'0'..=b'9' => Some(octet - b'0'),
        b'a'..=b'f' => Some(octet - b'a' + 10),
        b'A'..=b'F' => Some(octet - b'A' + 10),
        _ => None,
    }
}

/// The digits of `magnitude` in `radix`, uppercase, without a sign or
/// leading zeros; zero, an empty value included, is `0`.
///
/// # Errors
///
/// [`MagnitudeTooLarge`] when `magnitude` holds more than
/// `max_magnitude_bytes` octets, leading zeros included.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::{Radix, to_digits};
///
/// assert_eq!(to_digits(&[0, 1, 0], Radix::DECIMAL, 8).as_deref(), Ok("256"));
/// assert_eq!(to_digits(&[], Radix::BINARY, 8).as_deref(), Ok("0"));
/// assert!(to_digits(&[1, 0], Radix::DECIMAL, 1).is_err());
/// ```
pub fn to_digits(
    magnitude: &[u8],
    radix: Radix,
    max_magnitude_bytes: usize,
) -> Result<String, MagnitudeTooLarge> {
    if magnitude.len() > max_magnitude_bytes {
        return Err(MagnitudeTooLarge {
            actual: magnitude.len(),
            maximum: max_magnitude_bytes,
        });
    }
    Ok(digits(magnitude, radix))
}

/// [`to_digits`] without a limit, for a caller that has bounded the work
/// itself.
pub(crate) fn digits(magnitude: &[u8], radix: Radix) -> String {
    let base = radix.get();
    let mut quotient = significant(magnitude).to_vec();
    // An octet holds at most 8 digits of radix 2.
    let mut digits = String::with_capacity(quotient.len() * 8 + 1);
    while !quotient.is_empty() {
        let remainder = divide_by(&mut quotient, base);
        digits.push(char::from(DIGITS[remainder as usize]));
        let lead = quotient
            .iter()
            .position(|octet| *octet != 0)
            .unwrap_or(quotient.len());
        quotient.drain(..lead);
    }
    if digits.is_empty() {
        digits.push('0');
    }
    // ASCII digits, so reversing the characters reverses the string.
    digits.chars().rev().collect()
}

/// Multiplies `digits` by `multiplier` in place. Leading zero octets stay.
///
/// # Examples
///
/// ```
/// use core::num::NonZeroU32;
/// use xml_sec::integer::multiply;
///
/// let mut value = [0xff];
/// let carry = multiply(&mut value, NonZeroU32::new(2).unwrap());
/// assert_eq!((carry.octets(), value), (&[1][..], [0xfe]));
/// ```
#[must_use = "the carry completes the product"]
pub fn multiply(digits: &mut [u8], multiplier: NonZeroU32) -> Carry {
    let multiplier = u64::from(multiplier.get());
    // `carry < multiplier`, so the sum stays inside `u64`.
    let mut carry = 0_u64;
    for byte in digits.iter_mut().rev() {
        carry += multiplier * u64::from(*byte);
        *byte = carry.to_le_bytes()[0];
        carry /= 256;
    }
    Carry::new(carry)
}

/// Divides `digits` by `divider` in place and returns the remainder. Leading
/// zero octets stay.
///
/// # Examples
///
/// ```
/// use core::num::NonZeroU32;
/// use xml_sec::integer::divide;
///
/// let mut value = [1, 0];
/// assert_eq!(divide(&mut value, NonZeroU32::new(3).unwrap()), 1);
/// assert_eq!(value, [0, 85]);
/// ```
pub fn divide(digits: &mut [u8], divider: NonZeroU32) -> u32 {
    divide_by(digits, divider.get())
}

/// [`divide`] by a nonzero `divider`.
fn divide_by(digits: &mut [u8], divider: u32) -> u32 {
    let divider = u64::from(divider);
    let mut remainder = 0_u64;
    for byte in digits {
        let current = remainder * 256 + u64::from(*byte);
        *byte = u8::try_from(current / divider).expect("current < divider * 256");
        remainder = current % divider;
    }
    u32::try_from(remainder).expect("the remainder is below the divider")
}

/// Adds `delta` to `digits` in place.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::add;
///
/// let mut value = [0xff];
/// let carry = add(&mut value, 1);
/// assert_eq!((carry.octets(), value), (&[1][..], [0]));
/// ```
#[must_use = "the carry completes the sum"]
pub fn add(digits: &mut [u8], delta: u32) -> Carry {
    // `carry < delta / 256 + 2`, inside `u64` with room to spare.
    let mut carry = u64::from(delta);
    for byte in digits.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        carry += u64::from(*byte);
        *byte = carry.to_le_bytes()[0];
        carry /= 256;
    }
    Carry::new(carry)
}

/// Subtracts `delta` from `digits` in place; the result keeps the length of
/// `digits`, with the leading zeros the subtraction leaves.
///
/// # Errors
///
/// [`Underflow`] when `delta` is more than the value; `digits` then holds an
/// unspecified value.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::{Underflow, subtract};
///
/// let mut value = [1, 0];
/// assert_eq!(subtract(&mut value, 1), Ok(()));
/// assert_eq!(value, [0, 0xff]);
/// assert_eq!(subtract(&mut value, 256), Err(Underflow));
/// ```
pub fn subtract(digits: &mut [u8], delta: u32) -> Result<(), Underflow> {
    let mut borrow = delta;
    for byte in digits.iter_mut().rev() {
        if borrow == 0 {
            break;
        }
        let take = borrow.to_le_bytes()[0];
        borrow /= 256;
        // Octet arithmetic modulo 256: a wrap borrows from the next octet.
        let (difference, wrapped) = byte.overflowing_sub(take);
        *byte = difference;
        borrow += u32::from(wrapped);
    }
    if borrow > 0 {
        return Err(Underflow);
    }
    Ok(())
}

/// The octets of `magnitude` after its leading zeros; none for zero.
#[must_use]
pub fn significant(magnitude: &[u8]) -> &[u8] {
    let start = magnitude
        .iter()
        .position(|octet| *octet != 0)
        .unwrap_or(magnitude.len());
    &magnitude[start..]
}

/// Compares two big-endian magnitudes, leading zeros ignored.
///
/// # Examples
///
/// ```
/// use core::cmp::Ordering;
/// use xml_sec::integer::compare;
///
/// assert_eq!(compare(&[0, 2, 1], &[2, 1]), Ordering::Equal);
/// assert_eq!(compare(&[2, 1], &[1, 0, 0]), Ordering::Less);
/// ```
#[must_use]
pub fn compare(value: &[u8], other: &[u8]) -> Ordering {
    compare_significant(significant(value), significant(other).iter().copied())
}

/// [`compare`] of the big-endian `value` with the little-endian `other`.
///
/// # Examples
///
/// ```
/// use core::cmp::Ordering;
/// use xml_sec::integer::compare_reversed;
///
/// assert_eq!(compare_reversed(&[2, 1], &[1, 2, 0]), Ordering::Equal);
/// ```
#[must_use]
pub fn compare_reversed(value: &[u8], other: &[u8]) -> Ordering {
    // The little-endian value's leading zeros are its trailing octets.
    let end = other
        .iter()
        .rposition(|octet| *octet != 0)
        .map_or(0, |last| last + 1);
    compare_significant(significant(value), other[..end].iter().rev().copied())
}

/// The order of two magnitudes without leading zeros: the longer is larger,
/// and equal lengths compare octet by octet.
fn compare_significant(value: &[u8], other: impl ExactSizeIterator<Item = u8>) -> Ordering {
    value
        .len()
        .cmp(&other.len())
        .then_with(|| value.iter().copied().cmp(other))
}
