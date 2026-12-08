//! Unsigned integers of any size, kept big-endian, in the forms XML carries
//! them: octet strings such as `ds:CryptoBinary` and digit strings such as
//! the `xsd:integer` of `X509SerialNumber` (`XMLDSig` 1.1 section 4.5.4.1).
//!
//! The magnitudes, their conversions and the in-place arithmetic are
//! [`structured_asn1::unsigned`]'s, re-exported here. This module adds what
//! XML needs on top: XML white space between digits, a limit on the whole
//! text as written, and the work and storage budget each conversion takes,
//! derived from its limit so that every input within the limit converts.
//!
//! # Examples
//!
//! ```
//! use xml_sec::integer::{Radix, from_digits, to_digits};
//!
//! let value = from_digits(b"65 535", Radix::DECIMAL, 64)?;
//! assert_eq!(&*value, [0xff, 0xff]);
//! assert_eq!(&*to_digits(&value, Radix::HEXADECIMAL, 8)?, "FFFF");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_asn1::unsigned;

pub use structured_asn1::memory::{OwnedText, OwnedVec};
pub use structured_asn1::unsigned::{
    Carry, FormatError, InvalidRadix, Radix, Underflow, add, compare, compare_reversed, divide,
    multiply, significant, subtract,
};

#[cfg(test)]
mod tests;

/// Why a digit string is not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DigitsError {
    /// The text, white space included, is longer than the caller's limit.
    #[error("digit string of {actual} bytes exceeds the limit of {maximum}")]
    TooLong {
        /// The text's length in bytes.
        actual: usize,
        /// The caller's limit.
        maximum: usize,
    },
    /// The text holds a byte that is neither XML white space nor a digit of
    /// the radix, a sign included.
    #[error("byte {octet} is not a digit in radix {radix}")]
    InvalidDigit {
        /// The offending byte.
        octet: u8,
        /// The radix read.
        radix: u32,
    },
    /// The allocator could not supply the result's storage.
    #[error("{0}")]
    Resource(MemoryError),
}

/// Whether `octet` is XML white space (the `S` production of XML 1.0: space,
/// tab, carriage return, line feed), which pretty-printed content puts
/// between digits.
const fn is_xml_space(octet: u8) -> bool {
    matches!(octet, b' ' | b'\t' | b'\r' | b'\n')
}

/// A budget for converting text of `text_bytes` bytes. The conversion pulls
/// each digit once and multiplies the value, at most half an octet per digit
/// long, into each block of digits; its storage at most doubles that value.
fn reading_budget(text_bytes: usize) -> Option<Memory> {
    let value = text_bytes / 2 + 2;
    let work = text_bytes.checked_mul(value + 1)?.checked_add(value + 8)?;
    let storage = value.checked_mul(2)?.checked_add(64)?;
    Some(budget(storage, work))
}

/// A budget for writing `octets` octets as digits. Each group of digits
/// divides the remaining value twice over; a value writes at most 8 digits
/// per octet, held in storage that at most doubles them.
fn writing_budget(octets: usize) -> Option<Memory> {
    let digits = octets.checked_mul(8)?.checked_add(1)?;
    let work = octets
        .checked_mul(2)?
        .checked_mul(octets + 1)?
        .checked_add(digits.checked_mul(2)?)?;
    let storage = digits
        .checked_mul(2)?
        .checked_add(octets)?
        .checked_add(64)?;
    Some(budget(storage, work))
}

fn budget(storage: usize, work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(storage, work)))
}

/// The canonical value the digit string `text` writes in `radix`. XML white
/// space is ignored anywhere; a text of none but white space is zero.
/// `max_text_bytes` bounds the text as written, white space included.
///
/// # Errors
///
/// [`DigitsError::TooLong`] when `text` is longer than `max_text_bytes`,
/// [`DigitsError::InvalidDigit`] for any other byte that is not a digit of
/// `radix`, and [`DigitsError::Resource`] when the allocator fails.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::{DigitsError, Radix, from_digits};
///
/// assert_eq!(&*from_digits(b" 1 00\n", Radix::HEXADECIMAL, 16)?, [1, 0]);
/// assert_eq!(&*from_digits(b"", Radix::DECIMAL, 16)?, [0]);
/// assert_eq!(
///     from_digits(b"-1", Radix::DECIMAL, 16),
///     Err(DigitsError::InvalidDigit { octet: b'-', radix: 10 })
/// );
/// # Ok::<(), DigitsError>(())
/// ```
pub fn from_digits(
    text: &[u8],
    radix: Radix,
    max_text_bytes: usize,
) -> Result<OwnedVec<u8>, DigitsError> {
    if text.len() > max_text_bytes {
        return Err(DigitsError::TooLong {
            actual: text.len(),
            maximum: max_text_bytes,
        });
    }
    let work =
        reading_budget(text.len()).ok_or(DigitsError::Resource(MemoryError::CapacityOverflow))?;
    let digits = text.iter().copied().filter(|octet| !is_xml_space(*octet));
    // The text bounds the digits, so neither the digit nor the octet limit
    // of the shared conversion can refuse.
    unsigned::from_digits(digits, radix, text.len(), None, &work).map_err(|error| match error {
        unsigned::DigitsError::InvalidDigit { octet, .. } => DigitsError::InvalidDigit {
            octet,
            radix: radix.get(),
        },
        unsigned::DigitsError::Resource(cause) => DigitsError::Resource(cause),
        _ => DigitsError::Resource(MemoryError::LimitExceeded),
    })
}

/// The digits of `magnitude` in `radix`, uppercase, without a sign or
/// leading zeros; zero, an empty value included, is `0`.
///
/// # Errors
///
/// [`FormatError::TooLong`] when `magnitude` holds more than `max_octets`
/// octets, leading zeros included, and [`FormatError::Resource`] when the
/// allocator fails.
///
/// # Examples
///
/// ```
/// use xml_sec::integer::{Radix, to_digits};
///
/// assert_eq!(&*to_digits(&[0, 1, 0], Radix::DECIMAL, 8)?, "256");
/// assert_eq!(&*to_digits(&[], Radix::BINARY, 8)?, "0");
/// assert!(to_digits(&[1, 0], Radix::DECIMAL, 1).is_err());
/// # Ok::<(), xml_sec::integer::FormatError>(())
/// ```
pub fn to_digits(
    magnitude: &[u8],
    radix: Radix,
    max_octets: usize,
) -> Result<OwnedText, FormatError> {
    if magnitude.len() > max_octets {
        return Err(FormatError::TooLong {
            actual: magnitude.len(),
            maximum: max_octets,
        });
    }
    let work = writing_budget(magnitude.len())
        .ok_or(FormatError::Resource(MemoryError::CapacityOverflow))?;
    unsigned::to_digits(magnitude, radix, max_octets, &work)
}
