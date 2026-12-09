//! Unsigned integers of any size, kept big-endian, in the forms XML carries
//! them: octet strings such as `ds:CryptoBinary` and digit strings such as
//! the `xsd:integer` of `X509SerialNumber` (`XMLDSig` 1.1 section 4.5.4.1).
//!
//! The magnitudes, their conversions and the in-place arithmetic are
//! [`structured_asn1::unsigned`]'s, re-exported here. This module adds what
//! XML needs on top: XML white space between digits and a limit on the whole
//! text as written. The caller's limits bound the quadratic conversions; the
//! conversions themselves refuse only when the allocator does.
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

/// The account of one conversion. The caller's limit on the text or the
/// value is what bounds its quadratic work and its storage, so the account
/// itself refuses nothing: only the allocator can.
fn unbounded() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(usize::MAX, usize::MAX)))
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
    let digits = text.iter().copied().filter(|octet| !is_xml_space(*octet));
    // The text bounds the digits, so neither the digit nor the octet limit
    // of the shared conversion can refuse.
    unsigned::from_digits(digits, radix, text.len(), None, &unbounded()).map_err(
        |error| match error {
            unsigned::DigitsError::InvalidDigit { octet, .. } => DigitsError::InvalidDigit {
                octet,
                radix: radix.get(),
            },
            unsigned::DigitsError::Resource(cause) => DigitsError::Resource(cause),
            _ => DigitsError::Resource(MemoryError::LimitExceeded),
        },
    )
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
    unsigned::to_digits(magnitude, radix, max_octets, &unbounded())
}
