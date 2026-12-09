//! `xmlsec/bn.h`: unsigned big numbers kept big-endian in an `xmlSecBuffer`.
//!
//! The values and their arithmetic are [`xml_sec::integer`]'s; this module
//! maps them onto the caller's buffers and libxmlsec1's reports. A canonical
//! value has no leading zero byte, and zero is a single 0x00 byte. The string
//! conversions are bounded by the library policy's `max_big_integer_bytes`
//! and `max_big_integer_text_bytes`, which the compatibility profile sets to
//! libxmlsec1's `XMLSEC_BN_TO_STRING_MAX_SIZE` and
//! `XMLSEC_BN_FROM_STRING_MAX_LEN`.

use std::cmp::Ordering;
use std::ffi::{CStr, c_char, c_int};
use std::num::NonZeroU32;

use xml_sec::integer::{self, DigitsError, FormatError, Radix};

use super::buffer::{
    XmlSecBuffer, xmlSecBufferBase64NodeContentRead, xmlSecBufferCreate, xmlSecBufferDestroy,
    xmlSecBufferEmpty, xmlSecBufferFinalize, xmlSecBufferGetData, xmlSecBufferGetSize,
    xmlSecBufferInitialize, xmlSecBufferPrepend, xmlSecBufferRemoveHead, xmlSecBufferReverse,
    xmlSecBufferSetData,
};
use super::errors::{self, check, here};
use super::tree::XmlNode;
use super::{contain, free, malloc};

#[cfg(test)]
mod tests;

/// `xmlSecBn`: a buffer holding the value's bytes, most significant first.
pub(crate) type XmlSecBn = XmlSecBuffer;

/// `xmlSecBnFormat`.
const FORMAT_BASE64: c_int = 0;
const FORMAT_HEX: c_int = 1;
const FORMAT_DEC: c_int = 2;

/// `XMLSEC_BN_REV_MAX`: the largest base, whose digits are `0-9A-F`.
const MAX_BASE: usize = 16;

/// The radix of a `base` already checked to lie between 2 and 16.
fn radix(base: usize) -> Radix {
    u32::try_from(base)
        .ok()
        .and_then(|base| Radix::try_from(base).ok())
        .expect("the base was checked to lie between 2 and 16")
}

/// The C result of a comparison: the sign `memcmp` reports.
fn compared(ordering: Ordering) -> c_int {
    match ordering {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// Whether the value `bn` has data for its size, as its arithmetic asserts.
///
/// # Safety
/// `bn` is a valid value.
unsafe fn has_data(bn: *const XmlSecBn) -> bool {
    // SAFETY: a valid value.
    unsafe { (*bn).size == 0 || !(*bn).data.is_null() }
}

/// The bytes of the valid value `bn` as a mutable slice, or none for a value
/// without data.
///
/// # Safety
/// `bn` is a valid value for which [`has_data`] holds; the slice is not used
/// past a change of it.
unsafe fn bytes_mut<'a>(bn: *mut XmlSecBn) -> &'a mut [u8] {
    // SAFETY: a valid value's data holds `size` bytes.
    unsafe {
        if (*bn).size == 0 {
            &mut []
        } else {
            std::slice::from_raw_parts_mut((*bn).data, (*bn).size)
        }
    }
}

/// Prepends the carried `octets` to `bn` one byte at a time, least
/// significant first, as libxmlsec1 does; false after reporting a failure at
/// `here`.
///
/// # Safety
/// `bn` is a valid value.
unsafe fn prepend_carry(bn: *mut XmlSecBn, octets: &[u8], here: errors::Here) -> bool {
    for octet in octets.iter().rev() {
        // SAFETY: a valid value and one readable byte.
        if unsafe { xmlSecBufferPrepend(bn, octet, 1) } < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecBufferPrepend(1)");
            return false;
        }
    }
    true
}

/// `xmlSecBnCreate`: a new value with room for `size` bytes, released with
/// [`xmlSecBnDestroy`].
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnCreate(size: usize) -> *mut XmlSecBn {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferCreate(size) }
}

/// `xmlSecBnDestroy`: releases a value from [`xmlSecBnCreate`].
///
/// # Safety
/// `bn` is null or came from [`xmlSecBnCreate`] and was not destroyed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnDestroy(bn: *mut XmlSecBn) {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferDestroy(bn) }
}

/// `xmlSecBnInitialize`: makes `bn` an empty value with room for `size`
/// bytes, for a value the caller owns.
///
/// # Safety
/// `bn` is null or points to writable memory of a buffer's size.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnInitialize(bn: *mut XmlSecBn, size: usize) -> c_int {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferInitialize(bn, size) }
}

/// `xmlSecBnFinalize`: releases the bytes of an initialized value.
///
/// # Safety
/// `bn` is null or an initialized value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnFinalize(bn: *mut XmlSecBn) {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferFinalize(bn) }
}

/// `xmlSecBnGetData`: the value's bytes, borrowed from it.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnGetData(bn: *mut XmlSecBn) -> *mut u8 {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferGetData(bn) }
}

/// `xmlSecBnSetData`: replaces the value's bytes with `size` bytes of
/// `data`.
///
/// # Safety
/// `bn` is null or a valid value; `data` is null or readable for `size`
/// bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnSetData(
    bn: *mut XmlSecBn,
    data: *const u8,
    size: usize,
) -> c_int {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferSetData(bn, data, size) }
}

/// `xmlSecBnGetSize`: the number of the value's bytes.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnGetSize(bn: *mut XmlSecBn) -> usize {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferGetSize(bn) }
}

/// `xmlSecBnZero`: removes every byte, leaving an empty value rather than
/// the canonical zero.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnZero(bn: *mut XmlSecBn) {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferEmpty(bn) }
}

/// The bytes of the valid value `bn`, or none for a value without data.
///
/// # Safety
/// `bn` is a valid value; the bytes are not used past a change of it.
unsafe fn bytes<'a>(bn: *const XmlSecBn) -> &'a [u8] {
    // SAFETY: a valid value's data holds `size` bytes.
    unsafe {
        let bn = &*bn;
        if bn.data.is_null() || bn.size == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(bn.data, bn.size)
        }
    }
}

/// `xmlSecBnFromString`: replaces `bn` with the unsigned value `str` writes
/// in `base`, blanks anywhere ignored; an empty value is the canonical zero.
/// A sign or another non-digit fails, leaving `bn` undefined.
///
/// # Safety
/// `bn` is null or a valid value; `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnFromString(
    bn: *mut XmlSecBn,
    str: *const u8,
    base: usize,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnFromString", c"bn != NULL", -1);
        check!(!str.is_null(), "xmlSecBnFromString", c"str != NULL", -1);
        check!(base > 1, "xmlSecBnFromString", c"base > 1", -1);
        check!(
            base <= MAX_BASE,
            "xmlSecBnFromString",
            c"base <= XMLSEC_BN_REV_MAX",
            -1
        );
        let here = here!("xmlSecBnFromString");
        // SAFETY: a valid value and a NUL-terminated string; the value
        // changes only through the calls below.
        unsafe {
            xmlSecBnZero(bn);
            check!(
                xmlSecBufferGetSize(bn) == 0,
                "xmlSecBnFromString",
                c"xmlSecBufferGetSize(bn) == 0",
                -1
            );
            let text = CStr::from_ptr(str.cast::<c_char>()).to_bytes();
            let Some(policy) = super::policy::verification_at(here) else {
                return -1;
            };
            let limit = policy.resources.max_big_integer_text_bytes;
            let value = match integer::from_digits(text, radix(base), limit) {
                Ok(value) => value,
                Err(DigitsError::TooLong { actual, maximum }) => {
                    errors::size_more_than(
                        here,
                        std::ptr::null(),
                        "input string length",
                        actual,
                        maximum,
                    );
                    return -1;
                }
                Err(DigitsError::InvalidDigit { octet, radix }) => {
                    errors::report(
                        here,
                        std::ptr::null(),
                        std::ptr::null(),
                        errors::R_INVALID_DATA,
                        &format!(
                            "invalid data: actual value 'char'={octet}, actual value 'base'={radix} and expected 0 <= char < base"
                        ),
                    );
                    return -1;
                }
                // Only the allocator can refuse beyond the cases above.
                Err(error) => {
                    errors::internal_with(
                        here,
                        std::ptr::null(),
                        c"xmlSecBnFromString",
                        &error.to_string(),
                    );
                    return -1;
                }
            };
            if xmlSecBufferSetData(bn, value.as_ptr(), value.len()) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBufferSetData");
                return -1;
            }
        }
        0
    })
}

/// Prepends one 0x00 byte to `bn`; false after reporting a failure at
/// `here`.
///
/// # Safety
/// `bn` is a valid value.
unsafe fn prepend_zero(bn: *mut XmlSecBn, here: errors::Here) -> bool {
    let zero = 0_u8;
    // SAFETY: a valid value and one readable byte.
    if unsafe { xmlSecBufferPrepend(bn, &raw const zero, 1) } < 0 {
        errors::internal(here, std::ptr::null(), c"xmlSecBufferPrepend(1)");
        return false;
    }
    true
}

/// `xmlSecBnToString`: the value written in `base` with digits `0-9A-F`,
/// without a sign or leading zeros, allocated for the caller to release with
/// the library's free function; null for a value of more than
/// `XMLSEC_BN_TO_STRING_MAX_SIZE` bytes.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnToString(bn: *mut XmlSecBn, base: usize) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        check!(
            !bn.is_null(),
            "xmlSecBnToString",
            c"bn != NULL",
            std::ptr::null_mut()
        );
        check!(
            base > 1,
            "xmlSecBnToString",
            c"base > 1",
            std::ptr::null_mut()
        );
        check!(
            base <= MAX_BASE,
            "xmlSecBnToString",
            c"base <= XMLSEC_BN_REV_MAX",
            std::ptr::null_mut()
        );
        let here = here!("xmlSecBnToString");
        let Some(policy) = super::policy::verification_at(here) else {
            return std::ptr::null_mut();
        };
        // SAFETY: a valid value, read before anything changes it.
        let value = unsafe { bytes(bn) };
        let limit = policy.resources.max_big_integer_bytes;
        let digits = match integer::to_digits(value, radix(base), limit) {
            Ok(digits) => digits,
            Err(FormatError::TooLong { actual, maximum }) => {
                errors::size_more_than(here, std::ptr::null(), "size", actual, maximum);
                return std::ptr::null_mut();
            }
            Err(error) => {
                errors::internal_with(
                    here,
                    std::ptr::null(),
                    c"xmlSecBnToString",
                    &error.to_string(),
                );
                return std::ptr::null_mut();
            }
        };
        let text = malloc(digits.len() + 1).cast::<u8>();
        if text.is_null() {
            errors::malloc_failed(here, std::ptr::null(), digits.len() + 1);
            return text;
        }
        // SAFETY: a fresh allocation of one byte more than the digits.
        unsafe {
            text.copy_from_nonoverlapping(digits.as_ptr(), digits.len());
            text.add(digits.len()).write(0);
        }
        text
    })
}

/// `xmlSecBnFromHexString`: [`xmlSecBnFromString`] in base 16.
///
/// # Safety
/// As for [`xmlSecBnFromString`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnFromHexString(bn: *mut XmlSecBn, str: *const u8) -> c_int {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecBnFromString(bn, str, 16) }
}

/// `xmlSecBnToHexString`: [`xmlSecBnToString`] in base 16.
///
/// # Safety
/// As for [`xmlSecBnToString`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnToHexString(bn: *mut XmlSecBn) -> *mut u8 {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecBnToString(bn, 16) }
}

/// `xmlSecBnFromDecString`: [`xmlSecBnFromString`] in base 10.
///
/// # Safety
/// As for [`xmlSecBnFromString`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnFromDecString(bn: *mut XmlSecBn, str: *const u8) -> c_int {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecBnFromString(bn, str, 10) }
}

/// `xmlSecBnToDecString`: [`xmlSecBnToString`] in base 10.
///
/// # Safety
/// As for [`xmlSecBnToString`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnToDecString(bn: *mut XmlSecBn) -> *mut u8 {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecBnToString(bn, 10) }
}

/// `xmlSecBnMul`: multiplies the value by a positive `multiplier` in place,
/// prepending the carry; leading zero bytes already there stay.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnMul(bn: *mut XmlSecBn, multiplier: c_int) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnMul", c"bn != NULL", -1);
        check!(multiplier > 0, "xmlSecBnMul", c"multiplier > 0", -1);
        if multiplier == 1 {
            return 0;
        }
        let multiplier = NonZeroU32::new(multiplier.unsigned_abs())
            .expect("the multiplier was checked positive");
        // SAFETY: a valid value; its bytes are used before the prepends.
        unsafe {
            check!(has_data(bn), "xmlSecBnMul", c"data != NULL", -1);
            let carry = integer::multiply(bytes_mut(bn), multiplier);
            if !prepend_carry(bn, carry.octets(), here!("xmlSecBnMul")) {
                return -1;
            }
        }
        0
    })
}

/// Removes the leading zero bytes of `bn`, leaving the canonical single
/// 0x00 byte for zero; false after reporting a failure.
///
/// # Safety
/// `bn` is a valid value.
unsafe fn normalize(bn: *mut XmlSecBn) -> bool {
    let here = here!("xmlSecBnNormalize");
    // SAFETY: a valid value.
    unsafe {
        let value = bytes(bn);
        let lead = value.len() - integer::significant(value).len();
        if lead > 0 && xmlSecBufferRemoveHead(bn, lead) < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecBufferRemoveHead",
                &format!("size={lead}"),
            );
            return false;
        }
        xmlSecBufferGetSize(bn) != 0 || prepend_zero(bn, here)
    }
}

/// `xmlSecBnDiv`: divides the value by a positive `divider` in place and
/// stores the remainder in `mod`; the quotient is canonical.
///
/// # Safety
/// `bn` is null or a valid value; `mod` is null or writable.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnDiv(
    bn: *mut XmlSecBn,
    divider: c_int,
    r#mod: *mut c_int,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnDiv", c"bn != NULL", -1);
        check!(divider > 0, "xmlSecBnDiv", c"divider > 0", -1);
        check!(!r#mod.is_null(), "xmlSecBnDiv", c"mod != NULL", -1);
        let here = here!("xmlSecBnDiv");
        // SAFETY: a valid value and a writable remainder; the data holds
        // `size` bytes until the normalization, after their last use.
        unsafe {
            let mut remainder = 0;
            if divider > 1 {
                let divider = NonZeroU32::new(divider.unsigned_abs())
                    .expect("the divider was checked positive");
                check!(has_data(bn), "xmlSecBnDiv", c"data != NULL", -1);
                remainder = integer::divide(bytes_mut(bn), divider);
            }
            r#mod.write(c_int::try_from(remainder).expect("the remainder is below the divider"));
            if !normalize(bn) {
                errors::internal(here, std::ptr::null(), c"xmlSecBnNormalize");
                return -1;
            }
        }
        0
    })
}

/// `xmlSecBnAdd`: adds `delta` to the value in place; a negative `delta`
/// subtracts and fails when the result would go below zero, leaving the
/// value undefined, and keeps the result canonical.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnAdd(bn: *mut XmlSecBn, delta: c_int) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnAdd", c"bn != NULL", -1);
        if delta == 0 {
            return 0;
        }
        let here = here!("xmlSecBnAdd");
        // SAFETY: a valid value; its data holds `size` bytes until the
        // prepends or the normalization, after the last use of them.
        unsafe {
            check!(has_data(bn), "xmlSecBnAdd", c"data != NULL", -1);
            let digits = bytes_mut(bn);
            let magnitude = delta.unsigned_abs();
            if delta > 0 {
                let carry = integer::add(digits, magnitude);
                if !prepend_carry(bn, carry.octets(), here) {
                    return -1;
                }
            } else {
                if integer::subtract(digits, magnitude).is_err() {
                    errors::report(
                        here,
                        std::ptr::null(),
                        std::ptr::null(),
                        errors::R_INVALID_DATA,
                        &format!(
                            "invalid data for 'delta': actual={delta} and expected value >= |delta| (result must not go below zero)"
                        ),
                    );
                    return -1;
                }
                if !normalize(bn) {
                    errors::internal(here, std::ptr::null(), c"xmlSecBnNormalize");
                    return -1;
                }
            }
        }
        0
    })
}

/// `xmlSecBnReverse`: reverses the order of the value's bytes.
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnReverse(bn: *mut XmlSecBn) -> c_int {
    // SAFETY: as for the buffer.
    unsafe { xmlSecBufferReverse(bn) }
}

/// `xmlSecBnPrependZeroIfMsbSet`: prepends a 0x00 byte when the first
/// byte's most significant bit is set, so a canonical value is the content
/// of a non-negative DER INTEGER (ITU-T X.690 8.3.2).
///
/// # Safety
/// `bn` is null or a valid value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnPrependZeroIfMsbSet(bn: *mut XmlSecBn) -> c_int {
    contain(-1, || {
        check!(
            !bn.is_null(),
            "xmlSecBnPrependZeroIfMsbSet",
            c"bn != NULL",
            -1
        );
        // SAFETY: a valid value.
        unsafe {
            if (*bn).size == 0 {
                return 0;
            }
            check!(
                !(*bn).data.is_null(),
                "xmlSecBnPrependZeroIfMsbSet",
                c"data != NULL",
                -1
            );
            if *(*bn).data < 0x80 {
                return 0;
            }
            if !prepend_zero(bn, here!("xmlSecBnPrependZeroIfMsbSet")) {
                return -1;
            }
        }
        0
    })
}

/// The bytes the caller's `data` points to, or a report of a null pointer
/// with a size at `here`.
///
/// # Safety
/// `data` is null or readable for `size` bytes.
unsafe fn caller_bytes<'a>(data: *const u8, size: usize, here: errors::Here) -> Option<&'a [u8]> {
    if data.is_null() {
        if size > 0 {
            errors::invalid_data(
                here,
                std::ptr::null(),
                "data is NULL while dataSize is not zero",
            );
            return None;
        }
        return Some(&[]);
    }
    // SAFETY: by the caller's contract.
    Some(unsafe { std::slice::from_raw_parts(data, size) })
}

/// `xmlSecBnCompare`: compares the value with the big-endian `data`,
/// leading zeros of either ignored: zero when equal, negative when the value
/// is less (or on failure), positive when greater.
///
/// # Safety
/// `bn` is null or a valid value; `data` is null or readable for `data_size`
/// bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnCompare(
    bn: *mut XmlSecBn,
    data: *const u8,
    data_size: usize,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnCompare", c"bn != NULL", -1);
        // SAFETY: by the caller's contract.
        let Some(other) = (unsafe { caller_bytes(data, data_size, here!("xmlSecBnCompare")) })
        else {
            return -1;
        };
        // SAFETY: a valid value, only read.
        compared(integer::compare(unsafe { bytes(bn) }, other))
    })
}

/// `xmlSecBnCompareReverse`: compares the value with the little-endian
/// `data`, as [`xmlSecBnCompare`] does.
///
/// # Safety
/// As for [`xmlSecBnCompare`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnCompareReverse(
    bn: *mut XmlSecBn,
    data: *const u8,
    data_size: usize,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnCompareReverse", c"bn != NULL", -1);
        // SAFETY: by the caller's contract.
        let Some(other) =
            (unsafe { caller_bytes(data, data_size, here!("xmlSecBnCompareReverse")) })
        else {
            return -1;
        };
        // SAFETY: a valid value, only read.
        compared(integer::compare_reversed(unsafe { bytes(bn) }, other))
    })
}

/// `xmlSecBnGetNodeValue`: replaces the value with `cur`'s content read in
/// `format`, then reverses it when `reverse` is set. Empty Base64 content is
/// an empty value; empty hex or decimal content the canonical zero.
///
/// # Safety
/// `bn` is null or a valid value; `cur` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnGetNodeValue(
    bn: *mut XmlSecBn,
    cur: *mut XmlNode,
    format: c_int,
    reverse: c_int,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnGetNodeValue", c"bn != NULL", -1);
        check!(!cur.is_null(), "xmlSecBnGetNodeValue", c"cur != NULL", -1);
        let here = here!("xmlSecBnGetNodeValue");
        // SAFETY: a valid value and a live node; the content is freed on
        // every path.
        unsafe {
            match format {
                FORMAT_BASE64 => {
                    if xmlSecBufferBase64NodeContentRead(bn, cur) < 0 {
                        errors::internal(
                            here,
                            std::ptr::null(),
                            c"xmlSecBufferBase64NodeContentRead",
                        );
                        return -1;
                    }
                }
                FORMAT_HEX | FORMAT_DEC => {
                    let content = super::xmltree::xmlSecGetNodeContentAndTrim(cur);
                    if content.is_null() {
                        errors::internal(here, std::ptr::null(), c"xmlSecGetNodeContentAndTrim");
                        return -1;
                    }
                    let (read, name) = if format == FORMAT_HEX {
                        (xmlSecBnFromHexString(bn, content), c"xmlSecBnFromHexString")
                    } else {
                        (xmlSecBnFromDecString(bn, content), c"xmlSecBnFromDecString")
                    };
                    free(content.cast());
                    if read < 0 {
                        errors::internal(here, std::ptr::null(), name);
                        return -1;
                    }
                }
                _ => {
                    errors::invalid_data(here, std::ptr::null(), "unsupported BN format");
                    return -1;
                }
            }
            if reverse != 0 && xmlSecBnReverse(bn) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBnReverse");
                return -1;
            }
        }
        0
    })
}

/// `xmlSecBnSetNodeValue`: replaces `cur`'s content with the value written
/// in `format` (Base64 in lines of the default line size), between line
/// feeds when `addLineBreaks` is set. The value is reversed in place first
/// when `reverse` is set, and stays reversed if a later step fails; it is
/// formatted before the node changes, so a value that cannot be formatted
/// leaves the node as it was.
///
/// # Safety
/// `bn` is null or a valid value; `cur` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnSetNodeValue(
    bn: *mut XmlSecBn,
    cur: *mut XmlNode,
    format: c_int,
    reverse: c_int,
    add_line_breaks: c_int,
) -> c_int {
    contain(-1, || {
        check!(!bn.is_null(), "xmlSecBnSetNodeValue", c"bn != NULL", -1);
        check!(!cur.is_null(), "xmlSecBnSetNodeValue", c"cur != NULL", -1);
        let here = here!("xmlSecBnSetNodeValue");
        // The format is checked before the reversal, which is not undone.
        if !matches!(format, FORMAT_BASE64 | FORMAT_HEX | FORMAT_DEC) {
            errors::invalid_data(here, std::ptr::null(), "unsupported BN format");
            return -1;
        }
        // SAFETY: a valid value and a live node; the formatted text is
        // freed on every path.
        unsafe {
            if reverse != 0 && xmlSecBnReverse(bn) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBnReverse");
                return -1;
            }
            let (content, failed) = match format {
                FORMAT_BASE64 => {
                    let (data, size) = ((*bn).data, (*bn).size);
                    if size > 0 && data.is_null() {
                        errors::internal(here, std::ptr::null(), c"xmlSecBufferGetData");
                        return -1;
                    }
                    (
                        super::base64::xmlSecBase64Encode(
                            data,
                            size,
                            super::base64::xmlSecBase64GetDefaultLineSize(),
                        ),
                        c"xmlSecBase64Encode",
                    )
                }
                FORMAT_HEX => (xmlSecBnToHexString(bn), c"xmlSecBnToHexString"),
                _ => (xmlSecBnToDecString(bn), c"xmlSecBnToDecString"),
            };
            if content.is_null() {
                errors::internal(here, std::ptr::null(), failed);
                return -1;
            }
            // The formatted value is ASCII, so it is text.
            let text = super::tree::c_text(content).map(str::to_owned);
            free(content.cast());
            let line_feed = if add_line_breaks != 0 {
                super::tree::c_text(super::xmltree::xmlSecGetDefaultLineFeed())
            } else {
                Some("")
            };
            let (Some(text), Some(line_feed)) = (text, line_feed) else {
                errors::xml_failed_at(here, cur, c"xmlNodeSetContent");
                return -1;
            };
            if super::tree::nodes::set_content(cur, line_feed).is_err() {
                errors::xml_failed_at(here, cur, c"xmlNodeSetContent");
                return -1;
            }
            if super::tree::nodes::add_content(cur, &text).is_err() {
                errors::xml_failed_at(here, cur, c"xmlNodeAddContent");
                return -1;
            }
            if add_line_breaks != 0 && super::tree::nodes::add_content(cur, line_feed).is_err() {
                errors::xml_failed_at(here, cur, c"xmlNodeAddContent");
                return -1;
            }
        }
        0
    })
}

/// `xmlSecBnBlobSetNodeValue`: [`xmlSecBnSetNodeValue`] for the value whose
/// `dataSize` big-endian bytes `data` holds.
///
/// # Safety
/// `data` is null or readable for `data_size` bytes; `cur` is null or a
/// live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBnBlobSetNodeValue(
    data: *const u8,
    data_size: usize,
    cur: *mut XmlNode,
    format: c_int,
    reverse: c_int,
    add_line_breaks: c_int,
) -> c_int {
    contain(-1, || {
        check!(
            !data.is_null() || data_size == 0,
            "xmlSecBnBlobSetNodeValue",
            c"(data != NULL) || (dataSize == 0)",
            -1
        );
        check!(
            !cur.is_null(),
            "xmlSecBnBlobSetNodeValue",
            c"cur != NULL",
            -1
        );
        let here = here!("xmlSecBnBlobSetNodeValue");
        let mut bn = XmlSecBuffer {
            data: std::ptr::null_mut(),
            size: 0,
            max_size: 0,
            alloc_mode: 0,
            flags: 0,
        };
        let bn = &raw mut bn;
        // SAFETY: a value on this stack frame, finalized on every path once
        // initialized; the caller's bytes and node by its contract.
        unsafe {
            if xmlSecBnInitialize(bn, data_size) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBnInitialize");
                return -1;
            }
            let ret = if xmlSecBnSetData(bn, data, data_size) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBnSetData");
                -1
            } else if xmlSecBnSetNodeValue(bn, cur, format, reverse, add_line_breaks) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecBnSetNodeValue");
                -1
            } else {
                0
            };
            xmlSecBnFinalize(bn);
            ret
        }
    })
}
