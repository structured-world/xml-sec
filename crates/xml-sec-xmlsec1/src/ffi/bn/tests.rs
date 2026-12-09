//! The big-number arithmetic and conversions at their boundaries: empty
//! values, carries and borrows, division remainders, the most significant
//! bit set and clear, the string limits and every refusal.

use std::ffi::{CStr, c_int};

use super::{
    XmlSecBn, xmlSecBnAdd, xmlSecBnCompare, xmlSecBnCompareReverse, xmlSecBnCreate,
    xmlSecBnDestroy, xmlSecBnDiv, xmlSecBnFromDecString, xmlSecBnFromHexString, xmlSecBnFromString,
    xmlSecBnGetData, xmlSecBnGetSize, xmlSecBnMul, xmlSecBnPrependZeroIfMsbSet, xmlSecBnSetData,
    xmlSecBnToDecString, xmlSecBnToHexString, xmlSecBnToString,
};
use crate::ffi::free;

/// `XMLSEC_BN_TO_STRING_MAX_SIZE`: the compatibility profile's
/// `max_big_integer_bytes`, under which the library runs by default.
const TO_STRING_MAX_SIZE: usize = 256;
/// `XMLSEC_BN_FROM_STRING_MAX_LEN`: the compatibility profile's
/// `max_big_integer_text_bytes`.
const FROM_STRING_MAX_LEN: usize = TO_STRING_MAX_SIZE * 8;

/// A created value, destroyed on drop.
struct Bn(*mut XmlSecBn);

impl Bn {
    fn new(bytes: &[u8]) -> Self {
        // SAFETY: creation takes any size; the bytes are readable.
        unsafe {
            let bn = xmlSecBnCreate(0);
            assert!(!bn.is_null(), "the value is created");
            assert_eq!(xmlSecBnSetData(bn, bytes.as_ptr(), bytes.len()), 0);
            Self(bn)
        }
    }

    fn bytes(&self) -> Vec<u8> {
        // SAFETY: a live value; its data holds `size` bytes.
        unsafe {
            let size = xmlSecBnGetSize(self.0);
            let data = xmlSecBnGetData(self.0);
            if size == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(data, size).to_vec()
            }
        }
    }

    /// The value written in `base`, or none on refusal.
    fn to_string(&self, base: usize) -> Option<String> {
        // SAFETY: a live value; the string is the caller's to free.
        unsafe { owned(xmlSecBnToString(self.0, base)) }
    }

    /// Reads `text` in `base`; the result code.
    fn read(&self, text: &CStr, base: usize) -> c_int {
        // SAFETY: a live value and a NUL-terminated string.
        unsafe { xmlSecBnFromString(self.0, text.as_ptr().cast(), base) }
    }
}

impl Drop for Bn {
    fn drop(&mut self) {
        // SAFETY: created by `new`, destroyed once.
        unsafe { xmlSecBnDestroy(self.0) };
    }
}

/// The text of a string the library allocated, freed here.
///
/// # Safety
/// `text` is null or a NUL-terminated string from the library's allocator.
unsafe fn owned(text: *mut u8) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: by the caller's contract.
    unsafe {
        let value = CStr::from_ptr(text.cast()).to_str().map(str::to_owned).ok();
        free(text.cast());
        value
    }
}

#[test]
fn an_empty_or_blank_string_reads_as_the_canonical_zero() {
    // A value without digits is the single 0x00 byte, not an empty buffer.
    let bn = Bn::new(&[1, 2, 3]);
    for text in [c"", c" \t\r\n "] {
        assert_eq!(bn.read(text, 16), 0);
        assert_eq!(bn.bytes(), [0]);
    }
}

#[test]
fn strings_read_with_carries_leading_zeros_and_embedded_blanks() {
    // Digits accumulate by multiply-and-add, so a carry grows the value and
    // leading zero digits leave no leading zero byte; blanks anywhere count
    // for nothing.
    let bn = Bn::new(&[]);
    assert_eq!(bn.read(c"256", 10), 0);
    assert_eq!(bn.bytes(), [1, 0]);
    assert_eq!(bn.read(c"00ff", 16), 0);
    assert_eq!(bn.bytes(), [0xff]);
    assert_eq!(bn.read(c"1 0\n0", 2), 0);
    assert_eq!(bn.bytes(), [4]);
    // SAFETY: a live value and NUL-terminated strings.
    unsafe {
        assert_eq!(xmlSecBnFromHexString(bn.0, c"aBcD".as_ptr().cast()), 0);
        assert_eq!(bn.bytes(), [0xab, 0xcd]);
        assert_eq!(xmlSecBnFromDecString(bn.0, c"65535".as_ptr().cast()), 0);
        assert_eq!(bn.bytes(), [0xff, 0xff]);
    }
}

#[test]
fn a_sign_a_foreign_digit_or_a_base_out_of_range_is_refused() {
    // The value is unsigned: a sign is no digit; a digit at or above the
    // base, or a base outside 2..=16, fails.
    let bn = Bn::new(&[]);
    for (text, base) in [
        (c"-1", 10),
        (c"+1", 10),
        (c"12a", 10),
        (c"2", 2),
        (c"g", 16),
    ] {
        assert_eq!(bn.read(text, base), -1, "{text:?} in base {base}");
    }
    assert_eq!(bn.read(c"1", 1), -1);
    assert_eq!(bn.read(c"1", 17), -1);
}

#[test]
fn the_string_length_limit_admits_its_bound_and_refuses_one_more() {
    // `XMLSEC_BN_FROM_STRING_MAX_LEN` characters are read; one more is not.
    let bn = Bn::new(&[]);
    let at = std::ffi::CString::new("1".repeat(FROM_STRING_MAX_LEN)).unwrap();
    assert_eq!(bn.read(&at, 2), 0);
    assert_eq!(bn.bytes(), vec![0xff; TO_STRING_MAX_SIZE]);
    let over = std::ffi::CString::new("1".repeat(FROM_STRING_MAX_LEN + 1)).unwrap();
    assert_eq!(bn.read(&over, 2), -1);
}

#[test]
fn a_deployment_policy_narrows_both_string_limits() {
    // The limits come from the library's policy: a deployment layer that
    // narrows them refuses a string and a value the default admits.
    crate::ffi::tests::own_process();
    let bn = Bn::new(&[0xff, 0xff, 0xff]);
    assert_eq!(bn.to_string(16).as_deref(), Some("FFFFFF"));
    assert_eq!(bn.read(c"123456", 10), 0);
    let toml = r#"
schema_version = 1
[profiles.deployment]
base = "XmlSecCompatible"
[profiles.deployment.verification.resources]
max_big_integer_bytes = 2
max_big_integer_text_bytes = 5
"#;
    // SAFETY: the document's bytes and a NUL-terminated name.
    let restricted = unsafe {
        crate::ffi::policy::xsPolicyRestrict(toml.as_ptr(), toml.len(), c"deployment".as_ptr())
    };
    assert_eq!(restricted, 0);
    assert_eq!(bn.read(c"12345", 10), 0);
    assert_eq!(bn.bytes(), [0x30, 0x39]);
    assert_eq!(bn.to_string(10).as_deref(), Some("12345"));
    assert_eq!(bn.read(c"123456", 10), -1);
    assert_eq!(Bn::new(&[1, 0, 0]).to_string(16), None);
}

#[test]
fn values_write_without_leading_zeros_and_zero_as_one_digit() {
    // An empty value and one of zero bytes both write `0`; hex digits are
    // uppercase.
    assert_eq!(Bn::new(&[]).to_string(10).as_deref(), Some("0"));
    assert_eq!(Bn::new(&[0, 0]).to_string(16).as_deref(), Some("0"));
    assert_eq!(Bn::new(&[0, 1, 0]).to_string(10).as_deref(), Some("256"));
    assert_eq!(
        Bn::new(&[0xab, 0xcd]).to_string(16).as_deref(),
        Some("ABCD")
    );
    assert_eq!(Bn::new(&[5]).to_string(2).as_deref(), Some("101"));
    let bn = Bn::new(&[0xff, 0xfe]);
    // SAFETY: a live value; the strings are the caller's to free.
    unsafe {
        assert_eq!(owned(xmlSecBnToHexString(bn.0)).as_deref(), Some("FFFE"));
        assert_eq!(owned(xmlSecBnToDecString(bn.0)).as_deref(), Some("65534"));
    }
    // The conversion copies the value; the value itself stays.
    assert_eq!(bn.bytes(), [0xff, 0xfe]);
}

#[test]
fn the_size_limit_writes_its_bound_and_refuses_one_byte_more() {
    // A value of `XMLSEC_BN_TO_STRING_MAX_SIZE` bytes writes; one more does
    // not, and a base outside 2..=16 is refused.
    let at = Bn::new(&vec![0xff; TO_STRING_MAX_SIZE]);
    assert_eq!(at.to_string(2), Some("1".repeat(FROM_STRING_MAX_LEN)));
    assert_eq!(
        Bn::new(&vec![1; TO_STRING_MAX_SIZE + 1]).to_string(16),
        None
    );
    assert_eq!(Bn::new(&[1]).to_string(1), None);
    assert_eq!(Bn::new(&[1]).to_string(17), None);
}

#[test]
fn multiplication_carries_into_new_leading_bytes() {
    // The carry out of the most significant byte becomes new leading bytes;
    // one is the identity, zero and negative multipliers are refused.
    let bn = Bn::new(&[0xff]);
    // SAFETY: a live value.
    unsafe {
        assert_eq!(xmlSecBnMul(bn.0, 2), 0);
        assert_eq!(bn.bytes(), [1, 0xfe]);
        assert_eq!(xmlSecBnMul(bn.0, 65536), 0);
        assert_eq!(bn.bytes(), [1, 0xfe, 0, 0]);
        assert_eq!(xmlSecBnMul(bn.0, 1), 0);
        assert_eq!(bn.bytes(), [1, 0xfe, 0, 0]);
        assert_eq!(xmlSecBnMul(bn.0, 0), -1);
        assert_eq!(xmlSecBnMul(bn.0, -3), -1);
    }
    // An empty value stays empty.
    let empty = Bn::new(&[]);
    // SAFETY: a live value.
    assert_eq!(unsafe { xmlSecBnMul(empty.0, 7) }, 0);
    assert_eq!(empty.bytes(), Vec::<u8>::new());
}

#[test]
fn division_keeps_the_remainder_and_a_canonical_quotient() {
    // The quotient loses its leading zero bytes, a zero quotient is one 0x00
    // byte, and division by one still normalizes.
    let mut remainder = -1;
    let bn = Bn::new(&[1, 0]);
    // SAFETY: a live value and a writable remainder.
    unsafe {
        assert_eq!(xmlSecBnDiv(bn.0, 2, &raw mut remainder), 0);
        assert_eq!((bn.bytes(), remainder), (vec![0x80], 0));
        assert_eq!(xmlSecBnDiv(bn.0, 3, &raw mut remainder), 0);
        assert_eq!((bn.bytes(), remainder), (vec![42], 2));
        assert_eq!(xmlSecBnDiv(bn.0, 100, &raw mut remainder), 0);
        assert_eq!((bn.bytes(), remainder), (vec![0], 42));
        bn_set(&bn, &[0, 0, 5]);
        assert_eq!(xmlSecBnDiv(bn.0, 1, &raw mut remainder), 0);
        assert_eq!((bn.bytes(), remainder), (vec![5], 0));
        assert_eq!(xmlSecBnDiv(bn.0, 0, &raw mut remainder), -1);
        assert_eq!(xmlSecBnDiv(bn.0, 2, std::ptr::null_mut()), -1);
    }
    // An empty value divides to the canonical zero.
    let empty = Bn::new(&[]);
    // SAFETY: a live value and a writable remainder.
    assert_eq!(unsafe { xmlSecBnDiv(empty.0, 7, &raw mut remainder) }, 0);
    assert_eq!((empty.bytes(), remainder), (vec![0], 0));
}

/// Replaces `bn`'s bytes.
fn bn_set(bn: &Bn, bytes: &[u8]) {
    // SAFETY: a live value and readable bytes.
    let ret = unsafe { xmlSecBnSetData(bn.0, bytes.as_ptr(), bytes.len()) };
    assert_eq!(ret, 0);
}

#[test]
fn addition_carries_and_subtraction_borrows_to_a_canonical_result() {
    // A carry out of the top byte prepends; a borrow runs through zero bytes
    // and the result loses its leading zeros, reaching the canonical zero.
    let bn = Bn::new(&[0xff]);
    // SAFETY: a live value.
    unsafe {
        assert_eq!(xmlSecBnAdd(bn.0, 1), 0);
        assert_eq!(bn.bytes(), [1, 0]);
        assert_eq!(xmlSecBnAdd(bn.0, -1), 0);
        assert_eq!(bn.bytes(), [0xff]);
        assert_eq!(xmlSecBnAdd(bn.0, -0xff), 0);
        assert_eq!(bn.bytes(), [0]);
        assert_eq!(xmlSecBnAdd(bn.0, 0), 0);
        assert_eq!(bn.bytes(), [0]);
        assert_eq!(xmlSecBnAdd(bn.0, 0x0102_0304), 0);
        assert_eq!(bn.bytes(), [1, 2, 3, 4]);
    }
}

#[test]
fn subtraction_below_zero_is_refused_and_int_min_is_exact() {
    // A value smaller than the subtrahend fails, an empty value included;
    // `INT_MIN` subtracts exactly 2^31 without overflowing.
    let bn = Bn::new(&[5]);
    let empty = Bn::new(&[]);
    let large = Bn::new(&[0x80, 0, 0, 0]);
    // SAFETY: live values.
    unsafe {
        assert_eq!(xmlSecBnAdd(bn.0, -6), -1);
        assert_eq!(xmlSecBnAdd(empty.0, -1), -1);
        assert_eq!(xmlSecBnAdd(large.0, c_int::MIN), 0);
    }
    assert_eq!(large.bytes(), [0]);
}

#[test]
fn a_zero_byte_is_prepended_exactly_when_the_top_bit_is_set() {
    // The DER INTEGER content of a non-negative value (X.690 8.3.2): a set
    // top bit gets a 0x00 byte, a clear one or an empty value none.
    for (before, after) in [
        (&[0x80][..], &[0, 0x80][..]),
        (&[0xff, 1], &[0, 0xff, 1]),
        (&[0x7f], &[0x7f]),
        (&[], &[]),
    ] {
        let bn = Bn::new(before);
        // SAFETY: a live value.
        assert_eq!(unsafe { xmlSecBnPrependZeroIfMsbSet(bn.0) }, 0);
        assert_eq!(bn.bytes(), after, "{before:?}");
    }
}

#[test]
fn comparisons_ignore_leading_zeros_and_refuse_a_null_with_a_size() {
    // Values compare by magnitude whatever their leading zero bytes, an
    // empty value equals zero, and a null pointer with a size is refused.
    let bn = Bn::new(&[0, 0, 2, 1]);
    let compare = |data: &[u8]| {
        // SAFETY: a live value and readable bytes.
        unsafe { xmlSecBnCompare(bn.0, data.as_ptr(), data.len()) }
    };
    let reverse = |data: &[u8]| {
        // SAFETY: a live value and readable bytes.
        unsafe { xmlSecBnCompareReverse(bn.0, data.as_ptr(), data.len()) }
    };
    assert_eq!(compare(&[2, 1]), 0);
    assert_eq!(compare(&[0, 2, 1]), 0);
    assert!(compare(&[2, 2]) < 0);
    assert!(compare(&[2, 0]) > 0);
    assert!(compare(&[1, 0, 0]) < 0);
    assert!(compare(&[1]) > 0);
    assert_eq!(reverse(&[1, 2, 0, 0]), 0);
    assert!(reverse(&[2, 2]) < 0);
    assert!(reverse(&[0, 2]) > 0);
    // SAFETY: a live value; the null pointers carry the sizes tested.
    unsafe {
        assert_eq!(xmlSecBnCompare(bn.0, std::ptr::null(), 1), -1);
        assert_eq!(xmlSecBnCompareReverse(bn.0, std::ptr::null(), 1), -1);
        assert!(xmlSecBnCompare(bn.0, std::ptr::null(), 0) > 0);
    }
    let zero = Bn::new(&[0]);
    // SAFETY: a live value and empty data.
    assert_eq!(unsafe { xmlSecBnCompare(zero.0, std::ptr::null(), 0) }, 0);
}
