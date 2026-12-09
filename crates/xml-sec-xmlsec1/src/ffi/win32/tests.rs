//! The Windows string conversions: UTF-8 and UTF-16 round trips, the
//! system code page for ASCII text, the `Tstr` helpers as UTF-16 and the
//! refusal of a null string.

use super::{
    xmlSecWin32ConvertLocaleToUnicode, xmlSecWin32ConvertLocaleToUtf8,
    xmlSecWin32ConvertTstrToUtf8, xmlSecWin32ConvertUnicodeToUtf8, xmlSecWin32ConvertUtf8ToLocale,
    xmlSecWin32ConvertUtf8ToTstr, xmlSecWin32ConvertUtf8ToUnicode,
};
use crate::ffi::free;

/// The UTF-16 units of a NUL-terminated string the library allocated, freed
/// here.
///
/// # Safety
/// `wide` is a NUL-terminated string from the library's allocator.
unsafe fn wide_units(wide: *mut u16) -> Vec<u16> {
    assert!(!wide.is_null(), "the conversion succeeds");
    // SAFETY: by the caller's contract.
    unsafe {
        let mut len = 0;
        while *wide.add(len) != 0 {
            len += 1;
        }
        let units = std::slice::from_raw_parts(wide, len).to_vec();
        free(wide.cast());
        units
    }
}

/// The bytes of a NUL-terminated string the library allocated, freed here.
///
/// # Safety
/// `text` is a NUL-terminated string from the library's allocator.
unsafe fn text_bytes(text: *mut u8) -> Vec<u8> {
    assert!(!text.is_null(), "the conversion succeeds");
    // SAFETY: by the caller's contract.
    unsafe {
        let bytes = std::ffi::CStr::from_ptr(text.cast()).to_bytes().to_vec();
        free(text.cast());
        bytes
    }
}

#[test]
fn utf8_and_utf16_convert_both_ways() {
    // Non-ASCII text survives the round trip through UTF-16, and the `Tstr`
    // helpers of a `UNICODE` build are the UTF-16 ones.
    let text = "caf\u{e9} \u{20ac} \u{1f600}";
    let input = std::ffi::CString::new(text).unwrap();
    let expected: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: NUL-terminated inputs; every result is freed.
    unsafe {
        let wide = xmlSecWin32ConvertUtf8ToUnicode(input.as_ptr().cast());
        let tstr = xmlSecWin32ConvertUtf8ToTstr(input.as_ptr().cast());
        assert_eq!(wide_units(tstr), expected);
        let back = xmlSecWin32ConvertUnicodeToUtf8(wide);
        let via_tstr = xmlSecWin32ConvertTstrToUtf8(wide);
        assert_eq!(text_bytes(back), text.as_bytes());
        assert_eq!(text_bytes(via_tstr), text.as_bytes());
        assert_eq!(wide_units(wide), expected);
    }
}

#[test]
fn ascii_text_converts_through_the_system_code_page() {
    // Every Windows code page holds ASCII as itself.
    let input = c"Signature 42";
    // SAFETY: NUL-terminated inputs; every result is freed.
    unsafe {
        let wide = xmlSecWin32ConvertLocaleToUnicode(input.as_ptr());
        assert_eq!(
            wide_units(wide),
            "Signature 42".encode_utf16().collect::<Vec<_>>()
        );
        assert_eq!(
            text_bytes(xmlSecWin32ConvertLocaleToUtf8(input.as_ptr())),
            b"Signature 42"
        );
        assert_eq!(
            text_bytes(xmlSecWin32ConvertUtf8ToLocale(input.as_ptr().cast()).cast()),
            b"Signature 42"
        );
    }
}

#[test]
fn a_null_string_is_refused() {
    // Each conversion asserts its input, as libxmlsec1's does.
    // SAFETY: null inputs are refused before use.
    unsafe {
        assert!(xmlSecWin32ConvertUtf8ToUnicode(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertUnicodeToUtf8(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertLocaleToUnicode(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertLocaleToUtf8(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertUtf8ToLocale(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertTstrToUtf8(std::ptr::null()).is_null());
        assert!(xmlSecWin32ConvertUtf8ToTstr(std::ptr::null()).is_null());
    }
}
