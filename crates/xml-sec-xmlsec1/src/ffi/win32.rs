//! `xmlsec/xmltree.h` on Windows: the conversions between UTF-8, the system
//! code page and UTF-16 strings. Each result is allocated for the caller to
//! release with the library's free function. The `Tstr` helpers take and
//! give UTF-16 strings, as libxmlsec1 builds for Windows with `UNICODE` by
//! default, and the headers declare them with UTF-16 types whatever the
//! consumer's `UNICODE` define.

use std::ffi::c_char;

use windows_sys::Win32::Globalization::{
    CP_ACP, CP_UTF8, MultiByteToWideChar, WideCharToMultiByte,
};

use super::errors::{self, Here, check, here};
use super::{contain, free, malloc};

/// The UTF-16 string the NUL-terminated `str` in `code_page` converts to,
/// with its terminator; null after a report at `here`.
///
/// # Safety
/// `str` is NUL-terminated.
unsafe fn to_wide(here: Here, str: *const u8, code_page: u32) -> *mut u16 {
    // SAFETY: a NUL-terminated input measured, then converted into a
    // buffer of the measured length.
    unsafe {
        let len = MultiByteToWideChar(code_page, 0, str, -1, std::ptr::null_mut(), 0);
        let Some(count) = usize::try_from(len).ok().filter(|count| *count > 0) else {
            errors::internal(here, std::ptr::null(), c"MultiByteToWideChar");
            return std::ptr::null_mut();
        };
        let bytes = size_of::<u16>() * count;
        let wide = malloc(bytes).cast::<u16>();
        if wide.is_null() {
            errors::malloc_failed(here, std::ptr::null(), bytes);
            return wide;
        }
        if MultiByteToWideChar(code_page, 0, str, -1, wide, len) <= 0 {
            errors::internal(here, std::ptr::null(), c"MultiByteToWideChar");
            free(wide.cast());
            return std::ptr::null_mut();
        }
        wide
    }
}

/// The NUL-terminated string in `code_page` the UTF-16 string `wide`
/// converts to; null after a report at `here`.
///
/// # Safety
/// `wide` is NUL-terminated.
unsafe fn from_wide(here: Here, wide: *const u16, code_page: u32) -> *mut u8 {
    // SAFETY: a NUL-terminated input measured, then converted into a
    // buffer of the measured length.
    unsafe {
        let len = WideCharToMultiByte(
            code_page,
            0,
            wide,
            -1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        let Some(count) = usize::try_from(len).ok().filter(|count| *count > 0) else {
            errors::internal(here, std::ptr::null(), c"WideCharToMultiByte");
            return std::ptr::null_mut();
        };
        let text = malloc(count).cast::<u8>();
        if text.is_null() {
            errors::malloc_failed(here, std::ptr::null(), count);
            return text;
        }
        if WideCharToMultiByte(
            code_page,
            0,
            wide,
            -1,
            text,
            len,
            std::ptr::null(),
            std::ptr::null_mut(),
        ) <= 0
        {
            errors::internal(here, std::ptr::null(), c"WideCharToMultiByte");
            free(text.cast());
            return std::ptr::null_mut();
        }
        text
    }
}

/// `xmlSecWin32ConvertUtf8ToUnicode`: the UTF-16 form of the UTF-8 `str`.
///
/// # Safety
/// `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertUtf8ToUnicode(str: *const u8) -> *mut u16 {
    contain(std::ptr::null_mut(), || {
        check!(
            !str.is_null(),
            "xmlSecWin32ConvertUtf8ToUnicode",
            c"str != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: a NUL-terminated string.
        unsafe { to_wide(here!("xmlSecWin32ConvertUtf8ToUnicode"), str, CP_UTF8) }
    })
}

/// `xmlSecWin32ConvertUnicodeToUtf8`: the UTF-8 form of the UTF-16 `str`.
///
/// # Safety
/// `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertUnicodeToUtf8(str: *const u16) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        check!(
            !str.is_null(),
            "xmlSecWin32ConvertUnicodeToUtf8",
            c"str != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: a NUL-terminated string.
        unsafe { from_wide(here!("xmlSecWin32ConvertUnicodeToUtf8"), str, CP_UTF8) }
    })
}

/// `xmlSecWin32ConvertLocaleToUnicode`: the UTF-16 form of `str` in the
/// system code page.
///
/// # Safety
/// `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertLocaleToUnicode(str: *const c_char) -> *mut u16 {
    contain(std::ptr::null_mut(), || {
        check!(
            !str.is_null(),
            "xmlSecWin32ConvertLocaleToUnicode",
            c"str != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: a NUL-terminated string.
        unsafe {
            to_wide(
                here!("xmlSecWin32ConvertLocaleToUnicode"),
                str.cast(),
                CP_ACP,
            )
        }
    })
}

/// `xmlSecWin32ConvertLocaleToUtf8`: the UTF-8 form of `str` in the system
/// code page, through UTF-16.
///
/// # Safety
/// `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertLocaleToUtf8(str: *const c_char) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        check!(
            !str.is_null(),
            "xmlSecWin32ConvertLocaleToUtf8",
            c"str != NULL",
            std::ptr::null_mut()
        );
        let here = here!("xmlSecWin32ConvertLocaleToUtf8");
        // SAFETY: a NUL-terminated string; the UTF-16 copy is freed.
        unsafe {
            let wide = xmlSecWin32ConvertLocaleToUnicode(str);
            if wide.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecWin32ConvertLocaleToUnicode");
                return std::ptr::null_mut();
            }
            let text = from_wide(here, wide, CP_UTF8);
            free(wide.cast());
            text
        }
    })
}

/// `xmlSecWin32ConvertUtf8ToLocale`: the system code page form of the UTF-8
/// `str`, through UTF-16.
///
/// # Safety
/// `str` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertUtf8ToLocale(str: *const u8) -> *mut c_char {
    contain(std::ptr::null_mut(), || {
        check!(
            !str.is_null(),
            "xmlSecWin32ConvertUtf8ToLocale",
            c"str != NULL",
            std::ptr::null_mut()
        );
        let here = here!("xmlSecWin32ConvertUtf8ToLocale");
        // SAFETY: a NUL-terminated string; the UTF-16 copy is freed.
        unsafe {
            let wide = xmlSecWin32ConvertUtf8ToUnicode(str);
            if wide.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecWin32ConvertUtf8ToUnicode");
                return std::ptr::null_mut();
            }
            let text = from_wide(here, wide, CP_ACP);
            free(wide.cast());
            text.cast()
        }
    })
}

/// `xmlSecWin32ConvertTstrToUtf8`: [`xmlSecWin32ConvertUnicodeToUtf8`], the
/// `TSTR` of a `UNICODE` build being UTF-16.
///
/// # Safety
/// As for [`xmlSecWin32ConvertUnicodeToUtf8`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertTstrToUtf8(str: *const u16) -> *mut u8 {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecWin32ConvertUnicodeToUtf8(str) }
}

/// `xmlSecWin32ConvertUtf8ToTstr`: [`xmlSecWin32ConvertUtf8ToUnicode`], the
/// `TSTR` of a `UNICODE` build being UTF-16.
///
/// # Safety
/// As for [`xmlSecWin32ConvertUtf8ToUnicode`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecWin32ConvertUtf8ToTstr(str: *const u8) -> *mut u16 {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecWin32ConvertUtf8ToUnicode(str) }
}

#[cfg(test)]
mod tests;
