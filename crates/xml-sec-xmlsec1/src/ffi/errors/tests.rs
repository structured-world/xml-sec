//! Error reporting against libxmlsec1's semantics: the reason table, the
//! callback priority, message formatting and overlong messages. Each test that sets
//! a callback checks that it runs in its own process, so the process-wide
//! callbacks it sets are its own.

use crate::ffi::tests::own_process;

use super::{
    ErrorsCallback, MESSAGE_CAPACITY, R_ASSERTION, here, report, xmlSecError,
    xmlSecErrorsClearCallback, xmlSecErrorsGetCode, xmlSecErrorsGetMsg, xmlSecErrorsSetCallback,
    xmlSecErrorsSetSystemCallback, xmlSecErrorsShutdown,
};
use std::ffi::{CStr, c_char, c_int};
use std::sync::Mutex;

/// A shutdown returns the default callback's output to enabled, as
/// libxmlsec1 resets it, so a later initialization starts fresh.
#[test]
fn a_shutdown_enables_the_default_output_again() {
    own_process();
    // SAFETY: the process-wide error state is this test's alone.
    unsafe {
        super::xmlSecErrorsDefaultCallbackEnableOutput(0);
        assert!(!super::PRINT.load(std::sync::atomic::Ordering::Relaxed));
        xmlSecErrorsShutdown();
        assert!(super::PRINT.load(std::sync::atomic::Ordering::Relaxed));
    }
}

/// One report as a callback received it.
#[derive(Debug, PartialEq, Eq)]
struct Report {
    func: String,
    object: Option<String>,
    subject: Option<String>,
    reason: c_int,
    message: String,
}

static REPORTS: Mutex<Vec<Report>> = Mutex::new(Vec::new());

fn text(value: *const c_char) -> Option<String> {
    if value.is_null() {
        return None;
    }
    // SAFETY: the library passes null or NUL-terminated strings.
    let text = unsafe { CStr::from_ptr(value) };
    Some(text.to_string_lossy().into_owned())
}

unsafe extern "C" fn record(
    _file: *const c_char,
    _line: c_int,
    func: *const c_char,
    object: *const c_char,
    subject: *const c_char,
    reason: c_int,
    message: *const c_char,
) {
    REPORTS.lock().expect("reports").push(Report {
        func: text(func).unwrap_or_default(),
        object: text(object),
        subject: text(subject),
        reason,
        message: text(message).unwrap_or_default(),
    });
}

unsafe extern "C" fn other(
    _file: *const c_char,
    _line: c_int,
    _func: *const c_char,
    _object: *const c_char,
    _subject: *const c_char,
    _reason: c_int,
    _message: *const c_char,
) {
    REPORTS.lock().expect("reports").push(Report {
        func: "system".into(),
        object: None,
        subject: None,
        reason: 0,
        message: String::new(),
    });
}

fn take() -> Vec<Report> {
    std::mem::take(&mut *REPORTS.lock().expect("reports"))
}

/// The table holds libxmlsec1's codes and messages in order, and positions
/// past it hold code 0 and no message.
#[test]
fn reason_table_matches_libxmlsec1() {
    // SAFETY: the table functions take any position.
    unsafe {
        assert_eq!(xmlSecErrorsGetCode(0), 1);
        assert_eq!(
            text(xmlSecErrorsGetMsg(0)).as_deref(),
            Some("xmlsec library function failed")
        );
        assert_eq!(xmlSecErrorsGetCode(25), 28);
        assert_eq!(
            text(xmlSecErrorsGetMsg(25)).as_deref(),
            Some("node not found")
        );
        assert_eq!(xmlSecErrorsGetCode(40), 53);
        assert_eq!(
            text(xmlSecErrorsGetMsg(40)).as_deref(),
            Some("maximum KeyInfoReference level")
        );
        assert_eq!(xmlSecErrorsGetCode(41), 54);
        assert_eq!(
            text(xmlSecErrorsGetMsg(41)).as_deref(),
            Some("maximum number of KeyInfo children")
        );
        assert_eq!(xmlSecErrorsGetCode(42), 55);
        assert_eq!(
            text(xmlSecErrorsGetMsg(42)).as_deref(),
            Some("maximum number of X509Data children")
        );
        assert_eq!(xmlSecErrorsGetCode(43), 56);
        assert_eq!(
            text(xmlSecErrorsGetMsg(43)).as_deref(),
            Some("maximum number of Transforms children")
        );
        assert_eq!(xmlSecErrorsGetCode(44), 57);
        assert_eq!(
            text(xmlSecErrorsGetMsg(44)).as_deref(),
            Some("maximum number of references")
        );
        assert_eq!(xmlSecErrorsGetCode(57), 100);
        assert_eq!(xmlSecErrorsGetCode(58), 101);
        assert_eq!(xmlSecErrorsGetCode(59), 102);
        assert_eq!(
            text(xmlSecErrorsGetMsg(59)).as_deref(),
            Some("dynamic library loading failed")
        );
        assert_eq!(xmlSecErrorsGetCode(60), 0);
        assert!(xmlSecErrorsGetMsg(60).is_null());
        assert_eq!(xmlSecErrorsGetCode(usize::MAX), 0);
    }
}

/// `xmlSecError` formats its message with printf semantics and passes every
/// field through unchanged.
#[test]
fn xml_sec_error_formats_the_message() {
    own_process();
    // SAFETY: the callback has the callback's signature; the format matches
    // its arguments.
    unsafe {
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        xmlSecError(
            c"f.c".as_ptr(),
            7,
            c"fn".as_ptr(),
            c"obj".as_ptr(),
            std::ptr::null(),
            12,
            c"size=%d;name=%s".as_ptr(),
            42 as c_int,
            c"x".as_ptr(),
        );
    }
    assert_eq!(
        take(),
        [Report {
            func: "fn".into(),
            object: Some("obj".into()),
            subject: None,
            reason: 12,
            message: "size=42;name=x".into(),
        }]
    );
}

/// The application's callback takes priority over the system one, and a
/// null application callback disables reporting although a system one is
/// set; a null message reports an empty one.
#[test]
fn user_callback_takes_priority_and_null_disables() {
    own_process();
    // SAFETY: the callbacks have the callback's signature.
    unsafe {
        xmlSecErrorsSetSystemCallback(Some(other as ErrorsCallback));
        report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, "a");
        assert_eq!(take().len(), 1);
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        xmlSecError(
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            R_ASSERTION,
            std::ptr::null(),
        );
        let reports = take();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].reason, R_ASSERTION);
        assert_eq!(reports[0].message, "");
        xmlSecErrorsSetCallback(None);
        report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, "a");
        assert_eq!(take(), []);
    }
}

/// Clearing the application's callback, null included, hands reports back to
/// the system callback.
#[test]
fn clearing_the_user_callback_restores_the_system_one() {
    own_process();
    // SAFETY: the callbacks have the callback's signature.
    unsafe {
        xmlSecErrorsSetSystemCallback(Some(other as ErrorsCallback));
        xmlSecErrorsSetCallback(None);
        report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, "a");
        assert_eq!(take(), []);
        xmlSecErrorsClearCallback();
        report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, "a");
        let reports = take();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].func, "system");
    }
}

/// A message that does not fit libxmlsec1's 1024-byte buffer is cut to its
/// first 1023 bytes, both for `xmlSecError` and for the library's own
/// reports, as libxmlsec1 keeps the truncated text; one that just fits is
/// kept whole.
#[test]
fn long_messages_are_truncated() {
    own_process();
    let fits = "x".repeat(MESSAGE_CAPACITY - 1);
    let long = "x".repeat(MESSAGE_CAPACITY);
    // SAFETY: the callback has the callback's signature; the formats have no
    // conversions.
    unsafe {
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        for text in [&fits, &long] {
            let format = std::ffi::CString::new(text.as_str()).expect("no NUL");
            xmlSecError(
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                format.as_ptr(),
            );
        }
    }
    report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, &fits);
    report(here!("probe"), std::ptr::null(), std::ptr::null(), 1, &long);
    let messages: Vec<String> = take().into_iter().map(|report| report.message).collect();
    assert_eq!(messages, [fits.clone(), fits.clone(), fits.clone(), fits]);
}

/// Shutting the library down clears both callbacks, as libxmlsec1 resets
/// them: the application callback set before no longer takes priority, so
/// a report goes to the system callback set after the shutdown.
#[test]
fn shutdown_resets_the_callbacks() {
    own_process();
    // SAFETY: the callbacks have the callback's signature.
    unsafe {
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        xmlSecErrorsSetSystemCallback(Some(record as ErrorsCallback));
        xmlSecErrorsShutdown();
        xmlSecErrorsSetSystemCallback(Some(other as ErrorsCallback));
    }
    report(
        here!("probe"),
        std::ptr::null(),
        std::ptr::null(),
        1,
        "after",
    );
    let reports = take();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].func, "system");
}
