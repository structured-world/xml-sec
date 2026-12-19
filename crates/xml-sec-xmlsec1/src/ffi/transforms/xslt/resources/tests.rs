//! What a stylesheet reads through the library: the read check of the
//! library's preference block decides first, in libxslt's `xsltCheckRead`
//! order, then the registered input callbacks read at most what the core can
//! still take. Each test fills the process-global block and callback list,
//! so it checks that it runs in its own process.
#![expect(
    clippy::expect_used,
    reason = "the reads these tests allow succeed on their fixtures; a failure is the test's failure"
)]

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};

use xml_sec::xmldsig::StylesheetResource::{self, Found};
use xml_sec::xmldsig::{StylesheetResourcePurpose, StylesheetResourceRefused};
use xml_sec_libxslt::security::{SecurityCheck, SecurityOption};

use super::source;
use crate::ffi::tests::own_process;
use crate::ffi::transforms::io::{xmlSecIOInit, xmlSecIORegisterCallbacks, xmlSecIOShutdown};
use crate::ffi::transforms::xslt::{initialize, shutdown};

const NAMES: &[u8] = b"<names><name>a</name></names>";

/// How many times a callback opened a resource.
static OPENED: AtomicUsize = AtomicUsize::new(0);
/// How many times a callback set was asked whether it matches a URI.
static MATCHED: AtomicUsize = AtomicUsize::new(0);
/// How far into [`NAMES`] the open resource was read.
static AT: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn matches(_uri: *const c_char) -> c_int {
    MATCHED.fetch_add(1, Ordering::Relaxed);
    1
}

/// Asserts that `read` refuses `uri` without asking any callback set.
fn refused_unseen(uri: &str) {
    let before = (
        MATCHED.load(Ordering::Relaxed),
        OPENED.load(Ordering::Relaxed),
    );
    assert_eq!(
        read_through(uri, 1024),
        Err(StylesheetResourceRefused { read: 0 })
    );
    assert_eq!(
        (
            MATCHED.load(Ordering::Relaxed),
            OPENED.load(Ordering::Relaxed)
        ),
        before,
        "a refused read of {uri} reached the callbacks"
    );
}

unsafe extern "C" fn open(_uri: *const c_char) -> *mut c_void {
    OPENED.fetch_add(1, Ordering::Relaxed);
    AT.store(0, Ordering::Relaxed);
    std::ptr::NonNull::<u8>::dangling().as_ptr().cast()
}

unsafe extern "C" fn read(_context: *mut c_void, buffer: *mut c_char, len: c_int) -> c_int {
    let wanted = usize::try_from(len).expect("a non-negative length");
    let at = AT.load(Ordering::Relaxed);
    let count = wanted.min(NAMES.len() - at);
    // SAFETY: the reader passes `len` writable bytes.
    unsafe {
        buffer
            .cast::<u8>()
            .copy_from_nonoverlapping(NAMES[at..].as_ptr(), count);
    }
    AT.store(at + count, Ordering::Relaxed);
    c_int::try_from(count).expect("at most `len` octets")
}

unsafe extern "C" fn failing_read(
    _context: *mut c_void,
    _buffer: *mut c_char,
    _len: c_int,
) -> c_int {
    -1
}

/// Gives the first ten octets of [`NAMES`], then fails.
unsafe extern "C" fn breaking_read(context: *mut c_void, buffer: *mut c_char, len: c_int) -> c_int {
    let at = AT.load(Ordering::Relaxed);
    if at >= 10 {
        return -1;
    }
    // Capped by what is left of the ten, so the failure comes after exactly
    // ten octets whatever the reader's chunk size.
    let left = c_int::try_from(10 - at).expect("fewer than ten octets left");
    // SAFETY: as `read`'s contract.
    unsafe { read(context, buffer, len.min(left)) }
}

unsafe extern "C" fn close(_context: *mut c_void) -> c_int {
    0
}

/// Sets `option` of the library's block to allow.
fn allow(option: SecurityOption) {
    crate::ffi::tests::set_default_check(option, Some(SecurityCheck::Allow));
}

/// Initializes the library's block and the callback list with the test's
/// callbacks, reading through `read`.
fn library(read: unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int) {
    own_process();
    assert_eq!(initialize(), 0);
    // SAFETY: the callback list is used by this test alone.
    unsafe {
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(Some(matches), Some(open), Some(read), Some(close)),
            0
        );
    }
}

fn close_library() {
    // SAFETY: the callback list is used by this test alone.
    unsafe { xmlSecIOShutdown() };
    shutdown();
}

fn read_through(uri: &str, most: usize) -> Result<StylesheetResource, StylesheetResourceRefused> {
    // SAFETY: no supplied bytes; the source is used here alone.
    let source = unsafe { source(None) };
    source.read(uri, StylesheetResourcePurpose::Document, most)
}

// The library's default block forbids every read, as libxmlsec1's does: a
// stylesheet reads nothing, and no callback is even asked.
#[test]
fn the_default_block_refuses_every_read() {
    library(read);
    refused_unseen("names.xml");
    refused_unseen("http://example.com/names.xml");
    close_library();
}

// Without an initialized library there is no block to allow anything, so the
// source forbids every read even with callbacks registered.
#[test]
fn an_uninitialized_library_refuses_every_read() {
    own_process();
    // SAFETY: the callback list is used by this test alone.
    unsafe {
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(Some(matches), Some(open), Some(read), Some(close)),
            0
        );
    }
    refused_unseen("names.xml");
    // SAFETY: as above.
    unsafe { xmlSecIOShutdown() };
}

// An allowed local read goes through the registered callbacks; a network URL
// still meets the forbidding network check, as `xsltCheckRead` routes a URL
// with a scheme other than `file` to READ_NETWORK.
#[test]
fn an_allowed_file_read_goes_through_the_callbacks() {
    library(read);
    allow(SecurityOption::ReadFile);
    assert_eq!(read_through("names.xml", 1024), Ok(Found(NAMES.to_vec())));
    assert_eq!(
        read_through("file:///data/names.xml", 1024),
        Ok(Found(NAMES.to_vec()))
    );
    refused_unseen("http://example.com/names.xml");
    assert_eq!(OPENED.load(Ordering::Relaxed), 2);
    close_library();
}

// The read stops one octet past what the core can still take, enough for the
// core to refuse the resource, and an exact fit is read whole.
#[test]
fn the_read_stops_one_octet_past_the_allowance() {
    library(read);
    allow(SecurityOption::ReadFile);
    assert_eq!(read_through("names.xml", 4), Ok(Found(NAMES[..5].to_vec())));
    assert_eq!(
        read_through("names.xml", NAMES.len()),
        Ok(Found(NAMES.to_vec()))
    );
    assert_eq!(read_through("names.xml", 0), Ok(Found(NAMES[..1].to_vec())));
    close_library();
}

// A callback whose read fails loads nothing, as libxml2's loader loads
// nothing: the resource is missing, not refused.
#[test]
fn a_failing_callback_leaves_the_resource_missing() {
    library(failing_read);
    allow(SecurityOption::ReadFile);
    assert_eq!(
        read_through("names.xml", 1024),
        Ok(StylesheetResource::Missing { read: 0 })
    );
    assert_eq!(OPENED.load(Ordering::Relaxed), 1);
    close_library();
}

// Each read consults the block as it is then, as libxslt consults the block
// its transformation holds: a check that forbids further reads through its
// block refuses the next read of the same operation.
#[test]
fn each_read_consults_the_block_as_it_is_then() {
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn once(
        sec: *mut c_void,
        _ctxt: *mut c_void,
        _value: *const c_char,
    ) -> c_int {
        CHECKS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: libxslt's contract: `sec` is the live block being consulted.
        let forbidden = unsafe {
            xml_sec_libxslt::ffi::xsSetSecurityPrefs(
                sec.cast(),
                SecurityOption::ReadFile as c_int,
                Some(xml_sec_libxslt::ffi::xsSecurityForbid),
            )
        };
        c_int::from(forbidden == 0)
    }
    library(read);
    crate::ffi::tests::set_default_check(
        SecurityOption::ReadFile,
        Some(SecurityCheck::Custom(once)),
    );
    // SAFETY: no supplied bytes; the source is used here alone.
    let source = unsafe { source(None) };
    let purpose = StylesheetResourcePurpose::Document;
    assert_eq!(
        source.read("names.xml", purpose, 1024),
        Ok(Found(NAMES.to_vec()))
    );
    let matched = MATCHED.load(Ordering::Relaxed);
    assert_eq!(
        source.read("names.xml", purpose, 1024),
        Err(StylesheetResourceRefused { read: 0 })
    );
    assert_eq!(MATCHED.load(Ordering::Relaxed), matched);
    assert_eq!(CHECKS.load(Ordering::Relaxed), 1);
    close_library();
}

// A newer set that matches the URI but cannot open it yields to an older
// matching set, as libxml2's loader (which libxslt reads through) tries the
// matching sets in turn until one opens.
#[test]
fn a_set_that_cannot_open_yields_to_an_older_one() {
    /// The sets asked to open, newest first when the order is right.
    static TRIED: std::sync::Mutex<Vec<&str>> = std::sync::Mutex::new(Vec::new());
    unsafe extern "C" fn not_opening(_uri: *const c_char) -> *mut c_void {
        TRIED.lock().expect("the test's own list").push("newer");
        std::ptr::null_mut()
    }
    unsafe extern "C" fn opening(uri: *const c_char) -> *mut c_void {
        TRIED.lock().expect("the test's own list").push("older");
        // SAFETY: as `open`'s contract.
        unsafe { open(uri) }
    }
    library(read);
    // SAFETY: the callback list is used by this test alone.
    unsafe {
        xmlSecIOShutdown();
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(Some(matches), Some(opening), Some(read), Some(close)),
            0
        );
        assert_eq!(
            xmlSecIORegisterCallbacks(Some(matches), Some(not_opening), Some(read), Some(close)),
            0
        );
    }
    allow(SecurityOption::ReadFile);
    assert_eq!(read_through("names.xml", 1024), Ok(Found(NAMES.to_vec())));
    assert_eq!(
        *TRIED.lock().expect("the test's own list"),
        ["newer", "older"]
    );
    close_library();
}

// A callback failing after it gave octets leaves the resource missing, and
// the source reports the octets it transferred, so the core charges them to
// the operation's external-resource limits.
#[test]
fn a_callback_failing_midway_reports_what_it_transferred() {
    library(breaking_read);
    allow(SecurityOption::ReadFile);
    assert_eq!(
        read_through("names.xml", 1024),
        Ok(StylesheetResource::Missing { read: 10 })
    );
    close_library();
}

// Added bytes are read within what the core offers, as a callback read is:
// one octet past it is enough for the core to refuse the resource, so the
// rest is not copied, and an exact fit is read whole.
#[test]
fn added_bytes_stop_one_octet_past_the_offer() {
    library(read);
    allow(SecurityOption::ReadFile);
    let supplied =
        crate::ffi::resources::Supplied::from([("large.xml".to_owned(), vec![b'x'; 25])]);
    // SAFETY: `supplied` outlives the source, used here alone.
    let reading = unsafe {
        source(Some(crate::ffi::resources::SuppliedBytes::of_map(
            &supplied,
        )))
    };
    let purpose = StylesheetResourcePurpose::Document;
    assert_eq!(
        reading.read("large.xml", purpose, 10),
        Ok(Found(vec![b'x'; 11]))
    );
    assert_eq!(
        reading.read("large.xml", purpose, 25),
        Ok(Found(vec![b'x'; 25]))
    );
    assert_eq!(OPENED.load(Ordering::Relaxed), 0);
    close_library();
}

// A caller's check refusing the URL refuses the read; it receives the
// unescaped path of a `file` URL, as libxslt passes it.
#[test]
fn a_callers_check_decides_the_read() {
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    unsafe extern "C" fn only_names(
        _sec: *mut c_void,
        _ctxt: *mut c_void,
        value: *const c_char,
    ) -> c_int {
        // SAFETY: libxslt's contract: a NUL-terminated value.
        let value = unsafe { std::ffi::CStr::from_ptr(value) }
            .to_string_lossy()
            .into_owned();
        let admitted = c_int::from(value.ends_with("names.xml"));
        SEEN.lock().expect("the test's own list").push(value);
        admitted
    }
    library(read);
    crate::ffi::tests::set_default_check(
        SecurityOption::ReadFile,
        Some(SecurityCheck::Custom(only_names)),
    );
    assert_eq!(
        read_through("file:///data/my%20names.xml", 1024),
        Ok(Found(NAMES.to_vec()))
    );
    refused_unseen("other.xml");
    assert_eq!(
        *SEEN.lock().expect("the test's own list"),
        ["/data/my names.xml", "other.xml"]
    );
    close_library();
}
