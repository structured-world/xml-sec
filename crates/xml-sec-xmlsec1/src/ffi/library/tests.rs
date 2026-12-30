//! Library state: initialization and shutdown racing each other, the version
//! check, the crypto library loaded by name, a report callback that reenters
//! the library, and a panic contained at the boundary. Each test that sets
//! process-wide state checks that it runs in its own process, so the state
//! it sets is its own.

use crate::ffi::tests::own_process;

use super::{xmlSecCheckVersionExt, xmlSecGetDefaultCrypto, xmlSecInit, xmlSecShutdown};
use crate::ffi::buffer::xmlSecBufferInitialize;
use crate::ffi::crypto::{
    xmlSecCryptoAppInit, xmlSecCryptoAppShutdown, xmlSecCryptoDLGetFunctions,
    xmlSecCryptoDLLoadLibrary, xmlSecCryptoInit, xmlSecCryptoShutdown,
    xmlSecTransformAes128CbcGetKlass, xmlSecTransformGostR3411_94GetKlass,
    xmlSecTransformSha256GetKlass,
};
use crate::ffi::errors::{ErrorsCallback, R_ASSERTION, R_NOT_IMPLEMENTED, xmlSecErrorsSetCallback};
use crate::ffi::list::xmlSecPtrListGetSize;
use crate::ffi::transforms::xmlSecTransformIdsGet;
use std::ffi::{CStr, c_char, c_int};
use std::sync::Mutex;

/// The reasons of the reports received, in order.
static REASONS: Mutex<Vec<(String, c_int)>> = Mutex::new(Vec::new());

fn take() -> Vec<(String, c_int)> {
    std::mem::take(&mut *REASONS.lock().expect("reasons"))
}

unsafe extern "C" fn record(
    _file: *const c_char,
    _line: c_int,
    func: *const c_char,
    _object: *const c_char,
    _subject: *const c_char,
    reason: c_int,
    _message: *const c_char,
) {
    // SAFETY: the library passes a NUL-terminated function name.
    let func = unsafe { CStr::from_ptr(func) }
        .to_string_lossy()
        .into_owned();
    REASONS.lock().expect("reasons").push((func, reason));
}

/// Initializations and shutdowns racing on several threads leave the
/// registries consistent: after a final shutdown and initialization the
/// transform registry holds libxmlsec1's defaults once.
#[test]
fn racing_init_and_shutdown_leave_consistent_registries() {
    own_process();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..50 {
                    // SAFETY: no operation runs; init and shutdown serialize.
                    unsafe {
                        assert_eq!(xmlSecInit(), 0);
                        assert_eq!(xmlSecShutdown(), 0);
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("no thread panics");
    }
    // SAFETY: the threads are done.
    unsafe {
        assert_eq!(xmlSecShutdown(), 0);
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), defaults());
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// How many klasses libxmlsec1 registers by default.
fn defaults() -> usize {
    crate::ffi::transforms::builtin::defaults().len()
}

/// A second initialization without a shutdown in between succeeds and
/// changes nothing, as libxmlsec1's does: a klass the application registered
/// after the first stays registered. A shutdown without an initialization
/// succeeds and changes nothing too.
#[test]
fn repeated_init_and_shutdown_change_nothing() {
    own_process();
    // SAFETY: init and shutdown run on this thread alone; the item added is
    // a registered klass.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        let ids = xmlSecTransformIdsGet();
        let first = crate::ffi::list::xmlSecPtrListGetItem(ids, 0);
        assert_eq!(crate::ffi::list::xmlSecPtrListAdd(ids, first), 0);
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(
            xmlSecPtrListGetSize(xmlSecTransformIdsGet()),
            defaults() + 1
        );
        assert_eq!(xmlSecShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The messages of the reports received, in order.
static MESSAGES: Mutex<Vec<String>> = Mutex::new(Vec::new());

unsafe extern "C" fn record_message(
    _file: *const c_char,
    _line: c_int,
    _func: *const c_char,
    _object: *const c_char,
    _subject: *const c_char,
    _reason: c_int,
    message: *const c_char,
) {
    // SAFETY: the version check reports a NUL-terminated message.
    let message = unsafe { CStr::from_ptr(message) }
        .to_string_lossy()
        .into_owned();
    MESSAGES.lock().expect("messages").push(message);
}

/// A refusal names the mode that refused, as libxmlsec1's does: a caller that
/// only needs a compatible library must not be told it needs an exact one.
#[test]
fn a_refused_version_names_its_mode() {
    own_process();
    let (major, minor, subminor) = crate::ffi::version::VERSION;
    // SAFETY: the callback has the callback's signature; the version check
    // takes any numbers.
    unsafe {
        xmlSecErrorsSetCallback(Some(record_message as ErrorsCallback));
        for mode in [0, 1] {
            assert_eq!(xmlSecCheckVersionExt(major, minor, subminor + 1, mode), 0);
        }
    }
    let versions = format!(
        "library minor version={minor};required minor version={minor};library subminor version={subminor};required subminor version={}",
        subminor + 1
    );
    assert_eq!(
        *MESSAGES.lock().expect("messages"),
        [
            format!("mode=exact;{versions}"),
            format!("mode=abi compatible;{versions}"),
        ]
    );
}

/// Both modes refuse another major or minor version and a caller newer than
/// the library; a caller built against an older subminor passes the ABI
/// compatible mode alone. A negative number and an unknown mode are refused.
#[test]
fn version_check_follows_libxmlsec1() {
    let (major, minor, subminor) = crate::ffi::version::VERSION;
    // SAFETY: the version check takes any numbers.
    unsafe {
        for mode in [0, 1] {
            assert_eq!(xmlSecCheckVersionExt(major, minor, subminor, mode), 1);
            for older in 0..subminor {
                assert_eq!(
                    xmlSecCheckVersionExt(major, minor, older, mode),
                    mode,
                    "{major}.{minor}.{older} in mode {mode}"
                );
            }
            for (major, minor, subminor) in [
                (major, minor, subminor + 1),
                (major, minor, -1),
                (major, minor - 1, subminor),
                (major, minor + 1, subminor),
                (major, -1, subminor),
                (major + 1, minor, subminor),
                (0, minor, subminor),
            ] {
                assert_eq!(
                    xmlSecCheckVersionExt(major, minor, subminor, mode),
                    0,
                    "{major}.{minor}.{subminor} in mode {mode}"
                );
            }
        }
        assert_eq!(xmlSecCheckVersionExt(major, minor, subminor, 7), 0);
    }
}

/// The default crypto name loads the built-in table, whose initialization
/// succeeds; another library's name is refused, and a klass the table lacks
/// reports libxmlsec1's missing-method error.
#[test]
fn default_crypto_loads_the_builtin_table() {
    own_process();
    // SAFETY: the callback has the callback's signature; init and the table
    // calls run on this thread alone.
    unsafe {
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        assert_eq!(xmlSecInit(), 0);
        let name = CStr::from_ptr(xmlSecGetDefaultCrypto().cast());
        assert_eq!(name.to_bytes(), b"rustcrypto");
        assert!(xmlSecCryptoDLGetFunctions().is_null());
        assert_eq!(xmlSecCryptoDLLoadLibrary(c"openssl".as_ptr().cast()), -1);
        assert!(xmlSecCryptoDLGetFunctions().is_null());
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert!(!xmlSecCryptoDLGetFunctions().is_null());
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(c"/etc/config".as_ptr()), -1);
        assert_eq!(xmlSecCryptoInit(), 0);
        take();
        // A klass of the built-in table resolves; a method the table lacks
        // (the provider implements no GOST) reports and resolves to nothing.
        let sha256 = xmlSecTransformSha256GetKlass();
        assert!(!sha256.is_null(), "the table has SHA-256");
        assert_eq!(CStr::from_ptr((*sha256).name.cast()).to_bytes(), b"sha256");
        let aes = xmlSecTransformAes128CbcGetKlass();
        assert!(!aes.is_null(), "the table has AES-128-CBC");
        assert_eq!(CStr::from_ptr((*aes).name.cast()).to_bytes(), b"aes128-cbc");
        assert!(xmlSecTransformGostR3411_94GetKlass().is_null());
        assert_eq!(
            take(),
            [(
                "xmlSecTransformGostR3411_94GetKlass".to_owned(),
                R_NOT_IMPLEMENTED
            )]
        );
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The crypto library's initialization registers the weak and superseded
/// algorithms disabled, as libxmlsec1 master does, and every other one
/// enabled; registering one of them again enables it for the program.
#[test]
fn weak_algorithms_are_registered_disabled() {
    use crate::ffi::accessors::{xmlSecTransformIdsGetEnabled, xmlSecTransformIdsGetRegistered};
    use crate::ffi::registry::tests::names;
    use crate::ffi::transforms::{xmlSecTransformIdsIsEnabled, xmlSecTransformIdsRegister};
    own_process();
    // SAFETY: nothing else runs; the klasses are the built-in table's.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        // libxmlsec1 master's list; the build's features decide which of them
        // are registered at all.
        let weak = [
            "camellia128-cbc",
            "camellia192-cbc",
            "camellia256-cbc",
            "chacha20",
            "dsa-sha1",
            "dsa-sha256",
            "ecdsa-ripemd160",
            "ecdsa-sha1",
            "ecdsa-sha224",
            "ecdsa-sha3-224",
            "gostr34102001-gostr3411",
            "gostr3411",
            "hmac-md5",
            "hmac-ripemd160",
            "hmac-sha1",
            "hmac-sha224",
            "kw-tripledes",
            "md5",
            "ripemd160",
            "rsa-1_5",
            "rsa-md5",
            "rsa-pss-sha1",
            "rsa-pss-sha224",
            "rsa-pss-sha3-224",
            "rsa-ripemd160",
            "rsa-sha1",
            "rsa-sha224",
            "sha1",
            "sha224",
            "sha3-224",
            "tripledes-cbc",
            "x25519",
            "x448",
        ];
        let enabled = names(xmlSecTransformIdsGetEnabled(), |klass| klass.name);
        let registered = names(xmlSecTransformIdsGetRegistered(), |klass| klass.name);
        for name in &registered {
            assert_eq!(
                enabled.contains(name),
                !weak.contains(&name.as_str()),
                "{name}"
            );
        }
        // A name misspelled above would pass as one the build leaves out.
        for name in weak {
            let left_out = match name {
                "gostr34102001-gostr3411" | "gostr3411" => true,
                "ecdsa-ripemd160" | "hmac-md5" | "hmac-ripemd160" | "kw-tripledes" | "md5"
                | "ripemd160" | "rsa-1_5" | "rsa-md5" | "rsa-ripemd160" | "tripledes-cbc" => {
                    !cfg!(feature = "legacy-algorithms")
                }
                _ => false,
            };
            assert_eq!(
                registered.iter().any(|held| held == name),
                !left_out,
                "{name}"
            );
        }
        assert!(enabled.iter().any(|name| name == "dh-es"));
        let sha1 = crate::ffi::crypto::xmlSecTransformSha1GetKlass();
        assert_eq!(xmlSecTransformIdsIsEnabled(sha1), 0);
        assert_eq!(xmlSecTransformIdsRegister(sha1), 0);
        assert_eq!(xmlSecTransformIdsIsEnabled(sha1), 1);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// Before the library list is initialized, looking a library up or unloading
/// one fails with libxmlsec1's single internal-error report, with no error
/// object, rather than a failed list check followed by a library created
/// into no list.
#[test]
fn a_crypto_table_of_another_version_is_not_loaded() {
    // A crypto library's table names the core version it was built for;
    // loading refuses a table of another version, and the loading engine
    // refuses a second initialization.
    own_process();
    // SAFETY: nothing else runs; the table is restored before shutdown.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(crate::ffi::crypto::xmlSecCryptoDLInit(), -1);
        let name = xmlSecGetDefaultCrypto();
        let table = crate::ffi::crypto::xmlSecCryptoDLGetLibraryFunctions(name);
        assert!(!table.is_null());
        assert_eq!((*table).version_major, crate::ffi::version::VERSION.0);
        assert_eq!(crate::ffi::crypto::xmlSecCryptoDLUnloadLibrary(name), 0);
        (*table).version_minor += 1;
        assert!(crate::ffi::crypto::xmlSecCryptoDLGetLibraryFunctions(name).is_null());
        (*table).version_minor -= 1;
        assert!(!crate::ffi::crypto::xmlSecCryptoDLGetLibraryFunctions(name).is_null());
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn crypto_library_calls_before_init_report_not_initialized() {
    own_process();
    // SAFETY: the callback has the callback's signature; nothing else runs.
    unsafe {
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        take();
        let name = xmlSecGetDefaultCrypto();
        assert!(crate::ffi::crypto::xmlSecCryptoDLGetLibraryFunctions(name).is_null());
        assert_eq!(crate::ffi::crypto::xmlSecCryptoDLUnloadLibrary(name), -1);
    }
    assert_eq!(
        take(),
        // libxmlsec1 reports an uninitialized loading engine as
        // XMLSEC_ERRORS_R_DL_FAILED.
        [
            ("xmlSecCryptoDLGetLibraryFunctions".to_owned(), 102),
            ("xmlSecCryptoDLUnloadLibrary".to_owned(), 102),
        ]
    );
}

/// How many reports the reentering callback has handled.
static DEPTH: Mutex<u32> = Mutex::new(0);

unsafe extern "C" fn reentering(
    file: *const c_char,
    line: c_int,
    func: *const c_char,
    object: *const c_char,
    subject: *const c_char,
    reason: c_int,
    message: *const c_char,
) {
    // SAFETY: forwarding the library's arguments.
    unsafe { record(file, line, func, object, subject, reason, message) };
    let nested = {
        let mut depth = DEPTH.lock().expect("depth");
        *depth += 1;
        *depth == 1
    };
    if nested {
        // SAFETY: a failing call of the library from inside its report.
        let initialized = unsafe { xmlSecBufferInitialize(std::ptr::null_mut(), 0) };
        assert_eq!(initialized, -1);
    }
}

/// A report callback may call the library again: the nested call reports
/// through the same callback, after the outer report was delivered.
#[test]
fn report_callback_may_reenter_the_library() {
    own_process();
    // SAFETY: the callback has the callback's signature.
    unsafe {
        xmlSecErrorsSetCallback(Some(reentering as ErrorsCallback));
        assert_eq!(xmlSecBufferInitialize(std::ptr::null_mut(), 0), -1);
    }
    assert_eq!(
        take(),
        [
            ("xmlSecBufferInitialize".to_owned(), R_ASSERTION),
            ("xmlSecBufferInitialize".to_owned(), R_ASSERTION),
        ]
    );
}

/// The report callback is process-global, as libxmlsec1's is: one set on
/// this thread receives the reports of a call on another thread.
#[test]
fn report_callback_is_process_global() {
    own_process();
    // SAFETY: the callback has the callback's signature.
    unsafe { xmlSecErrorsSetCallback(Some(record as ErrorsCallback)) };
    std::thread::spawn(|| {
        // SAFETY: a failing call of the library.
        let initialized = unsafe { xmlSecBufferInitialize(std::ptr::null_mut(), 0) };
        assert_eq!(initialized, -1);
    })
    .join()
    .expect("the thread does not panic");
    assert_eq!(take(), [("xmlSecBufferInitialize".to_owned(), R_ASSERTION)]);
}

/// A panic inside an entry point's body is reported as an internal error
/// and returns the fallback instead of unwinding into C.
#[test]
fn panic_is_contained_and_reported() {
    own_process();
    // SAFETY: the callback has the callback's signature.
    unsafe { xmlSecErrorsSetCallback(Some(record as ErrorsCallback)) };
    let result = crate::ffi::contain(-7, || -> c_int { panic!("boundary") });
    assert_eq!(result, -7);
    assert_eq!(take(), [("contain".to_owned(), 1)]);
}
