//! The ledger classifies the C library's identifiers and key formats from
//! what the library does; these tests fail when a classification and the
//! library disagree. Each one initializes process-global state, so it runs
//! in its own process.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, c_char, c_int};
use std::sync::Mutex;

use serde_json::Value;

use crate::ffi::app::key_load_memory;
use crate::ffi::crypto::{
    xmlSecCryptoAppInit, xmlSecCryptoDLLoadLibrary, xmlSecCryptoInit, xmlSecCryptoShutdown,
};
use crate::ffi::errors::{ErrorsCallback, R_ASSERTION, R_INVALID_FORMAT, xmlSecErrorsSetCallback};
use crate::ffi::keys::xmlSecKeyDestroy;
use crate::ffi::keysdata::{XmlSecKeyDataKlass, xmlSecKeyDataIdsGet};
use crate::ffi::library::{xmlSecInit, xmlSecShutdown};
use crate::ffi::list::{XmlSecPtrList, xmlSecPtrListGetItem, xmlSecPtrListGetSize};
use crate::ffi::tests::own_process;
use crate::ffi::transforms::{XmlSecTransformKlass, xmlSecTransformIdsGet};

const LEDGER: &str = include_str!("../../../../../compatibility/libxmlsec1.json");

/// The outcome of every item of `kind` master's build declares (the items
/// both builds share and master's own), by its detail and by its name.
fn master_outcomes(kind: &str) -> Vec<(String, String, String)> {
    let ledger: Value = serde_json::from_str(LEDGER).expect("the committed ledger");
    let classifications = &ledger["classifications"];
    ledger["items"]
        .as_array()
        .expect("ledger items")
        .iter()
        .filter(|item| item["kind"] == kind && item["only_in"] != "release")
        .map(|item| {
            let class = item["classification"].as_str().expect("a classification");
            let outcome = classifications[class]["outcome"]
                .as_str()
                .expect("an outcome");
            (
                item["name"].as_str().expect("a name").to_owned(),
                item["detail"].as_str().expect("a detail").to_owned(),
                outcome.to_owned(),
            )
        })
        .collect()
}

/// Initializes the library and the built-in crypto table, which registers
/// its klasses.
fn initialize() {
    // SAFETY: init and the table calls run on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
    }
}

fn shut_down() {
    // SAFETY: nothing else runs.
    unsafe {
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The identifiers the klasses of `list` carry, read through `href`.
///
/// # Safety
/// `list` is a registry whose items are klasses of type `K`.
unsafe fn hrefs<K>(list: *mut XmlSecPtrList, href: impl Fn(&K) -> *const u8) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    // SAFETY: the registry's items are its klasses.
    unsafe {
        for index in 0..xmlSecPtrListGetSize(list) {
            let klass = &*xmlSecPtrListGetItem(list, index).cast::<K>().cast_const();
            let identifier = href(klass);
            if !identifier.is_null() {
                let text = CStr::from_ptr(identifier.cast()).to_string_lossy();
                found.insert(text.into_owned());
            }
        }
    }
    found
}

#[test]
fn registered_klasses_follow_the_ledger() {
    // Every identifier a registered transform or key-data klass carries is a
    // URI the ledger classifies as offered, never as planned or unsupported;
    // and the key-data identifiers the ledger rests on the C library (the
    // xmlsec key-store klasses) are carried by a registered klass.
    own_process();
    initialize();
    // SAFETY: the registries hold the registered klasses.
    let registered = unsafe {
        let mut registered = hrefs(xmlSecTransformIdsGet(), |klass: &XmlSecTransformKlass| {
            klass.href
        });
        registered.extend(hrefs(
            xmlSecKeyDataIdsGet(),
            |klass: &XmlSecKeyDataKlass| klass.href,
        ));
        registered
    };
    shut_down();
    let uris = master_outcomes("algorithm-uri");
    let positive = |outcome: &str| {
        matches!(
            outcome,
            "behavior-compatible" | "compatibility-profile-only" | "provider-limited"
        )
    };
    // Every identifier is checked, not only the ones the ledger lists: an
    // identifier of a klass the ledger does not know, or knows as anything
    // but offered, fails. Identifiers of wire elements that are no algorithm
    // URI in libxmlsec1 either (none today) would need a ledger entry first.
    // libxmlsec1 names a few klass identifiers by a namespace string rather
    // than an `xmlSecHref*` constant (the XPointer transform's
    // `xmlSecXPointerNs` and `xmlSecXPointerLegacyNs`); the ledger records
    // those as wire strings, which must be implemented.
    let strings = master_outcomes("wire-string");
    let unclassified: Vec<_> = registered
        .iter()
        .filter(|uri| {
            !uris
                .iter()
                .any(|(_, item, outcome)| item == *uri && positive(outcome))
                && !strings
                    .iter()
                    .any(|(_, item, outcome)| item == *uri && outcome == "binary-abi-incompatible")
        })
        .collect();
    assert!(
        unclassified.is_empty(),
        "registered klasses carry identifiers the ledger does not classify as offered: {unclassified:?}"
    );
    assert!(
        registered.len() > 50,
        "the built-in table registers its klasses"
    );
    for name in [
        "xmlSecHrefAESKeyValue",
        "xmlSecHrefHMACKeyValue",
        "xmlSecHrefCamelliaKeyValue",
        "xmlSecHrefChaCha20KeyValue",
        "xmlSecHrefXDHKeyValue",
    ] {
        let (_, uri, outcome) = uris
            .iter()
            .find(|(item, _, _)| item == name)
            .unwrap_or_else(|| panic!("the ledger records {name}"));
        assert!(positive(outcome), "{name}");
        assert!(
            registered.contains(uri),
            "no registered klass carries {name}"
        );
    }
}

/// The reasons of the reports received.
static REASONS: Mutex<Vec<c_int>> = Mutex::new(Vec::new());

unsafe extern "C" fn record(
    _file: *const c_char,
    _line: c_int,
    _func: *const c_char,
    _object: *const c_char,
    _subject: *const c_char,
    reason: c_int,
    _message: *const c_char,
) {
    REASONS.lock().expect("reasons").push(reason);
}

/// The bytes loaded for a format without key material of its own.
const NO_KEY: &[u8] = b"no key material";

/// A key of each loadable format with its password (empty for none), by the
/// format's enumerator name without its prefix.
fn key_material() -> BTreeMap<&'static str, (&'static [u8], &'static CStr)> {
    BTreeMap::from([
        (
            "Pem",
            (
                &include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem")[..],
                c"",
            ),
        ),
        (
            "Pkcs8Pem",
            (
                &include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem")[..],
                c"",
            ),
        ),
        (
            "Der",
            (
                &include_bytes!(
                    "../../../../../tests/fixtures/xmldsig/keys/ec/ec-prime256v1-key.der"
                )[..],
                c"",
            ),
        ),
        (
            "Pkcs8Der",
            (
                // An encrypted PKCS#8 container, as libxmlsec1's test keys are.
                &include_bytes!(
                    "../../../../../tests/fixtures/xmldsig/keys/dsa/dsa-2048-key.p8-der"
                )[..],
                c"secret123",
            ),
        ),
        (
            "Pkcs12",
            (
                &include_bytes!(
                    "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-key.p12"
                )[..],
                c"secret123",
            ),
        ),
        (
            "CertPem",
            (
                &include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-cert.pem")[..],
                c"",
            ),
        ),
        (
            "CertDer",
            (
                &include_bytes!(
                    "../../../../../tests/fixtures/xmldsig/keys/ec/ec-prime256v1-cert.der"
                )[..],
                c"",
            ),
        ),
    ])
}

#[test]
fn key_formats_follow_the_ledger() {
    // The memory key loader loads a key of every format the ledger classifies
    // as implemented, fails Unknown's assertion and refuses Binary and the
    // excluded formats as invalid, as libxmlsec1's OpenSSL loader does
    // (src/openssl/app.c, xmlSecOpenSSLAppKeyLoadBIO).
    own_process();
    // libxmlsec1's enumerator values, in the order keysdata.h declares them.
    let values: BTreeMap<&str, c_int> = [
        "Unknown", "Binary", "Pem", "Der", "Pkcs8Pem", "Pkcs8Der", "Pkcs12", "CertPem", "CertDer",
        "Engine", "Store",
    ]
    .into_iter()
    .zip(0..)
    .collect();
    let material = key_material();
    // SAFETY: the callback has the callback's signature.
    unsafe { xmlSecErrorsSetCallback(Some(record as ErrorsCallback)) };
    initialize();
    let formats = master_outcomes("key-format");
    assert_eq!(formats.len(), values.len());
    for (name, _, outcome) in formats {
        let format = name
            .strip_prefix("xmlSecKeyDataFormat")
            .expect("a key-format enumerator");
        let (bytes, password) = material.get(format).copied().unwrap_or((NO_KEY, c""));
        REASONS.lock().expect("reasons").clear();
        // An empty entry is no password: an explicit one makes the loader
        // read a protected container.
        let password = if password.is_empty() {
            std::ptr::null()
        } else {
            password.as_ptr()
        };
        // SAFETY: the bytes and a NUL-terminated password or none; the key
        // loaded is released at once.
        let key = unsafe {
            key_load_memory(
                bytes.as_ptr(),
                bytes.len(),
                values[format],
                password,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let reasons = std::mem::take(&mut *REASONS.lock().expect("reasons"));
        if !key.is_null() {
            // SAFETY: the key loaded above.
            unsafe { xmlSecKeyDestroy(key.cast()) };
        }
        let expected_reason = match format {
            "Unknown" => Some(R_ASSERTION),
            "Binary" | "Engine" | "Store" => Some(R_INVALID_FORMAT),
            _ => None,
        };
        match expected_reason {
            None => {
                assert!(!key.is_null(), "{name} loads no key: {reasons:?}");
                assert_eq!(outcome, "binary-abi-incompatible", "{name}");
            }
            Some(reason) => {
                assert!(key.is_null(), "{name} loads a key");
                assert_eq!(reasons, [reason], "{name}");
                let expected = if matches!(format, "Engine" | "Store") {
                    "intentionally-unsupported"
                } else {
                    "binary-abi-incompatible"
                };
                assert_eq!(outcome, expected, "{name}");
            }
        }
    }
    shut_down();
}
