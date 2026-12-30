//! What the two klass registries share, through their C functions: a second
//! klass with a taken name, identifier or element is refused with libxmlsec1's
//! reports and changes nothing, a klass is held once, and the arrays a caller
//! receives are ordered by name. The registries and the report callback are
//! process-global, so each test runs in a process of its own.

use std::ffi::{CStr, c_char, c_int};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};

use crate::ffi::accessors::{
    xmlSecKeyDataIdsGetAllEnabled, xmlSecKeyDataIdsGetAllRegistered,
    xmlSecTransformIdsGetRegistered,
};
use crate::ffi::errors::{ErrorsCallback, xmlSecErrorsSetCallback};
use crate::ffi::free;
use crate::ffi::keyinfo::XmlSecKeyInfoCtx;
use crate::ffi::keysdata::{
    XmlSecKeyDataKlass, xmlSecKeyDataEncryptedKeyGetKlass, xmlSecKeyDataIdsGet,
    xmlSecKeyDataIdsGetEnabled, xmlSecKeyDataIdsInit, xmlSecKeyDataIdsRegister,
    xmlSecKeyDataIdsRegisterDisabled,
};
use crate::ffi::list::{xmlSecPtrListAdd, xmlSecPtrListGetSize, xmlSecPtrListRemove};
use crate::ffi::tests::own_process;
use crate::ffi::transforms::{
    XmlSecTransformKlass, builtin, xmlSecTransformIdsGet, xmlSecTransformIdsInit,
    xmlSecTransformIdsIsEnabled, xmlSecTransformIdsRegister, xmlSecTransformIdsRegisterDisabled,
};

/// One report: function, object, subject, reason and message.
type Report = (String, String, String, c_int, String);

static REPORTS: Mutex<Vec<Report>> = Mutex::new(Vec::new());

fn text(text: *const c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: the library passes NUL-terminated strings.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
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
    REPORTS.lock().expect("reports").push((
        text(func),
        text(object),
        text(subject),
        reason,
        text(message),
    ));
}

/// The klass [`register_disabled`] registers at its first report.
static REGISTERED_BY_REPORT: AtomicPtr<XmlSecTransformKlass> = AtomicPtr::new(std::ptr::null_mut());

/// A report callback that registers a klass of its own as disabled.
unsafe extern "C" fn register_disabled(
    _file: *const c_char,
    _line: c_int,
    _func: *const c_char,
    _object: *const c_char,
    _subject: *const c_char,
    _reason: c_int,
    _message: *const c_char,
) {
    let klass = REGISTERED_BY_REPORT.swap(std::ptr::null_mut(), Ordering::AcqRel);
    if !klass.is_null() {
        // SAFETY: the test leaked the klass.
        assert_eq!(unsafe { xmlSecTransformIdsRegisterDisabled(klass) }, 0);
    }
}

/// The reports made since the last call, in the form the tests write them.
pub(crate) fn reports() -> Vec<String> {
    std::mem::take(&mut *REPORTS.lock().expect("reports"))
        .into_iter()
        .map(|(func, object, subject, reason, message)| {
            format!("{func}|{object}|{subject}|{reason}|{}", message.trim())
        })
        .collect()
}

/// Records the reports of this process for [`reports`].
pub(crate) fn record_reports() {
    own_process();
    // SAFETY: the callback has the callback's signature.
    unsafe { xmlSecErrorsSetCallback(Some(record as ErrorsCallback)) };
}

/// Fills the registries, unless they are, as `xmlSecInit` does.
pub(crate) fn start() {
    // SAFETY: the registries have fixed addresses and belong to the calling
    // test, which runs in a process of its own.
    unsafe {
        if xmlSecPtrListGetSize(xmlSecKeyDataIdsGet()) == 0 {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
        }
        if xmlSecPtrListGetSize(xmlSecTransformIdsGet()) == 0 {
            assert_eq!(xmlSecTransformIdsInit(), 0);
        }
    }
}

/// Registers `klass`, as the crypto library's initialization does, and appends
/// it to the ones `ctx` enables, as a caller of 1.3 does.
///
/// # Safety
/// `ctx` is a live context; `klass` is static.
pub(crate) unsafe fn enable(ctx: *mut XmlSecKeyInfoCtx, klass: *const XmlSecKeyDataKlass) {
    start();
    // SAFETY: by the caller's contract.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsRegister(klass), 0);
        let enabled = &raw mut (*ctx).enabled_key_data;
        assert_eq!(xmlSecPtrListAdd(enabled, klass.cast_mut().cast()), 0);
    }
}

/// The names in an array ending in null, which is released.
///
/// # Safety
/// `array` came from the library and holds klasses named by `name`.
pub(crate) unsafe fn names<K>(array: *mut *const K, name: fn(&K) -> *const u8) -> Vec<String> {
    assert!(!array.is_null());
    let mut names = Vec::new();
    // SAFETY: by the caller's contract.
    unsafe {
        let mut slot = array;
        while let Some(klass) = (*slot).as_ref() {
            names.push(text(name(klass).cast()));
            slot = slot.add(1);
        }
        free(array.cast());
    }
    names
}

/// `EncryptedKey`'s klass under other texts. A test that has it registered
/// leaks it: a registered klass outlives its registration.
fn key_data(name: &'static CStr, href: *const u8, node: *const u8) -> XmlSecKeyDataKlass {
    // SAFETY: a static klass.
    let base = unsafe { &*xmlSecKeyDataEncryptedKeyGetKlass() };
    XmlSecKeyDataKlass {
        name: name.as_ptr().cast(),
        href,
        data_node_name: node,
        ..*base
    }
}

/// The Base64 klass under other texts, leaked as [`key_data`]'s is.
fn transform(name: &'static CStr, href: *const u8) -> XmlSecTransformKlass {
    // SAFETY: a static klass.
    let base = unsafe { &*builtin::base64() };
    XmlSecTransformKlass {
        name: name.as_ptr().cast(),
        href,
        ..*base
    }
}

#[test]
fn key_data_with_a_taken_text_is_refused() {
    record_reports();
    let none = std::ptr::null();
    // SAFETY: the registries are this test's alone; a refused klass is not
    // kept, the registered one is leaked.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let held = &*xmlSecKeyDataEncryptedKeyGetKlass();
        let size = xmlSecPtrListGetSize(xmlSecKeyDataIdsGet());
        for (klass, name, step, message) in [
            (
                key_data(c"other", held.href, none),
                "other",
                "xmlSecIndexedKeyDataIdsIndexByHref",
                "duplicate key data href: http://www.w3.org/2001/04/xmlenc#EncryptedKey",
            ),
            (
                key_data(c"other", none, held.data_node_name),
                "other",
                "xmlSecIndexedKeyDataIdsIndexByNode",
                "duplicate key data node: EncryptedKey (ns=http://www.w3.org/2001/04/xmlenc#)",
            ),
            (
                key_data(c"enc-key", none, none),
                "enc-key",
                "xmlSecIndexedKeyDataIdsIndexByName",
                "duplicate key data name: enc-key",
            ),
        ] {
            for (register, func) in [
                (
                    xmlSecKeyDataIdsRegister as unsafe extern "C" fn(_) -> c_int,
                    "xmlSecKeyDataIdsRegister",
                ),
                (
                    xmlSecKeyDataIdsRegisterDisabled,
                    "xmlSecKeyDataIdsRegisterDisabled",
                ),
            ] {
                assert_eq!(register(&raw const klass), -1, "{message}");
                assert_eq!(
                    reports(),
                    [
                        format!("{step}|{name}||43|{message}"),
                        format!("xmlSecIndexedKeyDataIdsAdd|{name}|{step}|1|"),
                        format!(
                            "{func}|{name}|xmlSecIndexedKeyDataIdsAdd(&xmlSecAllKeyDataIds)|1|"
                        ),
                    ]
                );
            }
        }
        assert_eq!(xmlSecPtrListGetSize(xmlSecKeyDataIdsGet()), size);
        // The element's name in another namespace is another element.
        let mut elsewhere = key_data(c"other", none, held.data_node_name);
        elsewhere.data_node_ns = std::ptr::null();
        assert_eq!(xmlSecKeyDataIdsRegister(Box::leak(Box::new(elsewhere))), 0);
        assert_eq!(reports(), [""; 0]);
    }
}

#[test]
fn a_transform_with_a_taken_text_is_refused() {
    record_reports();
    // SAFETY: the registry is this test's alone; a refused klass is not kept,
    // the registered ones are leaked.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let href = (*builtin::base64()).href;
        let size = xmlSecPtrListGetSize(xmlSecTransformIdsGet());
        for (klass, name, step, message) in [
            (
                transform(c"other", href),
                "other",
                "xmlSecIndexedTransformIdsIndexByHref",
                "duplicate transform href: http://www.w3.org/2000/09/xmldsig#base64",
            ),
            (
                transform(c"base64", std::ptr::null()),
                "base64",
                "xmlSecIndexedTransformIdsIndexByName",
                "duplicate transform name: base64",
            ),
        ] {
            let klass = &raw const klass;
            for (register, func) in [
                (
                    xmlSecTransformIdsRegister as unsafe extern "C" fn(_) -> c_int,
                    "xmlSecTransformIdsRegister",
                ),
                (
                    xmlSecTransformIdsRegisterDisabled,
                    "xmlSecTransformIdsRegisterDisabled",
                ),
            ] {
                assert_eq!(register(klass), -1, "{message}");
                assert_eq!(
                    reports(),
                    [
                        format!("{step}|{name}||12|{message}"),
                        format!("xmlSecIndexedTransformIdsAdd|{name}|{step}|1|"),
                        format!(
                            "{func}|{name}|\
                             xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds)|1|"
                        ),
                    ]
                );
            }
            // A refused klass leaves nothing behind: put into the public list
            // by its caller, it is enabled as any klass there is.
            let ids = xmlSecTransformIdsGet();
            assert_eq!(xmlSecPtrListAdd(ids, klass.cast_mut().cast()), 0);
            assert_eq!(xmlSecTransformIdsIsEnabled(klass), 1, "{message}");
            assert_eq!(xmlSecPtrListRemove(ids, size), 0);
        }
        assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), size);
        // The report of a refusal may register another klass disabled: the
        // refusal takes back the refused klass's mark, not the newest one.
        let refused = transform(c"other", href);
        let fresh = Box::leak(Box::new(transform(c"fresh", std::ptr::null())));
        REGISTERED_BY_REPORT.store(&raw mut *fresh, Ordering::Release);
        xmlSecErrorsSetCallback(Some(register_disabled as ErrorsCallback));
        assert_eq!(xmlSecTransformIdsRegisterDisabled(&raw const refused), -1);
        xmlSecErrorsSetCallback(Some(record as ErrorsCallback));
        assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), size + 1);
        assert_eq!(xmlSecTransformIdsIsEnabled(&raw const *fresh), 0);
        let ids = xmlSecTransformIdsGet();
        let listed = (&raw const refused).cast_mut().cast();
        assert_eq!(xmlSecPtrListAdd(ids, listed), 0);
        assert_eq!(xmlSecTransformIdsIsEnabled(&raw const refused), 1);
        assert_eq!(xmlSecPtrListRemove(ids, size + 1), 0);
        // Two klasses without an identifier do not share one.
        for name in [c"first", c"second"] {
            let klass = Box::leak(Box::new(transform(name, std::ptr::null())));
            assert_eq!(xmlSecTransformIdsRegister(klass), 0);
        }
        assert_eq!(reports(), [""; 0]);
    }
}

#[test]
fn key_data_is_held_once_and_stays_enabled() {
    own_process();
    // SAFETY: the registries are this test's alone; klasses are leaked.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let (all, enabled) = (xmlSecKeyDataIdsGet(), xmlSecKeyDataIdsGetEnabled());
        let sizes = || (xmlSecPtrListGetSize(all), xmlSecPtrListGetSize(enabled));
        let before = sizes();
        let held = xmlSecKeyDataEncryptedKeyGetKlass();
        assert_eq!(xmlSecKeyDataIdsRegister(held), 0);
        // Registering an enabled klass as disabled does not take it away.
        assert_eq!(xmlSecKeyDataIdsRegisterDisabled(held), 0);
        assert_eq!(sizes(), before);
        // A klass registered disabled is enabled by registering it.
        let added = key_data(c"added", std::ptr::null(), std::ptr::null());
        let added: *const XmlSecKeyDataKlass = Box::leak(Box::new(added));
        assert_eq!(xmlSecKeyDataIdsRegisterDisabled(added), 0);
        assert_eq!(sizes(), (before.0 + 1, before.1));
        assert_eq!(xmlSecKeyDataIdsRegister(added), 0);
        assert_eq!(sizes(), (before.0 + 1, before.1 + 1));
    }
}

#[test]
fn the_registered_klasses_are_ordered_by_name() {
    own_process();
    // SAFETY: the registries are this test's alone.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let enabled = [
            "agreement-method",
            "derived-key",
            "enc-key",
            "key-info-reference",
            "key-name",
            "retrieval-method",
        ];
        assert_eq!(
            names(xmlSecKeyDataIdsGetAllEnabled(), |klass| klass.name),
            enabled
        );
        let mut all = names(xmlSecKeyDataIdsGetAllRegistered(), |klass| klass.name);
        assert!(all.is_sorted(), "{all:?}");
        all.retain(|name| name != "key-value");
        assert_eq!(all, enabled);
        let transforms = names(xmlSecTransformIdsGetRegistered(), |klass| klass.name);
        assert_eq!(transforms.len(), builtin::defaults().len());
        assert!(transforms.is_sorted(), "{transforms:?}");
    }
}
