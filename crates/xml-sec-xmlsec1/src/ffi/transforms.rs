//! `xmlsec/transforms.h`: transform objects, their klasses, the default
//! push/pop methods, chain connection and the registry of klasses.
//!
//! A transform is a C object of its klass's `objSize`: the public
//! `xmlSecTransform` followed by the klass's own context. Data moves through
//! a chain by libxmlsec1's push/pop protocol, and the default methods keep
//! its chunking, final-call and buffer semantics, so a klass written for
//! libxmlsec1 runs unchanged.

use std::ffi::{CStr, c_int, c_uint, c_void};

use super::tree::XmlNode;

use super::buffer::{
    XmlSecBuffer, xmlSecBufferAppend, xmlSecBufferFinalize, xmlSecBufferGetData,
    xmlSecBufferGetSize, xmlSecBufferInitialize, xmlSecBufferMakeSecure, xmlSecBufferRemoveHead,
    xmlSecBufferSetMaxSize, xmlSecBufferSetSize,
};
use super::errors::{self, check, here};
use super::list::{
    XmlSecPtrList, XmlSecPtrListKlass, xmlSecPtrListAdd, xmlSecPtrListFinalize,
    xmlSecPtrListGetItem, xmlSecPtrListRemove,
};
use super::nodeset::{XmlSecNodeSet, xmlSecNodeSetDestroy};
use super::registry::{self, Claim, Rules};
use super::tree::xmlStrEqual;
use super::{ALLOC_MODE_DOUBLE, contain, free, malloc, write_stream};
use xml_sec::policy::{EmptyDigestInput, PolicyViolation};
use xml_sec::xmldsig::{ExternalUriLocation, UriClass};

pub(crate) mod builtin;
pub(crate) mod caller;
pub(crate) mod ciphers;
pub(crate) mod ctx;
pub(crate) mod digests;
pub(crate) mod hmac;
pub(crate) mod io;
pub(crate) mod kam;
pub(crate) mod kdf;
pub(crate) mod kem;
pub(crate) mod parser;
pub(crate) mod relationship;
pub(crate) mod signatures;
pub(crate) mod transport;
pub(crate) mod xpath;
pub(crate) mod xslt;

#[cfg(test)]
mod tests;

pub(crate) use ctx::XmlSecTransformCtx;

/// `xmlSecTransformStatusNone`.
pub(crate) const STATUS_NONE: c_int = 0;
/// `xmlSecTransformStatusWorking`.
pub(crate) const STATUS_WORKING: c_int = 1;
/// `xmlSecTransformStatusFinished`.
pub(crate) const STATUS_FINISHED: c_int = 2;
/// `xmlSecTransformStatusOk`.
pub(crate) const STATUS_OK: c_int = 3;
/// `xmlSecTransformStatusFail`.
pub(crate) const STATUS_FAIL: c_int = 4;

/// `xmlSecTransformModePush`.
pub(crate) const MODE_PUSH: c_int = 1;
/// `xmlSecTransformModePop`.
pub(crate) const MODE_POP: c_int = 2;

/// `xmlSecTransformOperationNone`.
pub(crate) const OPERATION_NONE: c_int = 0;
/// `xmlSecTransformOperationEncode`.
pub(crate) const OPERATION_ENCODE: c_int = 1;
/// `xmlSecTransformOperationDecode`.
pub(crate) const OPERATION_DECODE: c_int = 2;
/// `xmlSecTransformOperationSign`.
pub(crate) const OPERATION_SIGN: c_int = 3;
/// `xmlSecTransformOperationVerify`.
pub(crate) const OPERATION_VERIFY: c_int = 4;
/// `xmlSecTransformOperationEncrypt`.
pub(crate) const OPERATION_ENCRYPT: c_int = 5;
/// `xmlSecTransformOperationDecrypt`.
pub(crate) const OPERATION_DECRYPT: c_int = 6;

/// `xmlSecTransformDataTypeUnknown`.
pub(crate) const DATA_UNKNOWN: u8 = 0;
/// `xmlSecTransformDataTypeBin`.
pub(crate) const DATA_BIN: u8 = 1;
/// `xmlSecTransformDataTypeXml`.
pub(crate) const DATA_XML: u8 = 2;

/// `xmlSecTransformUsageDSigTransform`.
pub(crate) const USAGE_DSIG_TRANSFORM: c_uint = 0x0001;
/// `xmlSecTransformUsageC14NMethod`.
pub(crate) const USAGE_C14N_METHOD: c_uint = 0x0002;
/// `xmlSecTransformUsageDigestMethod`.
pub(crate) const USAGE_DIGEST_METHOD: c_uint = 0x0004;
/// `xmlSecTransformUsageSignatureMethod`.
pub(crate) const USAGE_SIGNATURE_METHOD: c_uint = 0x0008;
/// `xmlSecTransformUsageEncryptionMethod`.
pub(crate) const USAGE_ENCRYPTION_METHOD: c_uint = 0x0010;
/// `xmlSecTransformUsageKeyDerivationMethod`.
pub(crate) const USAGE_KEY_DERIVATION_METHOD: c_uint = 0x0020;
/// `xmlSecTransformUsageAgreementMethod`.
pub(crate) const USAGE_AGREEMENT_METHOD: c_uint = 0x0040;

/// `XMLSEC_TRANSFORM_FLAGS_USER_SPECIFIED`.
pub(crate) const FLAGS_USER_SPECIFIED: usize = 0x0001;

/// `xmlSecKeyUsageAny`.
const KEY_USAGE_ANY: c_uint = 0xFFFF_FFFF;

pub(crate) use super::keys::XmlSecKeyReq;

pub(crate) type InitializeMethod = Option<unsafe extern "C" fn(*mut XmlSecTransform) -> c_int>;
pub(crate) type FinalizeMethod = Option<unsafe extern "C" fn(*mut XmlSecTransform)>;
pub(crate) type NodeReadMethod = Option<
    unsafe extern "C" fn(*mut XmlSecTransform, *mut XmlNode, *mut XmlSecTransformCtx) -> c_int,
>;
pub(crate) type SetKeyReqMethod =
    Option<unsafe extern "C" fn(*mut XmlSecTransform, *mut XmlSecKeyReq) -> c_int>;
pub(crate) type SetKeyMethod =
    Option<unsafe extern "C" fn(*mut XmlSecTransform, *mut c_void) -> c_int>;
pub(crate) type VerifyMethod = Option<
    unsafe extern "C" fn(*mut XmlSecTransform, *const u8, usize, *mut XmlSecTransformCtx) -> c_int,
>;
pub(crate) type GetDataTypeMethod =
    Option<unsafe extern "C" fn(*mut XmlSecTransform, c_int, *mut XmlSecTransformCtx) -> u8>;
pub(crate) type PushBinMethod = Option<
    unsafe extern "C" fn(
        *mut XmlSecTransform,
        *const u8,
        usize,
        c_int,
        *mut XmlSecTransformCtx,
    ) -> c_int,
>;
pub(crate) type PopBinMethod = Option<
    unsafe extern "C" fn(
        *mut XmlSecTransform,
        *mut u8,
        usize,
        *mut usize,
        *mut XmlSecTransformCtx,
    ) -> c_int,
>;
pub(crate) type PushXmlMethod = Option<
    unsafe extern "C" fn(
        *mut XmlSecTransform,
        *mut XmlSecNodeSet,
        *mut XmlSecTransformCtx,
    ) -> c_int,
>;
pub(crate) type PopXmlMethod = Option<
    unsafe extern "C" fn(
        *mut XmlSecTransform,
        *mut *mut XmlSecNodeSet,
        *mut XmlSecTransformCtx,
    ) -> c_int,
>;
pub(crate) type ExecuteMethod =
    Option<unsafe extern "C" fn(*mut XmlSecTransform, c_int, *mut XmlSecTransformCtx) -> c_int>;
pub(crate) type ExtraAlgorithmsMethod =
    Option<unsafe extern "C" fn(*mut XmlSecTransform) -> *const *const XmlSecTransformKlass>;

/// `xmlSecTransformKlass`.
#[repr(C)]
pub(crate) struct XmlSecTransformKlass {
    pub(crate) klass_size: usize,
    pub(crate) obj_size: usize,
    pub(crate) name: *const u8,
    pub(crate) href: *const u8,
    pub(crate) usage: c_uint,
    pub(crate) initialize: InitializeMethod,
    pub(crate) finalize: FinalizeMethod,
    pub(crate) read_node: NodeReadMethod,
    pub(crate) write_node: NodeReadMethod,
    pub(crate) set_key_req: SetKeyReqMethod,
    pub(crate) set_key: SetKeyMethod,
    pub(crate) verify: VerifyMethod,
    pub(crate) get_data_type: GetDataTypeMethod,
    pub(crate) push_bin: PushBinMethod,
    pub(crate) pop_bin: PopBinMethod,
    pub(crate) push_xml: PushXmlMethod,
    pub(crate) pop_xml: PopXmlMethod,
    pub(crate) execute: ExecuteMethod,
    /// libxmlsec1 master's `getExtraAlgorithms`, the `reserved0` of 1.3 that
    /// its programs leave null: the null-terminated klasses a transform uses
    /// besides its own, or null.
    pub(crate) get_extra_algorithms: ExtraAlgorithmsMethod,
    pub(crate) reserved1: *mut c_void,
}

// SAFETY: a klass is immutable static data: strings with static storage and
// function pointers.
unsafe impl Sync for XmlSecTransformKlass {}

/// `xmlSecTransform`.
#[repr(C)]
pub(crate) struct XmlSecTransform {
    pub(crate) id: *const XmlSecTransformKlass,
    pub(crate) operation: c_int,
    pub(crate) status: c_int,
    pub(crate) here_node: *mut XmlNode,
    pub(crate) next: *mut XmlSecTransform,
    pub(crate) prev: *mut XmlSecTransform,
    pub(crate) in_buf: XmlSecBuffer,
    pub(crate) out_buf: XmlSecBuffer,
    pub(crate) in_nodes: *mut XmlSecNodeSet,
    pub(crate) out_nodes: *mut XmlSecNodeSet,
    pub(crate) expected_output_size: usize,
    pub(crate) flags: usize,
    /// The binary input received so far, saturating at `usize::MAX`.
    pub(crate) in_total_size: usize,
    pub(crate) reserved0: *mut c_void,
}

impl XmlSecTransform {
    /// Counts `size` more bytes of binary input. libxmlsec1 saturates the
    /// count: it only tells empty input from non-empty.
    fn received(&mut self, size: usize) {
        self.in_total_size = self.in_total_size.saturating_add(size);
    }
}

/// A transform object with its klass's context in the tail, as libxmlsec1's
/// `XMLSEC_TRANSFORM_DECLARE` lays it out.
#[repr(C)]
pub(crate) struct WithContext<T> {
    pub(crate) transform: XmlSecTransform,
    pub(crate) context: T,
}

/// The klass of a valid transform, as `xmlSecTransformIsValid` checks it:
/// non-null, with sizes at least those of the public structures and a name.
///
/// # Safety
/// `transform` is null or points to a transform whose klass, when non-null,
/// outlives it.
pub(crate) unsafe fn valid<'a>(
    transform: *mut XmlSecTransform,
) -> Option<(&'a mut XmlSecTransform, &'a XmlSecTransformKlass)> {
    // SAFETY: by the caller's contract.
    unsafe {
        let transform = transform.as_mut()?;
        if !klass_valid(transform.id) {
            return None;
        }
        let klass = transform.id.as_ref()?;
        Some((transform, klass))
    }
}

/// `xmlSecTransformKlassIsValid`: a klass that is complete and named.
///
/// # Safety
/// `id` is null or a klass.
pub(crate) unsafe fn klass_valid(id: *const XmlSecTransformKlass) -> bool {
    // SAFETY: by the caller's contract.
    unsafe { id.as_ref() }.is_some_and(|klass| {
        klass.klass_size >= size_of::<XmlSecTransformKlass>()
            && klass.obj_size >= size_of::<XmlSecTransform>()
            && !klass.name.is_null()
    })
}

/// The transform and klass of a valid `$transform`, after libxmlsec1's
/// assertion `$text` (`xmlSecTransformIsValid(...)`) inside the entry point
/// `$func`, or `$ret` (nothing, without `$ret`).
macro_rules! valid_or {
    ($transform:expr, $func:literal) => {{
        // SAFETY: the caller passes null or a transform.
        let checked = unsafe { $crate::ffi::transforms::valid($transform) };
        $crate::ffi::errors::check!(
            checked.is_some(),
            $func,
            c"xmlSecTransformIsValid(transform)"
        );
        let Some(checked) = checked else { return };
        checked
    }};
    ($transform:expr, $func:literal, $text:literal, $ret:expr) => {{
        // SAFETY: the caller passes null or a transform.
        let checked = unsafe { $crate::ffi::transforms::valid($transform) };
        $crate::ffi::errors::check!(checked.is_some(), $func, $text, $ret);
        let Some(checked) = checked else { return $ret };
        checked
    }};
    ($transform:expr, $func:literal, $ret:expr) => {
        valid_or!(
            $transform,
            $func,
            c"xmlSecTransformIsValid(transform)",
            $ret
        )
    };
}
pub(crate) use valid_or;

/// The `$ty` tail of a transform of klass `$klass`, after libxmlsec1's
/// assertion `$text` (`xmlSecTransformCheckId(...)`) inside the entry point
/// `$func`, or `$ret` (nothing, without `$ret`).
macro_rules! context_or {
    ($transform:expr, $ty:ty, $klass:expr, $func:literal, $text:literal) => {{
        // SAFETY: the caller passes null or a transform whose tail, for this
        // klass, holds a `$ty`.
        let checked = unsafe { $crate::ffi::transforms::context::<$ty>($transform, $klass) };
        $crate::ffi::errors::check!(checked.is_some(), $func, $text);
        let Some(checked) = checked else { return };
        checked
    }};
    ($transform:expr, $ty:ty, $klass:expr, $func:literal, $text:literal, $ret:expr) => {{
        // SAFETY: the caller passes null or a transform whose tail, for this
        // klass, holds a `$ty`.
        let checked = unsafe { $crate::ffi::transforms::context::<$ty>($transform, $klass) };
        $crate::ffi::errors::check!(checked.is_some(), $func, $text, $ret);
        let Some(checked) = checked else { return $ret };
        checked
    }};
}
pub(crate) use context_or;

/// The klass method `$method`, after libxmlsec1's assertion `$text` that it
/// is set, inside the entry point `$func`; returns -1 otherwise.
macro_rules! method {
    ($method:expr, $func:literal, $text:literal) => {{
        let Some(method) = $method else {
            $crate::ffi::errors::assertion($crate::ffi::errors::here!($func), $text);
            return -1;
        };
        method
    }};
}

/// The context in the tail of a transform of klass `klass`, when the object
/// is large enough to hold it (`xmlSecTransformCheckSize`).
///
/// # Safety
/// `transform` is null or a valid transform whose tail, when its klass's
/// object size allows, holds a `T`.
pub(crate) unsafe fn context<'a, T>(
    transform: *mut XmlSecTransform,
    klass: *const XmlSecTransformKlass,
) -> Option<&'a mut T> {
    // SAFETY: by the caller's contract.
    unsafe {
        let (object, id) = valid(transform)?;
        (std::ptr::eq(id, klass) && id.obj_size >= size_of::<WithContext<T>>())
            .then(|| &mut (*std::ptr::from_mut(object).cast::<WithContext<T>>()).context)
    }
}

/// A C object with a fixed address that the library and its callers change
/// through pointers, as libxmlsec1's process-global registries are.
pub(crate) struct Global<T>(std::cell::UnsafeCell<T>);

// SAFETY: libxmlsec1's contract for its globals: they are changed during
// initialization and shutdown, before and after operations run, never
// concurrently with their readers.
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::cell::UnsafeCell::new(value))
    }

    pub(crate) const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// An empty list without a klass, as a zero-initialized C static is.
pub(crate) const fn zero_list() -> XmlSecPtrList {
    XmlSecPtrList {
        id: std::ptr::null(),
        data: std::ptr::null_mut(),
        used: 0,
        max: 0,
        alloc_mode: 0,
    }
}

/// Every registered transform klass.
static ALL_TRANSFORM_IDS: Global<XmlSecPtrList> = Global::new(zero_list());

/// The registered transform klasses that are not enabled. The others are: a
/// caller may append a klass to the registry itself, which libxmlsec1 1.3
/// enables by its presence there.
static DISABLED_TRANSFORM_IDS: Global<XmlSecPtrList> = Global::new(zero_list());

/// The transform-ids list klass: items are klasses, neither duplicated nor
/// destroyed.
static TRANSFORM_ID_LIST_KLASS: XmlSecPtrListKlass = XmlSecPtrListKlass {
    name: c"transform-ids-list".as_ptr().cast(),
    duplicate_item: None,
    destroy_item: None,
    debug_dump_item: None,
    debug_xml_dump_item: None,
};

/// `xmlSecTransformIdListGetKlass`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListGetKlass() -> *const XmlSecPtrListKlass {
    &raw const TRANSFORM_ID_LIST_KLASS
}

/// The klasses of a transform-ids list; `None`, after libxmlsec1's
/// assertions reported as the entry point at `here`, for another list or a
/// null item.
///
/// # Safety
/// `list` is null or a list.
unsafe fn id_list<'a>(
    list: *mut XmlSecPtrList,
    here: errors::Here,
) -> Option<Vec<&'a XmlSecTransformKlass>> {
    // SAFETY: by the caller's contract; a transform-ids list holds klasses.
    unsafe {
        let Some(checked) = list
            .as_ref()
            .filter(|checked| std::ptr::eq(checked.id, &raw const TRANSFORM_ID_LIST_KLASS))
        else {
            errors::assertion(here, c"xmlSecPtrListCheckId(list, xmlSecTransformIdListId)");
            return None;
        };
        let klasses: Option<Vec<&XmlSecTransformKlass>> = (0..checked.used)
            .map(|pos| {
                xmlSecPtrListGetItem(list, pos)
                    .cast::<XmlSecTransformKlass>()
                    .as_ref()
            })
            .collect();
        if klasses.is_none() {
            errors::assertion(here, c"transformId != xmlSecTransformIdUnknown");
        }
        klasses
    }
}

/// `xmlSecTransformIdListFind`: 1 when `id` is in the list, 0 when not, -1
/// for a list of another klass.
///
/// # Safety
/// `list` is null or a list.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListFind(
    list: *mut XmlSecPtrList,
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        // SAFETY: by the caller's contract.
        let Some(klasses) = (unsafe { id_list(list, here!("xmlSecTransformIdListFind")) }) else {
            return -1;
        };
        check!(
            !id.is_null(),
            "xmlSecTransformIdListFind",
            c"transformId != NULL",
            -1
        );
        c_int::from(klasses.iter().any(|klass| std::ptr::eq(*klass, id)))
    })
}

/// The first klass of `list` whose `field` (name or href) equals `value`
/// and whose usage shares a bit with `usage`.
///
/// # Safety
/// `list` is null or a list; `value` is null or NUL-terminated.
unsafe fn find_by(
    list: *mut XmlSecPtrList,
    value: *const u8,
    usage: c_uint,
    field: fn(&XmlSecTransformKlass) -> *const u8,
    (here, value_text): (errors::Here, &CStr),
) -> *const XmlSecTransformKlass {
    // SAFETY: by the caller's contract.
    let Some(klasses) = (unsafe { id_list(list, here) }) else {
        return std::ptr::null();
    };
    if value.is_null() {
        errors::assertion(here, value_text);
        return std::ptr::null();
    }
    for klass in klasses {
        let candidate = field(klass);
        if (usage & klass.usage) == 0 || candidate.is_null() {
            continue;
        }
        // SAFETY: klass strings are NUL-terminated with static storage.
        if unsafe { xmlStrEqual(value, candidate) } != 0 {
            return klass;
        }
    }
    std::ptr::null()
}

/// `xmlSecTransformIdListFindByHref`: the first registered klass with the
/// algorithm URI `href` and a usage shared with `usage`.
///
/// # Safety
/// `list` is null or a list; `href` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListFindByHref(
    list: *mut XmlSecPtrList,
    href: *const u8,
    usage: c_uint,
) -> *const XmlSecTransformKlass {
    // SAFETY: by the caller's contract.
    contain(std::ptr::null(), || unsafe {
        find_by(
            list,
            href,
            usage,
            |klass| klass.href,
            (here!("xmlSecTransformIdListFindByHref"), c"href != NULL"),
        )
    })
}

/// `xmlSecTransformIdListFindByName`: as by href, by the klass name.
///
/// # Safety
/// As for [`xmlSecTransformIdListFindByHref`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListFindByName(
    list: *mut XmlSecPtrList,
    name: *const u8,
    usage: c_uint,
) -> *const XmlSecTransformKlass {
    // SAFETY: by the caller's contract.
    contain(std::ptr::null(), || unsafe {
        find_by(
            list,
            name,
            usage,
            |klass| klass.name,
            (here!("xmlSecTransformIdListFindByName"), c"name != NULL"),
        )
    })
}

/// A klass string for display.
///
/// # Safety
/// `text` is null or NUL-terminated.
pub(crate) unsafe fn klass_text(text: *const u8) -> String {
    if text.is_null() {
        return "NULL".to_owned();
    }
    // SAFETY: by the caller's contract.
    unsafe { std::ffi::CStr::from_ptr(text.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// `text` with XML's special characters escaped, as libxmlsec1's
/// `xmlSecPrintXmlString` writes it.
pub(crate) fn xml_text(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '&' => "&amp;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&apos;".to_owned(),
            _ => ch.to_string(),
        })
        .collect()
}

/// `xmlSecTransformIdListDebugDump`.
///
/// # Safety
/// `list` is null or a list; `output` is null or a C `FILE*`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListDebugDump(
    list: *mut XmlSecPtrList,
    output: *mut c_void,
) {
    contain((), || {
        // SAFETY: by the caller's contract.
        let Some(klasses) = (unsafe { id_list(list, here!("xmlSecTransformIdListDebugDump")) })
        else {
            return;
        };
        check!(
            !output.is_null(),
            "xmlSecTransformIdListDebugDump",
            c"output != NULL",
        );
        let names: Vec<String> = klasses
            .iter()
            .map(|klass| {
                // SAFETY: klass names are NUL-terminated.
                let name = unsafe { klass_text(klass.name) };
                format!("\"{name}\"")
            })
            .collect();
        // SAFETY: `output` is a live stream.
        unsafe { write_stream(output, &format!("{}\n", names.join(","))) };
    });
}

/// `xmlSecTransformIdListDebugXmlDump`.
///
/// # Safety
/// As for [`xmlSecTransformIdListDebugDump`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdListDebugXmlDump(
    list: *mut XmlSecPtrList,
    output: *mut c_void,
) {
    contain((), || {
        // SAFETY: by the caller's contract.
        let Some(klasses) = (unsafe { id_list(list, here!("xmlSecTransformIdListDebugXmlDump")) })
        else {
            return;
        };
        check!(
            !output.is_null(),
            "xmlSecTransformIdListDebugXmlDump",
            c"output != NULL",
        );
        let mut text = String::from("<TransformIdsList>\n");
        for klass in klasses {
            // SAFETY: klass names are NUL-terminated.
            let name = xml_text(&unsafe { klass_text(klass.name) });
            text.push_str("<TransformId name=\"");
            text.push_str(&name);
            text.push_str("\" />\n");
        }
        text.push_str("</TransformIdsList>\n");
        // SAFETY: `output` is a live stream.
        unsafe { write_stream(output, &text) };
    });
}

/// `xmlSecTransformIdsGet`: the list of registered klasses.
///
/// # Safety
/// Callable at any time; the list is valid after [`xmlSecTransformIdsInit`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsGet() -> *mut XmlSecPtrList {
    ALL_TRANSFORM_IDS.get()
}

/// `xmlSecTransformIdsInit`: initializes the registry with the built-in
/// klasses. Called by `xmlSecInit`.
///
/// # Safety
/// Called once, before transforms are read from XML, or after
/// [`xmlSecTransformIdsShutdown`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsInit() -> c_int {
    contain(-1, || {
        let here = here!("xmlSecTransformIdsInit");
        // SAFETY: the registry has a fixed address and is not in use.
        unsafe {
            for registry in [xmlSecTransformIdsGet(), DISABLED_TRANSFORM_IDS.get()] {
                if super::list::initialize_registry(registry, xmlSecTransformIdListGetKlass()) < 0 {
                    errors::internal(
                        here,
                        std::ptr::null(),
                        c"xmlSecPtrListInitialize(xmlSecTransformIdListId)",
                    );
                    return -1;
                }
            }
            if xmlSecTransformIdsRegisterDefault() < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformIdsRegisterDefault");
                return -1;
            }
        }
        if xslt::initialize() < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecTransformXsltInitialize");
            return -1;
        }
        0
    })
}

/// `xmlSecTransformIdsShutdown`: empties the registry.
///
/// # Safety
/// No transform is read from XML concurrently.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsShutdown() {
    contain((), || {
        xslt::shutdown();
        // SAFETY: the registries have fixed addresses.
        unsafe {
            xmlSecPtrListFinalize(xmlSecTransformIdsGet());
            xmlSecPtrListFinalize(DISABLED_TRANSFORM_IDS.get());
        }
    });
}

/// How a transform klass is registered: its `Algorithm` and name each find
/// one klass.
const RULES: Rules<XmlSecTransformKlass> = Rules {
    add: here!("xmlSecIndexedTransformIdsAdd"),
    taken: errors::R_INVALID_DATA,
    claims: &[
        Claim {
            here: here!("xmlSecIndexedTransformIdsIndexByHref"),
            step: c"xmlSecIndexedTransformIdsIndexByHref",
            // SAFETY: klass texts are null or NUL-terminated.
            shared: |new, held| unsafe { registry::same_text(new.href, held.href) },
            // SAFETY: as above.
            refusal: |new| unsafe { format!("duplicate transform href: {}", klass_text(new.href)) },
        },
        Claim {
            here: here!("xmlSecIndexedTransformIdsIndexByName"),
            step: c"xmlSecIndexedTransformIdsIndexByName",
            // SAFETY: as above.
            shared: |new, held| unsafe { registry::same_text(new.name, held.name) },
            // SAFETY: as above.
            refusal: |new| unsafe { format!("duplicate transform name: {}", klass_text(new.name)) },
        },
    ],
};

/// Whether `id` is a klass the registry may hold, reporting the first of
/// libxmlsec1's registration assertions it fails.
///
/// # Safety
/// `id` is null or a klass.
unsafe fn registrable(id: *const XmlSecTransformKlass, here: errors::Here) -> bool {
    // SAFETY: a klass by the caller's contract.
    let failed = match unsafe { id.as_ref() } {
        None => c"id != xmlSecTransformIdUnknown",
        Some(klass) if klass.klass_size < size_of::<XmlSecTransformKlass>() => {
            c"id->klassSize >= sizeof(xmlSecTransformKlass)"
        }
        Some(klass) if klass.obj_size < size_of::<XmlSecTransform>() => {
            c"id->objSize >= sizeof(xmlSecTransform)"
        }
        Some(klass) if klass.name.is_null() => c"id->name != NULL",
        Some(_) => return true,
    };
    errors::assertion(here, failed);
    false
}

/// Adds `id` to the registry, reporting a refusal as libxmlsec1's step does.
///
/// # Safety
/// `id` is a klass that outlives its registration.
unsafe fn add_registered(id: *const XmlSecTransformKlass, here: errors::Here) -> bool {
    // SAFETY: by the caller's contract; the registry has a fixed address.
    unsafe {
        let name = (*id).name.cast();
        let added = registry::add(xmlSecTransformIdsGet(), id, name, &RULES);
        if !added {
            errors::internal(
                here,
                name,
                c"xmlSecIndexedTransformIdsAdd(&xmlSecAllTransformIds)",
            );
        }
        added
    }
}

/// `xmlSecTransformIdsRegister`: adds `id` at the end of the registry and
/// enables it; a klass already there is not added again. Another klass with
/// its name or identifier is refused.
///
/// # Safety
/// `id` is null or a klass that outlives its registration; the registry is
/// not read concurrently.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsRegister(
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecTransformIdsRegister");
        // SAFETY: by the caller's contract; the registries have fixed
        // addresses.
        unsafe {
            if !registrable(id, here) || !add_registered(id, here) {
                return -1;
            }
            if !unmark_disabled(id, here) {
                return -1;
            }
        }
        0
    })
}

/// Takes `id` out of the disabled klasses, if it is among them.
///
/// # Safety
/// `id` is a klass; the registry is not read concurrently.
unsafe fn unmark_disabled(id: *const XmlSecTransformKlass, here: errors::Here) -> bool {
    let disabled = DISABLED_TRANSFORM_IDS.get();
    // SAFETY: by the caller's contract; the registry has a fixed address.
    unsafe {
        let position = registry::items(disabled)
            .iter()
            .position(|held| *held == id);
        if let Some(position) = position
            && xmlSecPtrListRemove(disabled, position) < 0
        {
            errors::internal(here, (*id).name.cast(), c"xmlSecPtrListRemove");
            return false;
        }
    }
    true
}

/// `xmlSecTransformIdsRegisterDisabled`: registers `id` without enabling it: a
/// document reaches it only through a context that enables it. A klass that is
/// enabled stays so.
///
/// # Safety
/// As for [`xmlSecTransformIdsRegister`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsRegisterDisabled(
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecTransformIdsRegisterDisabled");
        // SAFETY: by the caller's contract; the registries have fixed
        // addresses.
        unsafe {
            if !registrable(id, here) {
                return -1;
            }
            if registry::holds(xmlSecTransformIdsGet(), id) {
                return 0;
            }
            // Marked first: a klass that is registered is never enabled by a
            // failure to mark it.
            let disabled = DISABLED_TRANSFORM_IDS.get();
            let marked = !registry::holds(disabled, id);
            if marked && xmlSecPtrListAdd(disabled, id.cast_mut().cast()) < 0 {
                errors::internal(here, (*id).name.cast(), c"xmlSecPtrListAdd");
                return -1;
            }
            if !add_registered(id, here) {
                // The registry does not hold the refused klass, so its caller
                // may release it: a mark left behind would disable whatever
                // klass takes its address or its caller lists later. The
                // refusal's report may have marked other klasses since, so
                // the mark is found again. A failure to take it is reported
                // and the registration has failed either way.
                if marked {
                    unmark_disabled(id, here);
                }
                return -1;
            }
        }
        0
    })
}

/// The registered klasses that are enabled, in the registry's order.
///
/// # Safety
/// The registries are not changed while the klasses are read.
pub(crate) unsafe fn enabled_ids() -> impl Iterator<Item = *const XmlSecTransformKlass> + Clone {
    // SAFETY: by the caller's contract; the registries have fixed addresses.
    let (all, disabled) = unsafe {
        (
            registry::items(xmlSecTransformIdsGet()),
            registry::items(DISABLED_TRANSFORM_IDS.get()),
        )
    };
    all.iter().copied().filter(|id| !disabled.contains(id))
}

/// `xmlSecTransformIdsIsEnabled`: 1 when `id` is registered and enabled, 0
/// when not, -1 for null.
///
/// # Safety
/// `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsIsEnabled(
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        check!(
            !id.is_null(),
            "xmlSecTransformIdsIsEnabled",
            c"id != xmlSecTransformIdUnknown",
            -1
        );
        // SAFETY: the registries have fixed addresses.
        let enabled = unsafe {
            !registry::holds(DISABLED_TRANSFORM_IDS.get(), id)
                && registry::holds(xmlSecTransformIdsGet(), id)
        };
        c_int::from(enabled)
    })
}

/// `xmlSecTransformIdsRegisterDefault`: registers libxmlsec1's own klasses
/// in its order.
///
/// # Safety
/// As for [`xmlSecTransformIdsRegister`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsRegisterDefault() -> c_int {
    contain(-1, || {
        for id in builtin::defaults() {
            // SAFETY: built-in klasses are statics.
            if unsafe { xmlSecTransformIdsRegister(id) } < 0 {
                errors::internal_with(
                    here!("xmlSecTransformIdsRegisterDefault"),
                    std::ptr::null(),
                    c"xmlSecTransformIdsRegister",
                    // SAFETY: built-in klass names are static strings.
                    &format!("klass={}", unsafe { klass_text((*id).name) }),
                );
                return -1;
            }
        }
        0
    })
}

/// `xmlSecTransformUriTypeCheck`: 1 when the type of `uri` (empty, same
/// document, local or remote) is among `kind`'s bits. A URI is local when it
/// names a local file: a `file:` URI in any case and form, or one without a
/// scheme (a relative reference or a plain path).
///
/// # Safety
/// `uri` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformUriTypeCheck(kind: c_uint, uri: *const u8) -> c_int {
    contain(0, || {
        let text: &[u8] = if uri.is_null() {
            &[]
        } else {
            // SAFETY: a NUL-terminated string.
            unsafe { std::ffi::CStr::from_ptr(uri.cast()) }.to_bytes()
        };
        // The core classifies the URI; this maps the class to libxmlsec1's
        // bits. The lossy reading keeps every ASCII byte, which are all the
        // classification reads.
        let text = String::from_utf8_lossy(text);
        let uri_type: c_uint = match UriClass::of(&text) {
            UriClass::Empty => 0x0001,
            UriClass::SameDocument => 0x0002,
            UriClass::External => match ExternalUriLocation::of(&text) {
                ExternalUriLocation::Local => 0x0004,
                ExternalUriLocation::Remote => 0x0008,
            },
        };
        c_int::from(uri_type & kind != 0)
    })
}

/// `xmlSecTransformCreate`: a new transform of klass `id`, initialized by the
/// klass; released with [`xmlSecTransformDestroy`].
///
/// # Safety
/// `id` is null or a klass that outlives the transform, whose methods keep
/// libxmlsec1's contract.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCreate(
    id: *const XmlSecTransformKlass,
) -> *mut XmlSecTransform {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        check!(!id.is_null(), "xmlSecTransformCreate", c"id != NULL", null);
        // SAFETY: the caller passes a klass.
        let klass = unsafe { &*id };
        check!(
            klass.klass_size >= size_of::<XmlSecTransformKlass>(),
            "xmlSecTransformCreate",
            c"id->klassSize >= sizeof(xmlSecTransformKlass)",
            null
        );
        check!(
            klass.obj_size >= size_of::<XmlSecTransform>(),
            "xmlSecTransformCreate",
            c"id->objSize >= sizeof(xmlSecTransform)",
            null
        );
        check!(
            !klass.name.is_null(),
            "xmlSecTransformCreate",
            c"id->name != NULL",
            null
        );
        let here = here!("xmlSecTransformCreate");
        let name = klass.name.cast();
        let transform = malloc(klass.obj_size).cast::<XmlSecTransform>();
        if transform.is_null() {
            errors::malloc_failed(here, std::ptr::null(), klass.obj_size);
            return transform;
        }
        // SAFETY: a fresh allocation of the klass's object size, zeroed
        // before the klass initializes its tail.
        unsafe {
            transform.cast::<u8>().write_bytes(0, klass.obj_size);
            (*transform).id = id;
            if let Some(initialize) = klass.initialize
                && initialize(transform) < 0
            {
                errors::internal(here, name, c"id->initialize");
                xmlSecTransformDestroy(transform);
                return null;
            }
            if xmlSecBufferInitialize(&raw mut (*transform).in_buf, 0) < 0
                || xmlSecBufferInitialize(&raw mut (*transform).out_buf, 0) < 0
            {
                errors::internal(here, name, c"xmlSecBufferInitialize");
                xmlSecTransformDestroy(transform);
                return null;
            }
            // Input and output grow by appends: libxmlsec1 doubles them.
            (*transform).in_buf.alloc_mode = ALLOC_MODE_DOUBLE;
            (*transform).out_buf.alloc_mode = ALLOC_MODE_DOUBLE;
            // A key derivation or agreement takes a shared secret in and
            // gives a key out: both buffers hold secrets.
            if klass.usage & (USAGE_KEY_DERIVATION_METHOD | USAGE_AGREEMENT_METHOD) != 0 {
                xmlSecBufferMakeSecure(&raw mut (*transform).in_buf);
                xmlSecBufferMakeSecure(&raw mut (*transform).out_buf);
            }
        }
        transform
    })
}

/// `xmlSecTransformDestroy`: unlinks the transform from its chain, releases
/// its buffers and output nodes (never its input nodes), lets the klass
/// finalize its context, and frees it.
///
/// # Safety
/// `transform` is null or came from [`xmlSecTransformCreate`] and was not
/// destroyed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDestroy(transform: *mut XmlSecTransform) {
    contain((), || {
        let (object, klass) = valid_or!(transform, "xmlSecTransformDestroy");
        check!(
            klass.obj_size > 0,
            "xmlSecTransformDestroy",
            c"transform->id->objSize > 0",
        );
        let size = klass.obj_size;
        let finalize = klass.finalize;
        // SAFETY: the transform is live until freed at the end.
        unsafe {
            xmlSecTransformRemove(transform);
            xmlSecBufferFinalize(&raw mut object.in_buf);
            xmlSecBufferFinalize(&raw mut object.out_buf);
            if !object.out_nodes.is_null() && object.out_nodes != object.in_nodes {
                xmlSecNodeSetDestroy(object.out_nodes);
            }
            if let Some(finalize) = finalize {
                finalize(transform);
            }
            transform.cast::<u8>().write_bytes(0, size);
            free(transform.cast::<c_void>());
        }
    });
}

/// `xmlSecTransformSetKey`: hands `key` to the klass, if it takes keys.
///
/// # Safety
/// `transform` is null or a valid transform; `key` is null or an
/// `xmlSecKey`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformSetKey(
    transform: *mut XmlSecTransform,
    key: *mut c_void,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformSetKey", -1);
        check!(!key.is_null(), "xmlSecTransformSetKey", c"key != NULL", -1);
        ctx::note_setting_change(transform);
        // SAFETY: the klass method keeps libxmlsec1's contract.
        klass
            .set_key
            .map_or(0, |set_key| unsafe { set_key(transform, key) })
    })
}

/// `xmlSecTransformSetKeyReq`: resets `key_req` to "any key" and lets the
/// klass state its requirements.
///
/// # Safety
/// `transform` is null or a valid transform; `key_req` is null or an
/// initialized `xmlSecKeyReq`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformSetKeyReq(
    transform: *mut XmlSecTransform,
    key_req: *mut XmlSecKeyReq,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformSetKeyReq", -1);
        check!(
            !key_req.is_null(),
            "xmlSecTransformSetKeyReq",
            c"keyReq != NULL",
            -1
        );
        // SAFETY: the caller passes a key requirement.
        let req = unsafe { &mut *key_req };
        req.key_id = std::ptr::null();
        req.key_type = 0;
        req.key_usage = KEY_USAGE_ANY;
        req.key_bits_size = 0;
        // SAFETY: the klass method keeps libxmlsec1's contract.
        klass
            .set_key_req
            .map_or(0, |set_key_req| unsafe { set_key_req(transform, key_req) })
    })
}

/// `xmlSecTransformVerify`: lets a digest or signature klass compare its
/// result with `data`, recording the verdict in `status`.
///
/// # Safety
/// `transform` is null or a valid transform; `data` is null or readable for
/// `size` bytes; `ctx` is null or a transform context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformVerify(
    transform: *mut XmlSecTransform,
    data: *const u8,
    size: usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformVerify", -1);
        let Some(verify) = klass.verify else {
            errors::assertion(
                here!("xmlSecTransformVerify"),
                c"transform->id->verify != NULL",
            );
            return -1;
        };
        check!(
            !ctx.is_null(),
            "xmlSecTransformVerify",
            c"transformCtx != NULL",
            -1
        );
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { verify(transform, data, size, ctx) }
    })
}

/// `xmlSecTransformVerifyNodeContent`: verifies the Base64 decoding of
/// `node`'s content.
///
/// # Safety
/// `transform` is null or a valid transform; `node` is null or a live
/// node; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformVerifyNodeContent(
    transform: *mut XmlSecTransform,
    node: *mut XmlNode,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformVerifyNodeContent", -1);
        check!(
            !node.is_null(),
            "xmlSecTransformVerifyNodeContent",
            c"node != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformVerifyNodeContent",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformVerifyNodeContent");
        let name = klass.name.cast();
        // SAFETY: by the caller's contract; the buffer is finalized on every
        // path.
        unsafe {
            let mut buffer = std::mem::MaybeUninit::<XmlSecBuffer>::uninit();
            let buffer = buffer.as_mut_ptr();
            if xmlSecBufferInitialize(buffer, 0) < 0 {
                errors::internal(here, name, c"xmlSecBufferInitialize");
                return -1;
            }
            let result = if super::buffer::xmlSecBufferBase64NodeContentRead(buffer, node) < 0 {
                errors::internal(here, name, c"xmlSecBufferBase64NodeContentRead");
                -1
            } else if xmlSecBufferGetData(buffer).is_null() || xmlSecBufferGetSize(buffer) == 0 {
                // Nothing to verify is an invalid node, not a failed read.
                errors::invalid_node_content(
                    here,
                    node,
                    name,
                    "empty content: the base64 data produced no binary data",
                );
                -1
            } else if xmlSecTransformVerify(
                transform,
                xmlSecBufferGetData(buffer),
                xmlSecBufferGetSize(buffer),
                ctx,
            ) < 0
            {
                errors::internal(here, name, c"xmlSecTransformVerify");
                -1
            } else {
                0
            };
            xmlSecBufferFinalize(buffer);
            result
        }
    })
}

/// `xmlSecTransformGetDataType`: what the transform takes (push) or gives
/// (pop): binary, XML or both.
///
/// # Safety
/// `transform` is null or a valid transform; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformGetDataType(
    transform: *mut XmlSecTransform,
    mode: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> u8 {
    contain(DATA_UNKNOWN, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformGetDataType", DATA_UNKNOWN);
        let Some(get_data_type) = klass.get_data_type else {
            errors::assertion(
                here!("xmlSecTransformGetDataType"),
                c"transform->id->getDataType != NULL",
            );
            return DATA_UNKNOWN;
        };
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { get_data_type(transform, mode, ctx) }
    })
}

/// `xmlSecTransformPushBin`: dispatches to the klass's binary push.
///
/// # Safety
/// `transform` is null or a valid transform; `data` is null or readable for
/// `size` bytes; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformPushBin(
    transform: *mut XmlSecTransform,
    data: *const u8,
    size: usize,
    is_final: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformPushBin", -1);
        let push = method!(
            klass.push_bin,
            "xmlSecTransformPushBin",
            c"transform->id->pushBin != NULL"
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformPushBin",
            c"transformCtx != NULL",
            -1
        );
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { push(transform, data, size, is_final, ctx) }
    })
}

/// `xmlSecTransformPopBin`: dispatches to the klass's binary pop.
///
/// # Safety
/// `transform` is null or a valid transform; `data` is null or writable for
/// `max_size` bytes; `size` is null or writable; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformPopBin(
    transform: *mut XmlSecTransform,
    data: *mut u8,
    max_size: usize,
    size: *mut usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformPopBin", -1);
        let pop = method!(
            klass.pop_bin,
            "xmlSecTransformPopBin",
            c"transform->id->popBin != NULL"
        );
        check!(
            !data.is_null(),
            "xmlSecTransformPopBin",
            c"data != NULL",
            -1
        );
        check!(
            !size.is_null(),
            "xmlSecTransformPopBin",
            c"dataSize != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformPopBin",
            c"transformCtx != NULL",
            -1
        );
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { pop(transform, data, max_size, size, ctx) }
    })
}

/// `xmlSecTransformPushXml`: dispatches to the klass's node-set push.
///
/// # Safety
/// `transform` is null or a valid transform; `nodes` is null or a node set;
/// `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformPushXml(
    transform: *mut XmlSecTransform,
    nodes: *mut XmlSecNodeSet,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformPushXml", -1);
        let push = method!(
            klass.push_xml,
            "xmlSecTransformPushXml",
            c"transform->id->pushXml != NULL"
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformPushXml",
            c"transformCtx != NULL",
            -1
        );
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { push(transform, nodes, ctx) }
    })
}

/// `xmlSecTransformPopXml`: dispatches to the klass's node-set pop.
///
/// # Safety
/// `transform` is null or a valid transform; `nodes` is null or writable;
/// `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformPopXml(
    transform: *mut XmlSecTransform,
    nodes: *mut *mut XmlSecNodeSet,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformPopXml", -1);
        let pop = method!(
            klass.pop_xml,
            "xmlSecTransformPopXml",
            c"transform->id->popXml != NULL"
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformPopXml",
            c"transformCtx != NULL",
            -1
        );
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { pop(transform, nodes, ctx) }
    })
}

/// `xmlSecTransformExecute`: dispatches to the klass's processing step.
///
/// # Safety
/// `transform` is null or a valid transform; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformExecute(
    transform: *mut XmlSecTransform,
    last: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (object, klass) = valid_or!(transform, "xmlSecTransformExecute", -1);
        let execute = method!(
            klass.execute,
            "xmlSecTransformExecute",
            c"transform->id->execute != NULL"
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformExecute",
            c"transformCtx != NULL",
            -1
        );
        // Digests and signatures refuse to finish over empty input unless
        // the context allows it. Input is what the transform received through
        // its push and pop methods and what a caller appended to its input
        // buffer itself: libxmlsec1 counts only the former, and so refuses
        // the latter, which is input all the same. Such bytes are counted
        // when the transform first runs over them, so a non-final call that
        // consumes them still leaves the input non-empty at the last one.
        let digest_or_signature = klass.usage & (USAGE_DIGEST_METHOD | USAGE_SIGNATURE_METHOD) != 0;
        if digest_or_signature && object.in_total_size == 0 && object.in_buf.size > 0 {
            object.received(object.in_buf.size);
        }
        if last != 0 && digest_or_signature && object.in_total_size == 0 {
            let here = here!("xmlSecTransformExecute");
            // SAFETY: a non-null context by the caller's contract.
            if unsafe { (*ctx).flags } & ctx::FLAGS_ALLOW_EMPTY_INPUT == 0 {
                errors::invalid_data(
                    here,
                    klass.name.cast(),
                    "empty (0-length) input is not allowed for digest and signature transforms",
                );
                return -1;
            }
            // The caller's flag allows what the operation's policy accepts:
            // a policy that refuses empty digest input refuses it whatever
            // the flag says.
            // SAFETY: a non-null context, initialized by the caller's contract.
            let Some(pinned) = (unsafe { ctx::run_policy(ctx, here) }) else {
                return -1;
            };
            let transforms = if object.operation == OPERATION_SIGN {
                &pinned.signing.transforms
            } else {
                &pinned.verification.transforms
            };
            if transforms.empty_digest_input == EmptyDigestInput::Refuse {
                errors::invalid_data(
                    here,
                    klass.name.cast(),
                    &PolicyViolation::EmptyDigestInput.to_string(),
                );
                return -1;
            }
        }
        // SAFETY: the klass method keeps libxmlsec1's contract.
        unsafe { execute(transform, last, ctx) }
    })
}

/// `xmlSecTransformDebugDump`.
///
/// # Safety
/// `transform` is null or a valid transform; `output` is null or a C
/// `FILE*`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDebugDump(
    transform: *mut XmlSecTransform,
    output: *mut c_void,
) {
    contain((), || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformDebugDump");
        check!(
            !output.is_null(),
            "xmlSecTransformDebugDump",
            c"output != NULL",
        );
        // SAFETY: klass strings are NUL-terminated; `output` is live.
        unsafe {
            let text = format!(
                "=== Transform: {} (href={})\n",
                klass_text(klass.name),
                klass_text(klass.href)
            );
            write_stream(output, &text);
        }
    });
}

/// `xmlSecTransformDebugXmlDump`.
///
/// # Safety
/// As for [`xmlSecTransformDebugDump`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDebugXmlDump(
    transform: *mut XmlSecTransform,
    output: *mut c_void,
) {
    contain((), || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformDebugXmlDump");
        check!(
            !output.is_null(),
            "xmlSecTransformDebugXmlDump",
            c"output != NULL",
        );
        // SAFETY: klass strings are NUL-terminated; `output` is live.
        unsafe {
            let text = format!(
                "<Transform name=\"{}\" href=\"{}\" />\n",
                xml_text(&klass_text(klass.name)),
                xml_text(&klass_text(klass.href))
            );
            write_stream(output, &text);
        }
    });
}

/// Whether linking `left` before `right` closes their chain into a ring: both
/// ends are free when `left` is the tail and `right` the head of one chain. A
/// tail has a transform before it and a head one after it, so any other pair
/// needs no walk.
///
/// # Safety
/// Both are valid transforms, linked only to valid transforms.
unsafe fn closes_ring(left: *mut XmlSecTransform, right: *mut XmlSecTransform) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        if (*left).prev.is_null() {
            return false;
        }
        let mut member = (*right).next;
        while !member.is_null() && member != left {
            member = (*member).next;
        }
        !member.is_null()
    }
}

/// `xmlSecTransformConnect`: links `left` to `right`, inserting the XML
/// parser before a binary-to-XML boundary, and before an XML-to-binary
/// boundary inclusive C14N 1.0, or the tag-removing conversion when `right`
/// is the Base64 transform (`XMLDSig` section 6.6.2).
///
/// # Safety
/// Each transform is null or valid; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformConnect(
    left: *mut XmlSecTransform,
    right: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, left_klass) = valid_or!(
            left,
            "xmlSecTransformConnect",
            c"xmlSecTransformIsValid(left)",
            -1
        );
        let (_, right_klass) = valid_or!(
            right,
            "xmlSecTransformConnect",
            c"xmlSecTransformIsValid(right)",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformConnect",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformConnect");
        // Both ends must be free: linking a transform to itself loops the
        // teardown, and a transform that has a neighbour would lose it.
        if left == right {
            errors::report(
                here,
                left_klass.name.cast(),
                std::ptr::null(),
                errors::R_INVALID_OPERATION,
                "transform cannot be connected to itself",
            );
            return -1;
        }
        // SAFETY: valid transforms.
        if unsafe { !(*left).next.is_null() || !(*right).prev.is_null() } {
            errors::report(
                here,
                right_klass.name.cast(),
                std::ptr::null(),
                errors::R_INVALID_OPERATION,
                &format!(
                    "transform already has a neighbor, left=\"{}\"",
                    // SAFETY: klass names are NUL-terminated.
                    unsafe { klass_text(left_klass.name) }
                ),
            );
            return -1;
        }
        // SAFETY: valid transforms, linked to valid transforms.
        if unsafe { closes_ring(left, right) } {
            errors::report(
                here,
                left_klass.name.cast(),
                std::ptr::null(),
                errors::R_INVALID_OPERATION,
                "transforms already belong to the same chain",
            );
            return -1;
        }
        // SAFETY: valid transforms and a context.
        let (left_type, right_type) = unsafe {
            (
                xmlSecTransformGetDataType(left, MODE_POP, ctx),
                xmlSecTransformGetDataType(right, MODE_PUSH, ctx),
            )
        };
        let middle_id = if (left_type & DATA_BIN != 0 && right_type & DATA_BIN != 0)
            || (left_type & DATA_XML != 0 && right_type & DATA_XML != 0)
        {
            // SAFETY: both transforms are valid.
            unsafe { link(left, right) };
            return 0;
        } else if left_type & DATA_BIN != 0 && right_type & DATA_XML != 0 {
            parser::xml_parser()
        } else if left_type & DATA_XML != 0 && right_type & DATA_BIN != 0 {
            if std::ptr::eq(right_klass, builtin::base64()) {
                builtin::remove_xml_tags_c14n()
            } else {
                builtin::incl_c14n()
            }
        } else {
            errors::report(
                here,
                left_klass.name.cast(),
                std::ptr::null(),
                errors::R_INVALID_TRANSFORM,
                &format!(
                    "transforms types do not match, right transform=\"{}\"",
                    // SAFETY: klass names are NUL-terminated.
                    unsafe { klass_text(right_klass.name) }
                ),
            );
            return -1;
        };
        // SAFETY: a built-in klass; the transforms are valid.
        unsafe {
            let middle = xmlSecTransformCreate(middle_id);
            if middle.is_null() {
                errors::internal(here, (*middle_id).name.cast(), c"xmlSecTransformCreate");
                return -1;
            }
            link(left, middle);
            link(middle, right);
        }
        0
    })
}

/// Makes `left` and `right` neighbours.
///
/// # Safety
/// Both are valid transforms.
unsafe fn link(left: *mut XmlSecTransform, right: *mut XmlSecTransform) {
    // SAFETY: by the caller's contract.
    unsafe {
        (*left).next = right;
        (*right).prev = left;
    }
}

/// Whether `transform` finished its data stream: every byte pushed or popped
/// into it processed, everything it produced passed on, and a final status
/// (`Finished`, `Ok`, or `None` for a klass that tracks none). A klass that
/// stops early would otherwise truncate what is digested, signed, encrypted
/// or decrypted; the failure is reported, as libxmlsec1 reports it.
///
/// # Safety
/// `transform` is a valid transform.
pub(crate) unsafe fn finished(transform: *mut XmlSecTransform) -> bool {
    let here = here!("xmlSecTransformCheckFinished");
    // SAFETY: by the caller's contract.
    let object = unsafe { &*transform };
    // SAFETY: a valid transform has a klass.
    let name = unsafe { (*object.id).name.cast() };
    let invalid = |what: &str, size: usize| {
        errors::report(
            here,
            name,
            std::ptr::null(),
            errors::R_INVALID_TRANSFORM,
            &format!("end of data stream reached with {what} data of size={size}"),
        );
        false
    };
    if object.in_buf.size != 0 {
        return invalid("unprocessed input", object.in_buf.size);
    }
    if object.out_buf.size != 0 {
        return invalid("unpushed output", object.out_buf.size);
    }
    if !matches!(object.status, STATUS_NONE | STATUS_OK | STATUS_FINISHED) {
        errors::report(
            here,
            name,
            std::ptr::null(),
            errors::R_INVALID_STATUS,
            &format!(
                "transformStatus={}; msg=end of data stream reached and the transform is not finished",
                object.status
            ),
        );
        return false;
    }
    true
}

/// Whether every transform of the chain of `ctx` finished its data stream
/// (see [`finished`]), checked before a chain execution reports success.
///
/// # Safety
/// `ctx` is an initialized context whose chain is valid.
pub(crate) unsafe fn chain_finished(ctx: *mut XmlSecTransformCtx) -> bool {
    // SAFETY: by the caller's contract.
    let mut current = unsafe { (*ctx).first };
    while !current.is_null() {
        // SAFETY: a transform of the chain.
        if !unsafe { finished(current) } {
            // SAFETY: as above.
            let name = unsafe { (*(*current).id).name.cast() };
            errors::internal(
                here!("xmlSecTransformCtxCheckFinished"),
                name,
                c"xmlSecTransformCheckFinished",
            );
            return false;
        }
        // SAFETY: as above.
        current = unsafe { (*current).next };
    }
    true
}

/// `xmlSecTransformRemove`: unlinks the transform from its chain.
///
/// # Safety
/// `transform` is null or a valid transform whose neighbours are valid.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformRemove(transform: *mut XmlSecTransform) {
    contain((), || {
        let (object, _) = valid_or!(transform, "xmlSecTransformRemove");
        // SAFETY: the neighbours are live transforms of the same chain.
        unsafe {
            if let Some(next) = object.next.as_mut() {
                next.prev = object.prev;
            }
            if let Some(prev) = object.prev.as_mut() {
                prev.next = object.next;
            }
        }
        object.next = std::ptr::null_mut();
        object.prev = std::ptr::null_mut();
    });
}

/// `xmlSecTransformPump`: pops everything `left` produces and pushes it into
/// `right`, as node sets or in binary chunks of the context's size.
///
/// # Safety
/// Each transform is null or valid; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformPump(
    left: *mut XmlSecTransform,
    right: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, left_klass) = valid_or!(
            left,
            "xmlSecTransformPump",
            c"xmlSecTransformIsValid(left)",
            -1
        );
        let (_, right_klass) = valid_or!(
            right,
            "xmlSecTransformPump",
            c"xmlSecTransformIsValid(right)",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformPump",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformPump");
        let (left_name, right_name) = (left_klass.name.cast(), right_klass.name.cast());
        // SAFETY: valid transforms and a context.
        unsafe {
            let chunk = (*ctx).binary_chunk_size;
            check!(
                chunk > 0,
                "xmlSecTransformPump",
                c"transformCtx->binaryChunkSize > 0",
                -1
            );
            let left_type = xmlSecTransformGetDataType(left, MODE_POP, ctx);
            let right_type = xmlSecTransformGetDataType(right, MODE_PUSH, ctx);
            if left_type & DATA_XML != 0 && right_type & DATA_XML != 0 {
                let mut nodes = std::ptr::null_mut();
                if xmlSecTransformPopXml(left, &raw mut nodes, ctx) < 0 {
                    errors::internal(here, left_name, c"xmlSecTransformPopXml");
                    return -1;
                }
                if xmlSecTransformPushXml(right, nodes, ctx) < 0 {
                    errors::internal(here, right_name, c"xmlSecTransformPushXml");
                    return -1;
                }
                return 0;
            }
            if left_type & DATA_BIN == 0 || right_type & DATA_BIN == 0 {
                errors::report(
                    here,
                    left_name,
                    std::ptr::null(),
                    errors::R_INVALID_TRANSFORM,
                    &format!(
                        "transforms input/output data formats do not match, right transform=\"{}\"",
                        klass_text(right_klass.name)
                    ),
                );
                return -1;
            }
            let buffer = malloc(chunk).cast::<u8>();
            if buffer.is_null() {
                errors::malloc_failed(here, std::ptr::null(), chunk);
                return -1;
            }
            let result = loop {
                let mut size = 0;
                if xmlSecTransformPopBin(left, buffer, chunk, &raw mut size, ctx) < 0 {
                    errors::internal(here, left_name, c"xmlSecTransformPopBin");
                    break -1;
                }
                // No data ends the stream only when `left` itself is done
                // with it; a klass that merely stops producing would
                // otherwise truncate what reaches `right`.
                if size == 0 && !finished(left) {
                    errors::internal(here, left_name, c"xmlSecTransformCheckFinished");
                    break -1;
                }
                let is_final = c_int::from(size == 0);
                if xmlSecTransformPushBin(right, buffer, size, is_final, ctx) < 0 {
                    errors::internal(here, right_name, c"xmlSecTransformPushBin");
                    break -1;
                }
                if is_final != 0 {
                    break 0;
                }
            };
            free(buffer.cast::<c_void>());
            result
        }
    })
}

/// `xmlSecTransformDefaultGetDataType`: binary and/or XML according to the
/// klass's push or pop methods.
///
/// # Safety
/// `transform` is null or a valid transform; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDefaultGetDataType(
    transform: *mut XmlSecTransform,
    mode: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> u8 {
    contain(DATA_UNKNOWN, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformDefaultGetDataType", DATA_UNKNOWN);
        check!(
            !ctx.is_null(),
            "xmlSecTransformDefaultGetDataType",
            c"transformCtx != NULL",
            DATA_UNKNOWN
        );
        let (binary, xml) = match mode {
            MODE_PUSH => (klass.push_bin.is_some(), klass.push_xml.is_some()),
            MODE_POP => (klass.pop_bin.is_some(), klass.pop_xml.is_some()),
            _ => {
                errors::unsupported_enum(
                    here!("xmlSecTransformDefaultGetDataType"),
                    klass.name.cast(),
                    "mode",
                    mode,
                );
                return DATA_UNKNOWN;
            }
        };
        (if binary { DATA_BIN } else { DATA_UNKNOWN }) | (if xml { DATA_XML } else { DATA_UNKNOWN })
    })
}

/// `xmlSecTransformDefaultPushBin`: appends the data to the input buffer in
/// chunks of the context's size, runs `execute`, and pushes the output to the
/// next transform, until all data and output are consumed.
///
/// # Safety
/// `transform` is null or a valid transform; `data` is null or readable for
/// `size` bytes; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDefaultPushBin(
    transform: *mut XmlSecTransform,
    data: *const u8,
    size: usize,
    is_final: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformDefaultPushBin", -1);
        check!(
            !ctx.is_null(),
            "xmlSecTransformDefaultPushBin",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformDefaultPushBin");
        let name = klass.name.cast();
        // SAFETY: the caller's contract; every buffer belongs to the live
        // transform and `data` advances within its `size` bytes.
        unsafe {
            let chunk = (*ctx).binary_chunk_size;
            // A caller may write 0 into the public field; libxmlsec1 then never
            // consumes the input and loops forever. Fail as the pump does.
            check!(
                chunk > 0,
                "xmlSecTransformDefaultPushBin",
                c"transformCtx->binaryChunkSize > 0",
                -1
            );
            let (mut data, mut remaining) = (data, size);
            loop {
                // `execute` takes the transform exclusively, so no reference
                // to it lives across that call: each phase derives its own
                // from the live transform the caller passed.
                let object = &mut *transform;
                if remaining > 0 {
                    check!(
                        !data.is_null(),
                        "xmlSecTransformDefaultPushBin",
                        c"data != NULL",
                        -1
                    );
                    let part = remaining.min(chunk);
                    if xmlSecBufferAppend(&raw mut object.in_buf, data, part) < 0 {
                        errors::internal_with(
                            here,
                            name,
                            c"xmlSecBufferAppend",
                            &format!("size={part}"),
                        );
                        return -1;
                    }
                    object.received(part);
                    remaining -= part;
                    data = data.add(part);
                }
                let mut final_data = c_int::from(remaining == 0 && is_final != 0);
                if xmlSecTransformExecute(transform, final_data, ctx) < 0 {
                    errors::internal_with(
                        here,
                        name,
                        c"xmlSecTransformExecute",
                        &format!("finalData={final_data}"),
                    );
                    return -1;
                }
                // The transform is still live; `execute` has returned it.
                let object = &mut *transform;
                let in_size = xmlSecBufferGetSize(&raw mut object.in_buf);
                let mut out_size = xmlSecBufferGetSize(&raw mut object.out_buf);
                if in_size > 0 {
                    final_data = 0;
                }
                if out_size > chunk {
                    out_size = chunk;
                    final_data = 0;
                }
                if !object.next.is_null()
                    && (out_size > 0 || final_data != 0)
                    && xmlSecTransformPushBin(
                        object.next,
                        xmlSecBufferGetData(&raw mut object.out_buf),
                        out_size,
                        final_data,
                        ctx,
                    ) < 0
                {
                    errors::internal_with(
                        here,
                        valid(object.next).map_or(std::ptr::null(), |(_, next)| next.name.cast()),
                        c"xmlSecTransformPushBin",
                        &format!("final={is_final};outSize={out_size}"),
                    );
                    return -1;
                }
                if out_size > 0 && xmlSecBufferRemoveHead(&raw mut object.out_buf, out_size) < 0 {
                    errors::internal_with(
                        here,
                        name,
                        c"xmlSecBufferRemoveHead",
                        &format!("size={out_size}"),
                    );
                    return -1;
                }
                if remaining == 0 && out_size == 0 {
                    return 0;
                }
            }
        }
    })
}

/// Pops up to one `chunk` from the transform before `object` into its input
/// buffer, counting it as received; the bytes popped, 0 at the end of the
/// input, `None` after a report at `here` for the transform `name` names.
///
/// # Safety
/// `object` is a valid transform with a previous one; `ctx` is a context.
unsafe fn pull_chunk(
    object: &mut XmlSecTransform,
    chunk: usize,
    ctx: *mut XmlSecTransformCtx,
    (here, name): (errors::Here, *const std::ffi::c_char),
) -> Option<usize> {
    // SAFETY: by the caller's contract; the previous transform writes at
    // most one chunk into the space reserved for it.
    unsafe {
        let in_size = xmlSecBufferGetSize(&raw mut object.in_buf);
        let Some(room) = in_size.checked_add(chunk) else {
            errors::size_more_than(
                here,
                std::ptr::null(),
                "inSize",
                in_size,
                usize::MAX - chunk,
            );
            return None;
        };
        if xmlSecBufferSetMaxSize(&raw mut object.in_buf, room) < 0 {
            errors::internal_with(
                here,
                name,
                c"xmlSecBufferSetMaxSize",
                &format!("size={room}"),
            );
            return None;
        }
        let mut got = chunk;
        let target = xmlSecBufferGetData(&raw mut object.in_buf).add(in_size);
        if xmlSecTransformPopBin(object.prev, target, chunk, &raw mut got, ctx) < 0 {
            errors::internal(
                here,
                valid(object.prev).map_or(std::ptr::null(), |(_, prev)| prev.name.cast()),
                c"xmlSecTransformPopBin",
            );
            return None;
        }
        if got > 0 {
            if xmlSecBufferSetSize(&raw mut object.in_buf, in_size + got) < 0 {
                errors::internal_with(
                    here,
                    name,
                    c"xmlSecBufferSetSize",
                    &format!("size={}", in_size + got),
                );
                return None;
            }
            object.received(got);
        }
        Some(got)
    }
}

/// `xmlSecTransformDefaultPopBin`: pulls chunks from the previous transform
/// and runs `execute` until output is available or the input ends, then
/// returns up to `max_size` bytes (and no more than one chunk).
///
/// # Safety
/// `transform` is null or a valid transform; `data` is null or writable for
/// `max_size` bytes; `size` is null or writable; `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDefaultPopBin(
    transform: *mut XmlSecTransform,
    data: *mut u8,
    max_size: usize,
    size: *mut usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (_, klass) = valid_or!(transform, "xmlSecTransformDefaultPopBin", -1);
        check!(
            !data.is_null(),
            "xmlSecTransformDefaultPopBin",
            c"data != NULL",
            -1
        );
        check!(
            !size.is_null(),
            "xmlSecTransformDefaultPopBin",
            c"dataSize != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformDefaultPopBin",
            c"transformCtx != NULL",
            -1
        );
        // A zero chunk size would read nothing from the previous transform
        // and never finish.
        // SAFETY: a context.
        let chunk = unsafe { (*ctx).binary_chunk_size };
        check!(
            chunk > 0,
            "xmlSecTransformDefaultPopBin",
            c"transformCtx->binaryChunkSize > 0",
            -1
        );
        let here = here!("xmlSecTransformDefaultPopBin");
        let name = klass.name.cast();
        // SAFETY: the caller's contract; every buffer belongs to the live
        // transform, and the previous transform writes at most one chunk into
        // the space reserved for it.
        unsafe {
            let chunk = (*ctx).binary_chunk_size;
            let mut is_final = false;
            // `execute` takes the transform exclusively, so no reference to
            // it lives across that call: each phase derives its own from the
            // live transform the caller passed.
            while xmlSecBufferGetSize(&raw mut (*transform).out_buf) == 0 && !is_final {
                let object = &mut *transform;
                if object.prev.is_null() {
                    // Without a previous transform the input never grows.
                    is_final = true;
                } else {
                    let Some(got) = pull_chunk(object, chunk, ctx, (here, name)) else {
                        return -1;
                    };
                    is_final = got == 0;
                }
                if xmlSecTransformExecute(transform, c_int::from(is_final), ctx) < 0 {
                    errors::internal(here, name, c"xmlSecTransformExecute");
                    return -1;
                }
            }
            let object = &mut *transform;
            let out_size = xmlSecBufferGetSize(&raw mut object.out_buf)
                .min(max_size)
                .min(chunk);
            if out_size > 0 {
                let output = xmlSecBufferGetData(&raw mut object.out_buf);
                check!(
                    !output.is_null(),
                    "xmlSecTransformDefaultPopBin",
                    c"xmlSecBufferGetData(&(transform->outBuf))",
                    -1
                );
                output.copy_to(data, out_size);
                if xmlSecBufferRemoveHead(&raw mut object.out_buf, out_size) < 0 {
                    errors::internal_with(
                        here,
                        name,
                        c"xmlSecBufferRemoveHead",
                        &format!("size={out_size}"),
                    );
                    return -1;
                }
            }
            size.write(out_size);
            0
        }
    })
}

/// `xmlSecTransformDefaultPushXml`: runs `execute` on `nodes` and pushes the
/// output nodes to the next transform.
///
/// # Safety
/// `transform` is null or a valid transform; `nodes` is null or a node set;
/// `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDefaultPushXml(
    transform: *mut XmlSecTransform,
    nodes: *mut XmlSecNodeSet,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (object, klass) = valid_or!(transform, "xmlSecTransformDefaultPushXml", -1);
        check!(
            object.in_nodes.is_null(),
            "xmlSecTransformDefaultPushXml",
            c"transform->inNodes == NULL",
            -1
        );
        check!(
            object.out_nodes.is_null(),
            "xmlSecTransformDefaultPushXml",
            c"transform->outNodes == NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformDefaultPushXml",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformDefaultPushXml");
        let name = klass.name.cast();
        // SAFETY: a valid transform and a context.
        unsafe {
            object.in_nodes = nodes;
            if xmlSecTransformExecute(transform, 1, ctx) < 0 {
                errors::internal(here, name, c"xmlSecTransformExecute");
                return -1;
            }
            if !object.next.is_null() {
                // A transform passing nothing on fails rather than pushing a
                // null set, which the next transform reads as every node.
                if object.out_nodes.is_null() {
                    errors::report(
                        here,
                        name,
                        std::ptr::null(),
                        errors::R_INVALID_TRANSFORM,
                        &format!(
                            "transform \"{}\" produced no output nodes",
                            klass_text(klass.name)
                        ),
                    );
                    return -1;
                }
                if xmlSecTransformPushXml(object.next, object.out_nodes, ctx) < 0 {
                    let next = (*object.next).id;
                    let next_name = if next.is_null() {
                        std::ptr::null()
                    } else {
                        (*next).name.cast()
                    };
                    errors::internal(here, next_name, c"xmlSecTransformPushXml");
                    return -1;
                }
            }
        }
        0
    })
}

/// `xmlSecTransformDefaultPopXml`: pops the previous transform's nodes, runs
/// `execute`, and returns the output nodes when `nodes` is non-null.
///
/// # Safety
/// `transform` is null or a valid transform; `nodes` is null or writable;
/// `ctx` is null or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformDefaultPopXml(
    transform: *mut XmlSecTransform,
    nodes: *mut *mut XmlSecNodeSet,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let (object, klass) = valid_or!(transform, "xmlSecTransformDefaultPopXml", -1);
        check!(
            object.in_nodes.is_null(),
            "xmlSecTransformDefaultPopXml",
            c"transform->inNodes == NULL",
            -1
        );
        check!(
            object.out_nodes.is_null(),
            "xmlSecTransformDefaultPopXml",
            c"transform->outNodes == NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformDefaultPopXml",
            c"transformCtx != NULL",
            -1
        );
        let here = here!("xmlSecTransformDefaultPopXml");
        let name = klass.name.cast();
        // SAFETY: a valid transform and a context.
        unsafe {
            if !object.prev.is_null()
                && xmlSecTransformPopXml(object.prev, &raw mut object.in_nodes, ctx) < 0
            {
                errors::internal(here, name, c"xmlSecTransformPopXml");
                return -1;
            }
            if xmlSecTransformExecute(transform, 1, ctx) < 0 {
                errors::internal(here, name, c"xmlSecTransformExecute");
                return -1;
            }
            if !nodes.is_null() {
                nodes.write(object.out_nodes);
            }
        }
        0
    })
}
