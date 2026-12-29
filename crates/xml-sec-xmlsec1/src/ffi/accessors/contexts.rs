//! The members of the transform, signature and encryption contexts, and of a
//! transform and its klass.

use std::ffi::{c_int, c_uint, c_void};
use std::ptr::{null, null_mut};

use super::super::buffer::XmlSecBuffer;
use super::super::contain;
use super::super::errors::{self, check, here};
use super::super::keyinfo::XmlSecKeyInfoCtx;
use super::super::keys::{XmlSecKey, xmlSecKeyDestroy};
use super::super::keysdata::XmlSecKeyData;
use super::super::list::{xmlSecPtrListAdd, xmlSecPtrListEmpty};
use super::super::transforms::ctx::{PreExecuteCallback, XmlSecTransformCtx};
use super::super::transforms::{
    OPERATION_NONE, STATUS_NONE, XmlSecTransform, XmlSecTransformKlass, klass_valid,
    xmlSecTransformIdListFind, xmlSecTransformIdListFindByHref, xmlSecTransformIdListFindByName,
    xmlSecTransformIdsGet,
};
use super::super::tree::XmlNode;
use super::super::xmldsig::{
    self, ORIGIN_SIGNED_INFO, STATUS_UNKNOWN, XmlSecDSigCtx, XmlSecDSigReferenceCtx, not_run,
    xmlSecDSigCtxEnableReferenceTransform,
};
use super::super::xmlenc::{self, MODE_ENCRYPTED_DATA, MODE_ENCRYPTED_KEY, XmlSecEncCtx};
use super::{getters, items_array, klass_texts, list_getters, setters};

getters! { XmlSecTransformCtx, c"ctx != NULL";
    xmlSecTransformCtxGetUserData -> *mut c_void = null_mut(), user_data;
    xmlSecTransformCtxGetFlags -> c_uint = 0, flags;
    xmlSecTransformCtxGetMaxDepth -> c_uint = 0, max_depth;
    xmlSecTransformCtxGetBinaryChunkSize -> usize = 0, binary_chunk_size;
    xmlSecTransformCtxGetUriReadBytesLimit -> usize = 0, uri_read_bytes_limit;
    xmlSecTransformCtxGetXpathOpsLimit -> usize = 0, xpath_ops_limit;
    xmlSecTransformCtxGetMaxTransforms -> usize = 0, max_transforms;
    xmlSecTransformCtxGetEnabledUris -> c_uint = 0, enabled_uris;
    xmlSecTransformCtxGetPreExecCallback -> PreExecuteCallback = None, pre_exec_callback;
    xmlSecTransformCtxGetResult -> *mut XmlSecBuffer = null_mut(), result;
    xmlSecTransformCtxGetStatus -> c_int = STATUS_NONE, status;
    xmlSecTransformCtxGetUri -> *mut u8 = null_mut(), uri;
    xmlSecTransformCtxGetXptrExpr -> *mut u8 = null_mut(), xptr_expr;
    xmlSecTransformCtxGetFirst -> *mut XmlSecTransform = null_mut(), first;
    xmlSecTransformCtxGetLast -> *mut XmlSecTransform = null_mut(), last;
}

setters! { XmlSecTransformCtx, c"ctx != NULL";
    xmlSecTransformCtxSetUserData(user_data: *mut c_void);
    xmlSecTransformCtxSetFlags(flags: c_uint);
    xmlSecTransformCtxSetMaxDepth(max_depth: c_uint);
    xmlSecTransformCtxSetBinaryChunkSize(binary_chunk_size: usize)
        if (binary_chunk_size > 0) => c"binaryChunkSize > 0";
    xmlSecTransformCtxSetUriReadBytesLimit(uri_read_bytes_limit: usize);
    xmlSecTransformCtxSetXpathOpsLimit(xpath_ops_limit: usize);
    xmlSecTransformCtxSetMaxTransforms(max_transforms: usize);
    xmlSecTransformCtxSetEnabledUris(enabled_uris: c_uint);
    xmlSecTransformCtxSetPreExecCallback(pre_exec_callback: PreExecuteCallback);
}

list_getters! { XmlSecTransformCtx, c"ctx != NULL";
    xmlSecTransformCtxExtraKeyDataGetSize, xmlSecTransformCtxExtraKeyDataGetAt
        -> XmlSecKeyData, *extra_key_data;
}

getters! { XmlSecTransform, c"transform != NULL";
    xmlSecTransformGetId -> *const XmlSecTransformKlass = null(), id;
    xmlSecTransformGetOperation -> c_int = OPERATION_NONE, operation;
    xmlSecTransformGetStatus -> c_int = STATUS_NONE, status;
    xmlSecTransformGetNext -> *mut XmlSecTransform = null_mut(), next;
    xmlSecTransformGetPrev -> *mut XmlSecTransform = null_mut(), prev;
}

klass_texts! { XmlSecTransformKlass;
    xmlSecTransformIdGetName -> name;
    xmlSecTransformIdGetHref -> href;
}

/// Whether `id` is the unknown klass, null, or one the library can use.
fn klass_or_unknown(id: *const XmlSecTransformKlass) -> bool {
    // SAFETY: the setters calling this take null or a klass.
    id.is_null() || unsafe { klass_valid(id) }
}

/// `xmlSecTransformGetFlags`: the flags are wider in the structure of 1.3; the
/// library defines none beyond `unsigned int`.
///
/// # Safety
/// `transform` is null or a transform.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformGetFlags(transform: *mut XmlSecTransform) -> c_uint {
    const REPORTED: usize = c_uint::MAX as usize;
    contain(0, || {
        check!(
            !transform.is_null(),
            "xmlSecTransformGetFlags",
            c"transform != NULL",
            0
        );
        // SAFETY: a transform.
        let flags = unsafe { (*transform).flags };
        c_uint::try_from(flags & REPORTED).expect("masked to the type")
    })
}

/// `xmlSecTransformSetFlags`.
///
/// # Safety
/// `transform` is null or a transform.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformSetFlags(
    transform: *mut XmlSecTransform,
    flags: c_uint,
) -> c_int {
    contain(-1, || {
        check!(
            !transform.is_null(),
            "xmlSecTransformSetFlags",
            c"transform != NULL",
            -1
        );
        // SAFETY: a transform; `uintptr_t` holds every `unsigned int`.
        unsafe { (*transform).flags = flags as usize };
        0
    })
}

/// `xmlSecTransformCtxEnabledTransformsAdd`: a klass already there is not
/// added again.
///
/// # Safety
/// `ctx` is null or initialized; `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxEnabledTransformsAdd(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecTransformCtxEnabledTransformsAdd");
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxEnabledTransformsAdd",
            c"ctx != NULL",
            -1
        );
        check!(
            !id.is_null(),
            "xmlSecTransformCtxEnabledTransformsAdd",
            c"transformId != xmlSecTransformIdUnknown",
            -1
        );
        // SAFETY: a live context's list of klasses.
        unsafe {
            let list = &raw mut (*ctx).enabled_transforms;
            if xmlSecTransformIdListFind(list, id) == 1 {
                return 0;
            }
            if xmlSecPtrListAdd(list, id.cast_mut().cast()) < 0 {
                errors::internal(here, (*id).name.cast(), c"xmlSecPtrListAdd");
                return -1;
            }
        }
        0
    })
}

/// `xmlSecTransformCtxEnabledTransformsContains`.
///
/// # Safety
/// `ctx` is null or initialized; `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxEnabledTransformsContains(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxEnabledTransformsContains",
            c"ctx != NULL",
            -1
        );
        check!(
            !id.is_null(),
            "xmlSecTransformCtxEnabledTransformsContains",
            c"transformId != xmlSecTransformIdUnknown",
            -1
        );
        // SAFETY: a live context's list of klasses.
        unsafe { xmlSecTransformIdListFind(&raw mut (*ctx).enabled_transforms, id) }
    })
}

/// `xmlSecTransformCtxEnabledTransformsClear`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxEnabledTransformsClear(
    ctx: *mut XmlSecTransformCtx,
) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxEnabledTransformsClear",
            c"ctx != NULL"
        );
        // SAFETY: a live context's list.
        unsafe { xmlSecPtrListEmpty(&raw mut (*ctx).enabled_transforms) };
    });
}

/// `xmlSecTransformCtxEnabledTransformsGetAll`: an array ending in null the
/// caller releases with `xmlFree`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxEnabledTransformsGetAll(
    ctx: *mut XmlSecTransformCtx,
) -> *mut *const XmlSecTransformKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecTransformCtxEnabledTransformsGetAll");
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxEnabledTransformsGetAll",
            c"ctx != NULL",
            null_mut()
        );
        // SAFETY: a live context's list of klasses.
        unsafe { items_array(&raw const (*ctx).enabled_transforms, here).cast() }
    })
}

/// `xmlSecTransformCtxExtraKeyDataClear`: destroys the extra key data.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxExtraKeyDataClear(ctx: *mut XmlSecTransformCtx) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxExtraKeyDataClear",
            c"ctx != NULL"
        );
        // SAFETY: a live context, whose list is created on first use.
        unsafe {
            if !(*ctx).extra_key_data.is_null() {
                xmlSecPtrListEmpty((*ctx).extra_key_data);
            }
        }
    });
}

/// `xmlSecTransformIdsFindByHref`: among all registered klasses.
///
/// # Safety
/// `href` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsFindByHref(
    href: *const u8,
    usage: c_uint,
) -> *const XmlSecTransformKlass {
    contain(null(), || {
        check!(
            !href.is_null(),
            "xmlSecTransformIdsFindByHref",
            c"href != NULL",
            null()
        );
        // SAFETY: the library's list of klasses.
        unsafe { xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), href, usage) }
    })
}

/// `xmlSecTransformIdsFindByName`: among all registered klasses.
///
/// # Safety
/// `name` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsFindByName(
    name: *const u8,
    usage: c_uint,
) -> *const XmlSecTransformKlass {
    contain(null(), || {
        check!(
            !name.is_null(),
            "xmlSecTransformIdsFindByName",
            c"name != NULL",
            null()
        );
        // SAFETY: the library's list of klasses.
        unsafe { xmlSecTransformIdListFindByName(xmlSecTransformIdsGet(), name, usage) }
    })
}

/// `xmlSecTransformIdsGetRegistered`: an array ending in null the caller
/// releases with `xmlFree`.
///
/// # Safety
/// No other thread registers a transform meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsGetRegistered() -> *mut *const XmlSecTransformKlass
{
    contain(null_mut(), || {
        let here = here!("xmlSecTransformIdsGetRegistered");
        // SAFETY: the library's list of klasses.
        unsafe { items_array(xmlSecTransformIdsGet(), here).cast() }
    })
}

getters! { XmlSecEncCtx, c"encCtx != NULL";
    xmlSecEncCtxGetUserData -> *mut c_void = null_mut(), user_data;
    xmlSecEncCtxGetFlags -> c_uint = 0, flags;
    xmlSecEncCtxGetMode -> c_int = MODE_ENCRYPTED_DATA, mode;
    xmlSecEncCtxGetKeyInfoReadCtx -> *mut XmlSecKeyInfoCtx = null_mut(), &key_info_read_ctx;
    xmlSecEncCtxGetKeyInfoWriteCtx -> *mut XmlSecKeyInfoCtx = null_mut(), &key_info_write_ctx;
    xmlSecEncCtxGetTransformCtx -> *mut XmlSecTransformCtx = null_mut(), &transform_ctx;
    xmlSecEncCtxGetDefEncMethodId -> *const XmlSecTransformKlass = null(), def_enc_method_id;
    xmlSecEncCtxGetEncKey -> *mut XmlSecKey = null_mut(), enc_key;
    xmlSecEncCtxGetOperation -> c_int = OPERATION_NONE, operation;
    xmlSecEncCtxGetResult -> *mut XmlSecBuffer = null_mut(), result;
    xmlSecEncCtxGetResultBase64Encoded -> c_int = 0, result_base64_encoded;
    xmlSecEncCtxGetResultReplaced -> c_int = 0, result_replaced;
    xmlSecEncCtxGetEncMethod -> *mut XmlSecTransform = null_mut(), enc_method;
    xmlSecEncCtxGetFailureReason -> c_int = xmlenc::FAILURE_UNKNOWN, failure_reason;
    xmlSecEncCtxGetId -> *mut u8 = null_mut(), id;
    xmlSecEncCtxGetType -> *mut u8 = null_mut(), type_;
    xmlSecEncCtxGetMimeType -> *mut u8 = null_mut(), mime_type;
    xmlSecEncCtxGetEncoding -> *mut u8 = null_mut(), encoding;
    xmlSecEncCtxGetRecipient -> *mut u8 = null_mut(), recipient;
    xmlSecEncCtxGetCarriedKeyName -> *mut u8 = null_mut(), carried_key_name;
    xmlSecEncCtxGetEncDataNode -> *mut XmlNode = null_mut(), enc_data_node;
    xmlSecEncCtxGetEncMethodNode -> *mut XmlNode = null_mut(), enc_method_node;
    xmlSecEncCtxGetKeyInfoNode -> *mut XmlNode = null_mut(), key_info_node;
    xmlSecEncCtxGetCipherValueNode -> *mut XmlNode = null_mut(), cipher_value_node;
    xmlSecEncCtxGetReplacedNodeList -> *mut XmlNode = null_mut(), replaced_node_list;
}

setters! { XmlSecEncCtx, c"encCtx != NULL";
    xmlSecEncCtxSetUserData(user_data: *mut c_void);
    xmlSecEncCtxSetFlags(flags: c_uint);
    xmlSecEncCtxSetMode(mode: c_int)
        if matches!(mode, MODE_ENCRYPTED_DATA | MODE_ENCRYPTED_KEY)
        => c"(mode == xmlSecEncCtxModeEncryptedData) || (mode == xmlSecEncCtxModeEncryptedKey)";
    xmlSecEncCtxSetDefEncMethodId(def_enc_method_id: *const XmlSecTransformKlass)
        if klass_or_unknown(def_enc_method_id)
        => c"(defEncMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defEncMethodId)";
}

/// `xmlSecEncCtxSetEncKey`: `ctx` takes over `enc_key` and releases the key it
/// held.
///
/// # Safety
/// `ctx` is null or initialized; `enc_key` is null or a key `ctx` may own.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecEncCtxSetEncKey(
    ctx: *mut XmlSecEncCtx,
    enc_key: *mut XmlSecKey,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecEncCtxSetEncKey",
            c"encCtx != NULL",
            -1
        );
        // SAFETY: a live context owning its key. The key it already holds is
        // kept.
        unsafe {
            let held = std::mem::replace(&mut (*ctx).enc_key, enc_key);
            if !held.is_null() && held != enc_key {
                xmlSecKeyDestroy(held);
            }
        }
        0
    })
}

getters! { XmlSecDSigCtx, c"dsigCtx != NULL";
    xmlSecDSigCtxGetUserData -> *mut c_void = null_mut(), user_data;
    xmlSecDSigCtxGetFlags -> c_uint = 0, flags;
    xmlSecDSigCtxGetKeyInfoReadCtx -> *mut XmlSecKeyInfoCtx = null_mut(), &key_info_read_ctx;
    xmlSecDSigCtxGetKeyInfoWriteCtx -> *mut XmlSecKeyInfoCtx = null_mut(), &key_info_write_ctx;
    xmlSecDSigCtxGetTransformCtx -> *mut XmlSecTransformCtx = null_mut(), &transform_ctx;
    xmlSecDSigCtxGetEnabledReferenceUris -> c_uint = 0, enabled_reference_uris;
    xmlSecDSigCtxGetReferencePreExecuteCallback -> PreExecuteCallback = None, reference_pre_execute_callback;
    xmlSecDSigCtxGetDefSignMethodId -> *const XmlSecTransformKlass = null(), def_sign_method_id;
    xmlSecDSigCtxGetDefC14NMethodId -> *const XmlSecTransformKlass = null(), def_c14n_method_id;
    xmlSecDSigCtxGetDefDigestMethodId -> *const XmlSecTransformKlass = null(), def_digest_method_id;
    xmlSecDSigCtxGetSignKey -> *mut XmlSecKey = null_mut(), sign_key;
    xmlSecDSigCtxGetOperation -> c_int = OPERATION_NONE, operation;
    xmlSecDSigCtxGetResult -> *mut XmlSecBuffer = null_mut(), result;
    xmlSecDSigCtxGetStatus -> c_int = STATUS_UNKNOWN, status;
    xmlSecDSigCtxGetFailureReason -> c_int = xmldsig::FAILURE_UNKNOWN, failure_reason;
    xmlSecDSigCtxGetSignMethod -> *mut XmlSecTransform = null_mut(), sign_method;
    xmlSecDSigCtxGetC14NMethod -> *mut XmlSecTransform = null_mut(), c14n_method;
    xmlSecDSigCtxGetSignValueNode -> *mut XmlNode = null_mut(), sign_value_node;
    xmlSecDSigCtxGetId -> *mut u8 = null_mut(), id;
    xmlSecDSigCtxGetMaxReferences -> usize = 0, max_references;
    xmlSecDSigCtxGetCurReferences -> usize = 0, cur_references;
}

setters! { XmlSecDSigCtx, c"dsigCtx != NULL";
    xmlSecDSigCtxSetUserData(user_data: *mut c_void);
    xmlSecDSigCtxSetFlags(flags: c_uint);
    xmlSecDSigCtxSetEnabledReferenceUris(enabled_reference_uris: c_uint);
    xmlSecDSigCtxSetReferencePreExecuteCallback(reference_pre_execute_callback: PreExecuteCallback);
    xmlSecDSigCtxSetDefSignMethodId(def_sign_method_id: *const XmlSecTransformKlass)
        if klass_or_unknown(def_sign_method_id)
        => c"(defSignMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defSignMethodId)";
    xmlSecDSigCtxSetDefC14NMethodId(def_c14n_method_id: *const XmlSecTransformKlass)
        if klass_or_unknown(def_c14n_method_id)
        => c"(defC14NMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defC14NMethodId)";
    xmlSecDSigCtxSetDefDigestMethodId(def_digest_method_id: *const XmlSecTransformKlass)
        if klass_or_unknown(def_digest_method_id)
        => c"(defDigestMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defDigestMethodId)";
    xmlSecDSigCtxSetMaxReferences(max_references: usize);
}

list_getters! { XmlSecDSigCtx, c"dsigCtx != NULL";
    xmlSecDSigCtxSignedInfoReferencesGetSize, xmlSecDSigCtxSignedInfoReferencesGetAt
        -> XmlSecDSigReferenceCtx, signed_info_references;
    xmlSecDSigCtxManifestReferencesGetSize, xmlSecDSigCtxManifestReferencesGetAt
        -> XmlSecDSigReferenceCtx, manifest_references;
}

getters! { XmlSecDSigReferenceCtx, c"dsigRefCtx != NULL";
    xmlSecDSigReferenceCtxGetUserData -> *mut c_void = null_mut(), user_data;
    xmlSecDSigReferenceCtxGetOrigin -> c_int = ORIGIN_SIGNED_INFO, origin;
    xmlSecDSigReferenceCtxGetTransformCtx -> *mut XmlSecTransformCtx = null_mut(), &transform_ctx;
    xmlSecDSigReferenceCtxGetDigestMethod -> *mut XmlSecTransform = null_mut(), digest_method;
    xmlSecDSigReferenceCtxGetResult -> *mut XmlSecBuffer = null_mut(), result;
    xmlSecDSigReferenceCtxGetStatus -> c_int = STATUS_UNKNOWN, status;
    xmlSecDSigReferenceCtxGetId -> *mut u8 = null_mut(), id;
    xmlSecDSigReferenceCtxGetUri -> *mut u8 = null_mut(), uri;
    xmlSecDSigReferenceCtxGetType -> *mut u8 = null_mut(), type_;
}

setters! { XmlSecDSigReferenceCtx, c"dsigRefCtx != NULL";
    xmlSecDSigReferenceCtxSetUserData(user_data: *mut c_void);
}

/// `xmlSecDSigCtxSetSignKey`: `ctx` takes over `sign_key` and releases the key
/// it held.
///
/// # Safety
/// `ctx` is null or initialized; `sign_key` is null or a key `ctx` may own.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxSetSignKey(
    ctx: *mut XmlSecDSigCtx,
    sign_key: *mut XmlSecKey,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecDSigCtxSetSignKey",
            c"dsigCtx != NULL",
            -1
        );
        // SAFETY: a live context owning its key. The key it already holds is
        // kept.
        unsafe {
            let held = std::mem::replace(&mut (*ctx).sign_key, sign_key);
            if !held.is_null() && held != sign_key {
                xmlSecKeyDestroy(held);
            }
        }
        0
    })
}

/// `xmlSecDSigCtxEnabledReferenceTransformsAdd`: a klass already there is not
/// added again.
///
/// # Safety
/// `ctx` is null or initialized; `transform_id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledReferenceTransformsAdd(
    ctx: *mut XmlSecDSigCtx,
    transform_id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        // SAFETY: null or an initialized context.
        let Some(context) =
            (unsafe { not_run(ctx, here!("xmlSecDSigCtxEnabledReferenceTransformsAdd")) })
        else {
            return -1;
        };
        check!(
            !transform_id.is_null(),
            "xmlSecDSigCtxEnabledReferenceTransformsAdd",
            c"transformId != xmlSecTransformIdUnknown",
            -1
        );
        let list = context.enabled_reference_transforms;
        // SAFETY: null or the context's own list.
        unsafe {
            if !list.is_null() && xmlSecTransformIdListFind(list, transform_id) == 1 {
                return 0;
            }
            xmlSecDSigCtxEnableReferenceTransform(ctx, transform_id)
        }
    })
}

/// `xmlSecDSigCtxEnabledReferenceTransformsContains`.
///
/// # Safety
/// `ctx` is null or initialized; `transform_id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledReferenceTransformsContains(
    ctx: *mut XmlSecDSigCtx,
    transform_id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecDSigCtxEnabledReferenceTransformsContains",
            c"dsigCtx != NULL",
            -1
        );
        check!(
            !transform_id.is_null(),
            "xmlSecDSigCtxEnabledReferenceTransformsContains",
            c"transformId != xmlSecTransformIdUnknown",
            -1
        );
        // SAFETY: a live context, whose list is created on first use.
        unsafe {
            let list = (*ctx).enabled_reference_transforms;
            if list.is_null() {
                return 0;
            }
            xmlSecTransformIdListFind(list, transform_id)
        }
    })
}

/// `xmlSecDSigCtxEnabledReferenceTransformsClear`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledReferenceTransformsClear(
    ctx: *mut XmlSecDSigCtx,
) {
    contain((), || {
        // SAFETY: null or an initialized context.
        let Some(context) =
            (unsafe { not_run(ctx, here!("xmlSecDSigCtxEnabledReferenceTransformsClear")) })
        else {
            return;
        };
        if !context.enabled_reference_transforms.is_null() {
            // SAFETY: the context's own list.
            unsafe { xmlSecPtrListEmpty(context.enabled_reference_transforms) };
        }
    });
}

/// `xmlSecDSigCtxEnabledReferenceTransformsGetAll`: an array ending in null
/// the caller releases with `xmlFree`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledReferenceTransformsGetAll(
    ctx: *mut XmlSecDSigCtx,
) -> *mut *const XmlSecTransformKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecDSigCtxEnabledReferenceTransformsGetAll");
        check!(
            !ctx.is_null(),
            "xmlSecDSigCtxEnabledReferenceTransformsGetAll",
            c"dsigCtx != NULL",
            null_mut()
        );
        // SAFETY: a live context and its list of klasses, or null.
        unsafe { items_array((*ctx).enabled_reference_transforms, here).cast() }
    })
}

/// `xmlSecDSigCtxEnabledSignatureTransformsAdd`.
///
/// # Safety
/// `ctx` is null or initialized; `transform_id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledSignatureTransformsAdd(
    ctx: *mut XmlSecDSigCtx,
    transform_id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        // SAFETY: null or an initialized context.
        let Some(context) =
            (unsafe { not_run(ctx, here!("xmlSecDSigCtxEnabledSignatureTransformsAdd")) })
        else {
            return -1;
        };
        // SAFETY: the context's own transforms.
        unsafe {
            xmlSecTransformCtxEnabledTransformsAdd(&raw mut context.transform_ctx, transform_id)
        }
    })
}

/// `xmlSecDSigCtxEnabledSignatureTransformsContains`.
///
/// # Safety
/// `ctx` is null or initialized; `transform_id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledSignatureTransformsContains(
    ctx: *mut XmlSecDSigCtx,
    transform_id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecDSigCtxEnabledSignatureTransformsContains",
            c"dsigCtx != NULL",
            -1
        );
        // SAFETY: a live context's transforms.
        unsafe {
            xmlSecTransformCtxEnabledTransformsContains(&raw mut (*ctx).transform_ctx, transform_id)
        }
    })
}

/// `xmlSecDSigCtxEnabledSignatureTransformsClear`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledSignatureTransformsClear(
    ctx: *mut XmlSecDSigCtx,
) {
    contain((), || {
        // SAFETY: null or an initialized context.
        let Some(context) =
            (unsafe { not_run(ctx, here!("xmlSecDSigCtxEnabledSignatureTransformsClear")) })
        else {
            return;
        };
        // SAFETY: the context's own transforms.
        unsafe { xmlSecTransformCtxEnabledTransformsClear(&raw mut context.transform_ctx) };
    });
}

/// `xmlSecDSigCtxEnabledSignatureTransformsGetAll`: an array ending in null
/// the caller releases with `xmlFree`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDSigCtxEnabledSignatureTransformsGetAll(
    ctx: *mut XmlSecDSigCtx,
) -> *mut *const XmlSecTransformKlass {
    contain(null_mut(), || {
        check!(
            !ctx.is_null(),
            "xmlSecDSigCtxEnabledSignatureTransformsGetAll",
            c"dsigCtx != NULL",
            null_mut()
        );
        // SAFETY: a live context's transforms.
        unsafe { xmlSecTransformCtxEnabledTransformsGetAll(&raw mut (*ctx).transform_ctx) }
    })
}
