//! The functions libxmlsec1 1.4 reads and changes its contexts, keys, klasses
//! and transforms with, beside the public members of 1.3. Both name the same
//! object: a getter returns the member or its address, never a copy of what it
//! points at, and a setter writes the member a caller may also write itself.
//!
//! Here are the macros that write them and the functions of keys and their
//! requirements, key data, the keys manager and its stores, and
//! `xmlSecKeyInfoCtx`; [`contexts`] has those of the other contexts.

use std::ffi::{c_int, c_uint, c_void};
use std::ptr::{null, null_mut};

use super::errors::{self, Here, check, here};
use super::keyinfo::{MODE_READ, MODE_WRITE, XmlSecKeyInfoCtx};
use super::keys::{
    TYPE_UNKNOWN, XmlSecKey, XmlSecKeyReq, xmlSecKeyEmpty, xmlSecKeyReqFinalize,
    xmlSecKeyReqInitialize,
};
use super::keysdata::{
    XmlSecKeyData, XmlSecKeyDataKlass, XmlSecKeyDataStore, XmlSecKeyDataStoreKlass, klass_valid,
    xmlSecKeyDataIdListFindByName, xmlSecKeyDataIdsGet, xmlSecKeyDataIdsGetEnabled,
};
use super::keysmngr::{
    XmlSecKeyStore, XmlSecKeyStoreKlass, XmlSecKeysMngr, xmlSecKeysMngrAdoptDataStore,
    xmlSecKeysMngrGetDataStore,
};
use super::list::{XmlSecPtrList, xmlSecPtrListAdd, xmlSecPtrListEmpty};
use super::transforms::OPERATION_NONE;
use super::transforms::ctx::XmlSecTransformCtx;
use super::xmlenc::XmlSecEncCtx;
use super::{contain, free, malloc};

mod contexts;

/// Getters of the members of one structure. `name -> type = fallback, member;`
/// returns the member; `&member` its address; the fallback answers a null
/// object, which is reported under the given text.
macro_rules! getters {
    ($object:ty, $text:literal; $($rest:tt)*) => {
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal;) => {};
    (@each $object:ty, $text:literal; $name:ident -> $ty:ty = $fallback:expr, &$member:ident; $($rest:tt)*) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(object: *mut $object) -> $ty {
            $crate::ffi::contain($fallback, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                    return $fallback;
                }
                // SAFETY: a live object by the caller's contract.
                unsafe { &raw mut (*object).$member }
            })
        }
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal; $name:ident -> $ty:ty = $fallback:expr, $member:ident; $($rest:tt)*) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(object: *mut $object) -> $ty {
            $crate::ffi::contain($fallback, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                    return $fallback;
                }
                // SAFETY: a live object by the caller's contract.
                unsafe { (*object).$member }
            })
        }
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
}

/// Setters of the members of one structure: `name(member: type);`, with
/// `if condition => text` for a value the function refuses. Each returns 0, or
/// a negative value for a null object or a refused value.
macro_rules! setters {
    ($object:ty, $text:literal; $(
        $name:ident($member:ident: $ty:ty) $(if $valid:expr => $refused:literal)?;
    )*) => {
        $(
            #[doc = concat!("`", stringify!($name), "`.")]
            ///
            /// # Safety
            /// The object is null or initialized, and a pointer written to it
            /// is valid for as long as the object uses it.
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $name(
                object: *mut $object,
                $member: $ty,
            ) -> std::ffi::c_int {
                $crate::ffi::contain(-1, || {
                    if object.is_null() {
                        $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                        return -1;
                    }
                    $(
                        if !$valid {
                            $crate::ffi::errors::assertion(
                                $crate::ffi::accessors::named!($name),
                                $refused,
                            );
                            return -1;
                        }
                    )?
                    // SAFETY: a live object by the caller's contract.
                    unsafe { (*object).$member = $member };
                    0
                })
            }
        )*
    };
}

/// The size and the items of the lists one structure holds:
/// `size, item -> type, member;` for a list held in place, `*member` for one
/// held by pointer, where null is a list without items.
macro_rules! list_getters {
    ($object:ty, $text:literal; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal;) => {};
    (@each $object:ty, $text:literal; $size:ident, $at:ident -> $item:ty, *$member:ident; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(
            @one $object, $text, $size, $at, $item, |object: *mut $object| {
                // SAFETY: a live object by the caller's contract.
                unsafe { (*object).$member }
            }
        );
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal; $size:ident, $at:ident -> $item:ty, $member:ident; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(
            @one $object, $text, $size, $at, $item, |object: *mut $object| {
                // SAFETY: a live object by the caller's contract.
                unsafe { &raw mut (*object).$member }
            }
        );
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@one $object:ty, $text:literal, $size:ident, $at:ident, $item:ty, $list:expr) => {
        #[doc = concat!("`", stringify!($size), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $size(object: *mut $object) -> usize {
            $crate::ffi::contain(0, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($size), $text);
                    return 0;
                }
                let list = $list(object);
                if list.is_null() {
                    return 0;
                }
                // SAFETY: a list of the object.
                unsafe { $crate::ffi::list::xmlSecPtrListGetSize(list) }
            })
        }

        #[doc = concat!("`", stringify!($at), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $at(object: *mut $object, pos: usize) -> *mut $item {
            $crate::ffi::contain(std::ptr::null_mut(), || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($at), $text);
                    return std::ptr::null_mut();
                }
                let list = $list(object);
                if list.is_null() {
                    return std::ptr::null_mut();
                }
                // SAFETY: a list of the object, whose items have this type.
                unsafe { $crate::ffi::list::xmlSecPtrListGetItem(list, pos) }.cast()
            })
        }
    };
}

/// Getters of the texts of a klass; the unknown klass, null, has none.
macro_rules! klass_texts {
    ($klass:ty; $($name:ident -> $member:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($name), "`.")]
            ///
            /// # Safety
            /// `klass` is null or a klass.
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $name(klass: *const $klass) -> *const u8 {
                // SAFETY: null or a klass by the caller's contract.
                unsafe { klass.as_ref() }.map_or(std::ptr::null(), |klass| klass.$member)
            }
        )*
    };
}

/// Where the function `name` stands, for an error it reports.
macro_rules! named {
    ($name:ident) => {
        $crate::ffi::errors::Here {
            file: concat!(file!(), "\0").as_ptr().cast(),
            line: line!(),
            func: concat!(stringify!($name), "\0").as_ptr().cast(),
        }
    };
}

pub(super) use {getters, named, setters};
use {klass_texts, list_getters};

/// The items of `list` as an array ending in null, which the caller releases
/// with `xmlFree`; null when the allocation fails. A null item is left out and
/// a null `list` has no items.
///
/// # Safety
/// `list` is null or an initialized list.
unsafe fn items_array(list: *const XmlSecPtrList, here: Here) -> *mut *const c_void {
    // SAFETY: by the caller's contract `used` items are stored at `data`,
    // which is null when there are none.
    let items = unsafe {
        match list.as_ref() {
            Some(list) if !list.data.is_null() => {
                std::slice::from_raw_parts(list.data.cast::<*const c_void>(), list.used)
            }
            _ => &[],
        }
    };
    let kept = items.iter().filter(|item| !item.is_null());
    // The items are in memory with their null end or without one item less, so
    // their size does not overflow.
    let size = (kept.clone().count() + 1) * size_of::<*const c_void>();
    let array = malloc(size).cast::<*const c_void>();
    if array.is_null() {
        errors::malloc_failed(here, std::ptr::null(), size);
        return array;
    }
    let end = kept.fold(array, |slot, item| {
        // SAFETY: the array has a slot for each kept item and the end.
        unsafe {
            slot.write(*item);
            slot.add(1)
        }
    });
    // SAFETY: the slot after the last item.
    unsafe { end.write(std::ptr::null()) };
    array
}

getters! { XmlSecKey, c"key != NULL";
    xmlSecKeyGetUsage -> c_uint = 0, usage;
    xmlSecKeyGetNotValidBefore -> libc::time_t = 0, not_valid_before;
    xmlSecKeyGetNotValidAfter -> libc::time_t = 0, not_valid_after;
}

setters! { XmlSecKey, c"key != NULL";
    xmlSecKeySetUsage(usage: c_uint);
}

list_getters! { XmlSecKey, c"key != NULL";
    xmlSecKeyGetDataSize, xmlSecKeyGetDataAt -> XmlSecKeyData, *data_list;
}

getters! { XmlSecKeyReq, c"keyReq != NULL";
    xmlSecKeyReqGetKeyId -> *const XmlSecKeyDataKlass = null(), key_id;
    xmlSecKeyReqGetKeyType -> c_uint = TYPE_UNKNOWN, key_type;
    xmlSecKeyReqGetKeyUsage -> c_uint = 0, key_usage;
    xmlSecKeyReqGetKeyBitsSize -> usize = 0, key_bits_size;
}

setters! { XmlSecKeyReq, c"keyReq != NULL";
    xmlSecKeyReqSetKeyId(key_id: *const XmlSecKeyDataKlass)
        if (key_id.is_null() || {
            // SAFETY: a klass by the caller's contract.
            unsafe { klass_valid(key_id) }
        })
        => c"(keyId == xmlSecKeyDataIdUnknown) || xmlSecKeyDataKlassIsValid(keyId)";
    xmlSecKeyReqSetKeyType(key_type: c_uint);
    xmlSecKeyReqSetKeyUsage(key_usage: c_uint);
    xmlSecKeyReqSetKeyBitsSize(key_bits_size: usize);
}

getters! { XmlSecKeyData, c"data != NULL";
    xmlSecKeyDataGetId -> *const XmlSecKeyDataKlass = null(), id;
}

klass_texts! { XmlSecKeyDataKlass;
    xmlSecKeyDataIdGetName -> name;
    xmlSecKeyDataIdGetHref -> href;
}

getters! { XmlSecKeyDataStore, c"store != NULL";
    xmlSecKeyDataStoreGetId -> *const XmlSecKeyDataStoreKlass = null(), id;
}

klass_texts! { XmlSecKeyDataStoreKlass;
    xmlSecKeyDataStoreIdGetName -> name;
}

getters! { XmlSecKeyStore, c"store != NULL";
    xmlSecKeyStoreGetId -> *const XmlSecKeyStoreKlass = null(), id;
}

klass_texts! { XmlSecKeyStoreKlass;
    xmlSecKeyStoreIdGetName -> name;
}

list_getters! { XmlSecKeysMngr, c"mngr != NULL";
    xmlSecKeysMngrDataStoresGetSize, xmlSecKeysMngrDataStoresGetAt
        -> XmlSecKeyDataStore, stores_list;
}

// The contexts of RetrievalMethod and KeyInfoReference are members here, so
// they exist with the KeyInfo context and Ensure has nothing to create.
getters! { XmlSecKeyInfoCtx, c"keyInfoCtx != NULL";
    xmlSecKeyInfoCtxGetUserData -> *mut c_void = null_mut(), user_data;
    xmlSecKeyInfoCtxGetFlags -> c_uint = 0, flags;
    xmlSecKeyInfoCtxGetKeysMngr -> *mut XmlSecKeysMngr = null_mut(), keys_mngr;
    xmlSecKeyInfoCtxGetMode -> c_int = MODE_READ, mode;
    xmlSecKeyInfoCtxGetBase64LineSize -> c_int = -1, base64_line_size;
    xmlSecKeyInfoCtxGetMaxKeyInfoChildren -> usize = 0, max_key_info_children;
    xmlSecKeyInfoCtxGetRetrievalMethodCtx -> *mut XmlSecTransformCtx = null_mut(), &retrieval_method_ctx;
    xmlSecKeyInfoCtxEnsureRetrievalMethodCtx -> *mut XmlSecTransformCtx = null_mut(), &retrieval_method_ctx;
    xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel -> c_int = -1, max_retrieval_method_level;
    xmlSecKeyInfoCtxGetKeyInfoReferenceCtx -> *mut XmlSecTransformCtx = null_mut(), &key_info_reference_ctx;
    xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx -> *mut XmlSecTransformCtx = null_mut(), &key_info_reference_ctx;
    xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel -> c_int = -1, max_key_info_reference_level;
    xmlSecKeyInfoCtxGetEncCtx -> *mut c_void = null_mut(), enc_ctx;
    xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags -> c_uint = 0, flags2;
    xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel -> c_int = -1, max_encrypted_key_level;
    xmlSecKeyInfoCtxGetCertsVerificationTime -> libc::time_t = 0, certs_verification_time;
    xmlSecKeyInfoCtxGetCertsVerificationDepth -> c_int = -1, certs_verification_depth;
    xmlSecKeyInfoCtxGetMaxX509DataChildren -> usize = 0, max_x509_data_children;
    xmlSecKeyInfoCtxGetOperation -> c_int = OPERATION_NONE, operation;
    xmlSecKeyInfoCtxGetKeyReq -> *mut XmlSecKeyReq = null_mut(), &key_req;
}

setters! { XmlSecKeyInfoCtx, c"keyInfoCtx != NULL";
    xmlSecKeyInfoCtxSetUserData(user_data: *mut c_void);
    xmlSecKeyInfoCtxSetFlags(flags: c_uint);
    xmlSecKeyInfoCtxSetKeysMngr(keys_mngr: *mut XmlSecKeysMngr);
    xmlSecKeyInfoCtxSetMode(mode: c_int)
        if matches!(mode, MODE_READ | MODE_WRITE)
        => c"(mode == xmlSecKeyInfoModeRead) || (mode == xmlSecKeyInfoModeWrite)";
    xmlSecKeyInfoCtxSetBase64LineSize(base64_line_size: c_int)
        if (base64_line_size == 0 || base64_line_size > 1)
        => c"(base64LineSize == 0) || (base64LineSize > 1)";
    xmlSecKeyInfoCtxSetMaxKeyInfoChildren(max_key_info_children: usize);
    xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(max_retrieval_method_level: c_int)
        if (max_retrieval_method_level >= 0) => c"maxRetrievalMethodLevel >= 0";
    xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(max_key_info_reference_level: c_int)
        if (max_key_info_reference_level >= 0) => c"maxKeyInfoReferenceLevel >= 0";
    xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(max_encrypted_key_level: c_int)
        if (max_encrypted_key_level >= 0) => c"maxEncryptedKeyLevel >= 0";
    xmlSecKeyInfoCtxSetCertsVerificationTime(certs_verification_time: libc::time_t);
    xmlSecKeyInfoCtxSetCertsVerificationDepth(certs_verification_depth: c_int)
        if (certs_verification_depth >= 0) => c"certsVerificationDepth >= 0";
    xmlSecKeyInfoCtxSetMaxX509DataChildren(max_x509_data_children: usize);
}

/// `xmlSecKeyClear`: the name 1.4 gives `xmlSecKeyEmpty`.
///
/// # Safety
/// `key` is null or a key.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyClear(key: *mut XmlSecKey) {
    contain((), || {
        check!(!key.is_null(), "xmlSecKeyClear", c"key != NULL");
        // SAFETY: a key.
        unsafe { xmlSecKeyEmpty(key) };
    });
}

/// `xmlSecKeySetNotValidBeforeAfter`: zero leaves a side unbounded.
///
/// # Safety
/// `key` is null or a key.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeySetNotValidBeforeAfter(
    key: *mut XmlSecKey,
    before: libc::time_t,
    after: libc::time_t,
) -> c_int {
    contain(-1, || {
        check!(
            !key.is_null(),
            "xmlSecKeySetNotValidBeforeAfter",
            c"key != NULL",
            -1
        );
        check!(
            before == 0 || after == 0 || before <= after,
            "xmlSecKeySetNotValidBeforeAfter",
            c"(notValidBefore == 0) || (notValidAfter == 0) || (notValidBefore <= notValidAfter)",
            -1
        );
        // SAFETY: a key.
        unsafe {
            (*key).not_valid_before = before;
            (*key).not_valid_after = after;
        }
        0
    })
}

/// `xmlSecKeyReqCreate`: released with `xmlSecKeyReqDestroy`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyReqCreate() -> *mut XmlSecKeyReq {
    contain(null_mut(), || {
        let here = here!("xmlSecKeyReqCreate");
        let size = size_of::<XmlSecKeyReq>();
        let key_req = malloc(size).cast::<XmlSecKeyReq>();
        if key_req.is_null() {
            errors::malloc_failed(here, null(), size);
            return null_mut();
        }
        // SAFETY: writable memory of this size, released when it fails.
        unsafe {
            if xmlSecKeyReqInitialize(key_req) < 0 {
                errors::internal(here, null(), c"xmlSecKeyReqInitialize");
                free(key_req.cast());
                return null_mut();
            }
        }
        key_req
    })
}

/// `xmlSecKeyReqDestroy`.
///
/// # Safety
/// `key_req` is null or came from `xmlSecKeyReqCreate` and was not destroyed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyReqDestroy(key_req: *mut XmlSecKeyReq) {
    contain((), || {
        check!(!key_req.is_null(), "xmlSecKeyReqDestroy", c"keyReq != NULL");
        // SAFETY: initialized requirements on the library's heap.
        unsafe {
            xmlSecKeyReqFinalize(key_req);
            free(key_req.cast());
        }
    });
}

/// `xmlSecKeyDataIdsFindByName`: among all registered klasses.
///
/// # Safety
/// `name` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyDataIdsFindByName(
    name: *const u8,
    usage: c_uint,
) -> *const XmlSecKeyDataKlass {
    contain(null(), || {
        check!(
            !name.is_null(),
            "xmlSecKeyDataIdsFindByName",
            c"name != NULL",
            null()
        );
        // SAFETY: the library's list of klasses.
        unsafe { xmlSecKeyDataIdListFindByName(xmlSecKeyDataIdsGet(), name, usage) }
    })
}

/// `xmlSecKeyDataIdsGetAllRegistered`: an array ending in null the caller
/// releases with `xmlFree`.
///
/// # Safety
/// No other thread registers key data meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyDataIdsGetAllRegistered() -> *mut *const XmlSecKeyDataKlass
{
    contain(null_mut(), || {
        let here = here!("xmlSecKeyDataIdsGetAllRegistered");
        // SAFETY: the library's list of klasses.
        unsafe { items_array(xmlSecKeyDataIdsGet(), here).cast() }
    })
}

/// `xmlSecKeyDataIdsGetAllEnabled`: an array ending in null the caller
/// releases with `xmlFree`.
///
/// # Safety
/// No other thread registers key data meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyDataIdsGetAllEnabled() -> *mut *const XmlSecKeyDataKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecKeyDataIdsGetAllEnabled");
        // SAFETY: the library's list of klasses.
        unsafe { items_array(xmlSecKeyDataIdsGetEnabled(), here).cast() }
    })
}

/// `xmlSecKeysMngrDataStoresAdopt`: the name 1.4 gives
/// `xmlSecKeysMngrAdoptDataStore`.
///
/// # Safety
/// `mngr` is null or a manager; `store` is null or a data store `mngr` may own.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeysMngrDataStoresAdopt(
    mngr: *mut XmlSecKeysMngr,
    store: *mut XmlSecKeyDataStore,
) -> c_int {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecKeysMngrAdoptDataStore(mngr, store) }
}

/// `xmlSecKeysMngrDataStoresGet`: the name 1.4 gives
/// `xmlSecKeysMngrGetDataStore`.
///
/// # Safety
/// `mngr` is null or a manager.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeysMngrDataStoresGet(
    mngr: *mut XmlSecKeysMngr,
    id: *const c_void,
) -> *mut XmlSecKeyDataStore {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecKeysMngrGetDataStore(mngr, id) }
}

/// `xmlSecKeysMngrDataStoresClear`: destroys the data stores.
///
/// # Safety
/// `mngr` is null or a manager.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeysMngrDataStoresClear(mngr: *mut XmlSecKeysMngr) {
    contain((), || {
        check!(
            !mngr.is_null(),
            "xmlSecKeysMngrDataStoresClear",
            c"mngr != NULL"
        );
        // SAFETY: a manager owning its data stores.
        unsafe { xmlSecPtrListEmpty(&raw mut (*mngr).stores_list) };
    });
}

/// `xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags`: the flags of the transforms
/// that decrypt an `EncryptedKey`, for the encryption context there is and for
/// one created later. They are kept in `flags2`, which 1.3 reserves and which
/// is copied with the other preferences.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(
    ctx: *mut XmlSecKeyInfoCtx,
    flags: c_uint,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a live context owning its encryption context, if any.
        unsafe {
            (*ctx).flags2 = flags;
            if let Some(enc) = (*ctx).enc_ctx.cast::<XmlSecEncCtx>().as_mut() {
                enc.transform_ctx.flags = flags;
            }
        }
        0
    })
}

/// `xmlSecKeyInfoCtxAddEnabledKeyData`.
///
/// # Safety
/// `ctx` is null or initialized; `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxAddEnabledKeyData(
    ctx: *mut XmlSecKeyInfoCtx,
    id: *const XmlSecKeyDataKlass,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecKeyInfoCtxAddEnabledKeyData");
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxAddEnabledKeyData",
            c"keyInfoCtx != NULL",
            -1
        );
        check!(
            !id.is_null(),
            "xmlSecKeyInfoCtxAddEnabledKeyData",
            c"dataId != xmlSecKeyDataIdUnknown",
            -1
        );
        // SAFETY: a klass.
        let valid = unsafe { klass_valid(id) };
        check!(
            valid,
            "xmlSecKeyInfoCtxAddEnabledKeyData",
            c"xmlSecKeyDataKlassIsValid(dataId)",
            -1
        );
        // SAFETY: a live context's list of klasses.
        if unsafe { xmlSecPtrListAdd(&raw mut (*ctx).enabled_key_data, id.cast_mut().cast()) } < 0 {
            errors::internal(here, null(), c"xmlSecPtrListAdd");
            return -1;
        }
        0
    })
}

/// `xmlSecKeyInfoCtxClearEnabledKeyData`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxClearEnabledKeyData(
    ctx: *mut XmlSecKeyInfoCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxClearEnabledKeyData",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a live context's list.
        unsafe { xmlSecPtrListEmpty(&raw mut (*ctx).enabled_key_data) };
        0
    })
}

/// `xmlSecKeyInfoCtxGetEnabledKeyData`: an array ending in null the caller
/// releases with `xmlFree`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxGetEnabledKeyData(
    ctx: *mut XmlSecKeyInfoCtx,
) -> *mut *const XmlSecKeyDataKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecKeyInfoCtxGetEnabledKeyData");
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxGetEnabledKeyData",
            c"keyInfoCtx != NULL",
            null_mut()
        );
        // SAFETY: a live context's list of klasses.
        unsafe { items_array(&raw const (*ctx).enabled_key_data, here).cast() }
    })
}
