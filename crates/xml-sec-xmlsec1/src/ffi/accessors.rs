//! The functions libxmlsec1 1.4 reads and changes its contexts, keys, klasses
//! and transforms with, beside the public members of 1.3. Both name the same
//! object: a getter returns the member or its address, never a copy of what it
//! points at, and a setter writes the member a caller may also write itself.

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::ptr::{null, null_mut};

use super::buffer::XmlSecBuffer;
use super::errors::{self, Here, check, here};
use super::keyinfo::{MODE_READ, MODE_WRITE, XmlSecKeyInfoCtx};
use super::keys::{
    TYPE_UNKNOWN, XmlSecKey, XmlSecKeyReq, xmlSecKeyDestroy, xmlSecKeyEmpty, xmlSecKeyReqFinalize,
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
use super::list::{xmlSecPtrListAdd, xmlSecPtrListEmpty};
use super::registry;
use super::transforms::ctx::{PreExecuteCallback, XmlSecTransformCtx};
use super::transforms::{
    self, OPERATION_NONE, STATUS_NONE, XmlSecTransform, XmlSecTransformKlass,
    xmlSecTransformIdListFind, xmlSecTransformIdListFindByHref, xmlSecTransformIdListFindByName,
    xmlSecTransformIdsGet,
};
use super::tree::XmlNode;
use super::xmldsig::{
    self, ORIGIN_SIGNED_INFO, STATUS_UNKNOWN, XmlSecDSigCtx, XmlSecDSigReferenceCtx, not_run,
    xmlSecDSigCtxEnableReferenceTransform,
};
use super::xmlenc::{self, MODE_ENCRYPTED_DATA, MODE_ENCRYPTED_KEY, XmlSecEncCtx, kept};
use super::{contain, free, malloc};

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

use list_getters;
pub(super) use {getters, named, setters};

/// `klasses` as an array ending in null, which the caller releases with
/// `xmlFree`, after `order` arranged them; null when the allocation fails. A
/// null klass is left out.
fn klass_array<K>(
    klasses: impl Iterator<Item = *const K> + Clone,
    here: Here,
    order: impl FnOnce(&mut [*const K]),
) -> *mut *const K {
    let kept = klasses.filter(|klass| !klass.is_null());
    let count = kept.clone().count();
    // The klasses are in memory with their null end or without one item less,
    // so their size does not overflow.
    let size = (count + 1) * size_of::<*const K>();
    let array = malloc(size).cast::<*const K>();
    if array.is_null() {
        errors::malloc_failed(here, std::ptr::null(), size);
        return array;
    }
    let end = kept.fold(array, |slot, klass| {
        // SAFETY: the array has a slot for each kept klass and the end.
        unsafe {
            slot.write(klass);
            slot.add(1)
        }
    });
    // SAFETY: the slot after the last klass; the ones before it are written.
    unsafe {
        end.write(std::ptr::null());
        order(std::slice::from_raw_parts_mut(array, count));
    }
    array
}

/// The klasses of a registry as [`klass_array`] gives them, ordered by name as
/// libxmlsec1 orders them.
///
/// # Safety
/// `klasses` are null or registered klasses, which are named.
unsafe fn registered_array<K>(
    klasses: impl Iterator<Item = *const K> + Clone,
    here: Here,
    name: fn(&K) -> *const u8,
) -> *mut *const K {
    klass_array(klasses, here, |klasses| {
        // SAFETY: by the caller's contract; null ones are left out.
        unsafe { registry::sort_by_name(klasses, name) };
    })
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

/// `xmlSecKeyDataIdsGetAllRegistered`: an array ordered by name and ending in
/// null, which the caller releases with `xmlFree`.
///
/// # Safety
/// No other thread registers key data meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyDataIdsGetAllRegistered() -> *mut *const XmlSecKeyDataKlass
{
    contain(null_mut(), || {
        let here = here!("xmlSecKeyDataIdsGetAllRegistered");
        // SAFETY: the library's list of klasses.
        unsafe {
            let klasses = registry::items(xmlSecKeyDataIdsGet()).iter().copied();
            registered_array(klasses, here, |klass: &XmlSecKeyDataKlass| klass.name)
        }
    })
}

/// `xmlSecKeyDataIdsGetAllEnabled`: an array ordered by name and ending in
/// null, which the caller releases with `xmlFree`.
///
/// # Safety
/// No other thread registers key data meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyDataIdsGetAllEnabled() -> *mut *const XmlSecKeyDataKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecKeyDataIdsGetAllEnabled");
        // SAFETY: the library's list of klasses.
        unsafe {
            let klasses = registry::items(xmlSecKeyDataIdsGetEnabled())
                .iter()
                .copied();
            registered_array(klasses, here, |klass: &XmlSecKeyDataKlass| klass.name)
        }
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

/// `xmlSecKeyInfoCtxAddEncCtxEnabledTransform`: enables a transform for the
/// decryption of an `EncryptedKey`, in the encryption context there is and in
/// one created later; one already enabled is not added again.
///
/// # Safety
/// `ctx` is null or initialized; `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxAddEncCtxEnabledTransform(
    ctx: *mut XmlSecKeyInfoCtx,
    id: *const XmlSecTransformKlass,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxAddEncCtxEnabledTransform",
            c"keyInfoCtx != NULL",
            -1
        );
        check!(
            !id.is_null(),
            "xmlSecKeyInfoCtxAddEncCtxEnabledTransform",
            c"transformId != xmlSecTransformIdUnknown",
            -1
        );
        let here = here!("xmlSecKeyInfoCtxAddEncCtxEnabledTransform");
        // SAFETY: a live context and a klass.
        if unsafe { kept::enable_transform(ctx, id, here) } {
            0
        } else {
            -1
        }
    })
}

/// `xmlSecKeyInfoCtxClearEncCtxEnabledTransforms`: the decryption of an
/// `EncryptedKey` may use every enabled transform again.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(
    ctx: *mut XmlSecKeyInfoCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxClearEncCtxEnabledTransforms",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a live context.
        unsafe { kept::clear_transforms(ctx) };
        0
    })
}

/// `xmlSecKeyInfoCtxGetEncCtxEnabledTransforms`: an array ending in null the
/// caller releases with `xmlFree`.
///
/// # Safety
/// `ctx` is null or initialized.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(
    ctx: *mut XmlSecKeyInfoCtx,
) -> *mut *const XmlSecTransformKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecKeyInfoCtxGetEncCtxEnabledTransforms");
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxGetEncCtxEnabledTransforms",
            c"keyInfoCtx != NULL",
            null_mut()
        );
        // SAFETY: a live context.
        let klasses = unsafe { kept::enabled_transforms(ctx) };
        klass_array(klasses.iter().copied(), here, |_| ())
    })
}

/// `xmlSecKeyInfoCtxAddEnabledKeyData`: a klass already there is not added
/// again.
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
        unsafe {
            let list = &raw mut (*ctx).enabled_key_data;
            if !registry::holds(list, id) && xmlSecPtrListAdd(list, id.cast_mut().cast()) < 0 {
                errors::internal(here, (*id).name.cast(), c"xmlSecPtrListAdd(enabledKeyData)");
                return -1;
            }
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
        let klasses = unsafe { registry::items(&raw const (*ctx).enabled_key_data) };
        klass_array(klasses.iter().copied(), here, |_| ())
    })
}

/// `xmlSecNodeGetName`: the name of `node`, null for none; the string lives as
/// long as the document. The headers also offer it as the macro 1.3 has.
///
/// # Safety
/// `node` is null or a node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecNodeGetName(node: *const XmlNode) -> *const c_char {
    if node.is_null() {
        return null();
    }
    // SAFETY: a node by the caller's contract.
    unsafe { xml_sec_libxml2::ffi::tree::xsNodeName(node) }.cast()
}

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
fn transform_or_unknown(id: *const XmlSecTransformKlass) -> bool {
    // SAFETY: the setters calling this take null or a klass.
    id.is_null() || unsafe { transforms::klass_valid(id) }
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
        let klasses = unsafe { registry::items(&raw const (*ctx).enabled_transforms) };
        klass_array(klasses.iter().copied(), here, |_| ())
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

/// `xmlSecTransformIdsGetRegistered`: an array ordered by name and ending in
/// null, which the caller releases with `xmlFree`.
///
/// # Safety
/// No other thread registers a transform meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsGetRegistered() -> *mut *const XmlSecTransformKlass
{
    contain(null_mut(), || {
        let here = here!("xmlSecTransformIdsGetRegistered");
        // SAFETY: the library's list of klasses.
        unsafe {
            let klasses = registry::items(xmlSecTransformIdsGet()).iter().copied();
            registered_array(klasses, here, |klass: &XmlSecTransformKlass| klass.name)
        }
    })
}

/// `xmlSecTransformIdsGetEnabled`: an array ordered by name and ending in
/// null, which the caller releases with `xmlFree`.
///
/// # Safety
/// No other thread registers a transform meanwhile.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformIdsGetEnabled() -> *mut *const XmlSecTransformKlass {
    contain(null_mut(), || {
        let here = here!("xmlSecTransformIdsGetEnabled");
        // SAFETY: the library's klasses.
        unsafe { registered_array(transforms::enabled_ids(), here, |klass| klass.name) }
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
        if transform_or_unknown(def_enc_method_id)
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
        if transform_or_unknown(def_sign_method_id)
        => c"(defSignMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defSignMethodId)";
    xmlSecDSigCtxSetDefC14NMethodId(def_c14n_method_id: *const XmlSecTransformKlass)
        if transform_or_unknown(def_c14n_method_id)
        => c"(defC14NMethodId == xmlSecTransformIdUnknown) || xmlSecTransformKlassIsValid(defC14NMethodId)";
    xmlSecDSigCtxSetDefDigestMethodId(def_digest_method_id: *const XmlSecTransformKlass)
        if transform_or_unknown(def_digest_method_id)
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
        let klasses = unsafe { registry::items((*ctx).enabled_reference_transforms) };
        klass_array(klasses.iter().copied(), here, |_| ())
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
