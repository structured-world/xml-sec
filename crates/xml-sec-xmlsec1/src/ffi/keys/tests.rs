//! Copying or setting a key's members onto themselves leaves them as they
//! were: each operation would otherwise free what it then reads or keeps.

use std::ffi::CStr;

use super::{
    XmlSecKeyReq, XmlSecKeyUseWith, xmlSecKeyAdoptData, xmlSecKeyCopy, xmlSecKeyCreate,
    xmlSecKeyDestroy, xmlSecKeyGetName, xmlSecKeyGetValue, xmlSecKeyReqCopy, xmlSecKeyReqFinalize,
    xmlSecKeyReqInitialize, xmlSecKeyReqReset, xmlSecKeySetName, xmlSecKeySetNameEx,
    xmlSecKeySetValue, xmlSecKeyUseWithCopy, xmlSecKeyUseWithCreate, xmlSecKeyUseWithDestroy,
    xmlSecKeyUseWithPtrListGetKlass, xmlSecKeyUseWithSet,
};
use crate::ffi::keysdata::{xmlSecKeyDataBinaryValueSetBuffer, xmlSecKeyDataCreate};
use crate::ffi::list::{xmlSecPtrListAdd, xmlSecPtrListGetItem, xmlSecPtrListGetSize};
use crate::ffi::symkeys;

/// A key named `name` holding an HMAC value.
///
/// # Safety
/// The caller destroys the key.
unsafe fn hmac_key(name: &CStr) -> *mut super::XmlSecKey {
    // SAFETY: a klass of the built-in table; the key adopts the data.
    unsafe {
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        assert_eq!(xmlSecKeySetName(key, name.as_ptr().cast()), 0);
        key
    }
}

/// The reasons of the reports received, in order.
static REASONS: std::sync::Mutex<Vec<std::ffi::c_int>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    _func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    _subject: *const std::ffi::c_char,
    reason: std::ffi::c_int,
    _message: *const std::ffi::c_char,
) {
    REASONS.lock().expect("reasons").push(reason);
}

#[test]
fn key_bytes_over_the_resource_limit_are_refused_before_any_copy() {
    crate::ffi::tests::own_process();
    // The size the caller states is checked against the policy before its
    // bytes are touched: a length no allocation could hold is refused for
    // the limit, not after an attempt to copy it into a buffer.
    let byte = [0x5a_u8];
    // SAFETY: the callback has the callback's signature; the size check
    // precedes any read of the one real byte.
    unsafe {
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
        REASONS.lock().expect("reasons").clear();
        let key = super::xmlSecKeyReadMemory(symkeys::hmac(), byte.as_ptr(), 1 << 60);
        assert!(key.is_null());
    }
    let reasons = REASONS.lock().expect("reasons").clone();
    assert!(
        reasons.contains(&crate::ffi::errors::R_INVALID_SIZE),
        "{reasons:?}"
    );
    assert!(
        !reasons.contains(&crate::ffi::errors::R_MALLOC_FAILED),
        "{reasons:?}"
    );
}

#[test]
fn data_adopted_into_the_list_and_then_set_as_value_has_one_owner() {
    // Data the key holds in its list moves to its value: the list gives it
    // up, so destroying the key releases the allocation once, not twice.
    // SAFETY: objects created here; the key owns the data.
    unsafe {
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
            0
        );
        assert_eq!(xmlSecKeyAdoptData(key, data), 0);
        assert_eq!(xmlSecPtrListGetSize((*key).data_list), 1);
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        assert!(std::ptr::eq(xmlSecKeyGetValue(key), data));
        assert_eq!(
            xmlSecPtrListGetSize((*key).data_list),
            0,
            "the list no longer owns the value"
        );
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_use_with_record_copied_onto_itself_keeps_its_strings() {
    // The setter frees the strings it is given before reading them.
    // SAFETY: a record created and destroyed here.
    unsafe {
        let record: *mut XmlSecKeyUseWith =
            xmlSecKeyUseWithCreate(c"app".as_ptr().cast(), c"id".as_ptr().cast());
        assert_eq!(xmlSecKeyUseWithCopy(record, record), 0);
        assert_eq!(CStr::from_ptr((*record).application.cast()), c"app");
        assert_eq!(CStr::from_ptr((*record).identifier.cast()), c"id");
        xmlSecKeyUseWithDestroy(record);
    }
}

#[test]
fn the_deprecated_use_with_list_is_kept_for_applications_that_fill_it() {
    // libxmlsec1 deprecated `keyUseWithList` but still initializes, copies,
    // resets and finalizes it, so an application that adds records keeps
    // working: the list accepts a record, a copy duplicates it, a reset
    // empties it and finalization releases it (a leak would fail the
    // allocation checks).
    // SAFETY: requirements initialized and finalized here.
    unsafe {
        let mut dst = std::mem::MaybeUninit::<XmlSecKeyReq>::uninit();
        let mut src = std::mem::MaybeUninit::<XmlSecKeyReq>::uninit();
        let (dst, src) = (dst.as_mut_ptr(), src.as_mut_ptr());
        assert_eq!(xmlSecKeyReqInitialize(dst), 0);
        assert_eq!(xmlSecKeyReqInitialize(src), 0);
        assert!(std::ptr::eq(
            (*dst).key_use_with_list.id,
            xmlSecKeyUseWithPtrListGetKlass()
        ));
        let record = xmlSecKeyUseWithCreate(c"a".as_ptr().cast(), c"b".as_ptr().cast());
        assert_eq!(
            xmlSecPtrListAdd(&raw mut (*src).key_use_with_list, record.cast()),
            0
        );
        (*src).key_bits_size = 128;
        assert_eq!(xmlSecKeyReqCopy(dst, src), 0);
        assert_eq!((*dst).key_bits_size, 128);
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*dst).key_use_with_list), 1);
        let copied =
            xmlSecPtrListGetItem(&raw mut (*dst).key_use_with_list, 0).cast::<XmlSecKeyUseWith>();
        assert_ne!(copied, record);
        assert_eq!(CStr::from_ptr((*copied).application.cast()), c"a");
        // Copying requirements onto themselves keeps the list.
        assert_eq!(xmlSecKeyReqCopy(src, src), 0);
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*src).key_use_with_list), 1);
        xmlSecKeyReqReset(dst);
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*dst).key_use_with_list), 0);
        xmlSecKeyReqFinalize(dst);
        xmlSecKeyReqFinalize(src);
        assert!((*src).key_use_with_list.id.is_null());
    }
}

#[test]
fn a_key_copied_onto_itself_keeps_its_name_and_value() {
    // Emptying the destination first would destroy the source.
    // SAFETY: a key created and destroyed here.
    unsafe {
        let key = hmac_key(c"named");
        assert_eq!(xmlSecKeyCopy(key, key), 0);
        assert_eq!(CStr::from_ptr(xmlSecKeyGetName(key).cast()), c"named");
        assert!(!xmlSecKeyGetValue(key).is_null());
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn setting_or_adopting_a_value_the_key_owns_keeps_it() {
    // Destroying the old value before storing the same pointer, or listing
    // the value a second time, leaves freed or doubly owned data.
    // SAFETY: a key created and destroyed here.
    unsafe {
        let key = hmac_key(c"k");
        let value = xmlSecKeyGetValue(key);
        assert_eq!(xmlSecKeySetValue(key, value), 0);
        assert_eq!(xmlSecKeyAdoptData(key, value), 0);
        assert_eq!(xmlSecKeyGetValue(key), value);
        assert!(
            (*key).data_list.is_null() || xmlSecPtrListGetSize((*key).data_list) == 0,
            "the value is not listed as further data"
        );
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_name_set_from_the_keys_own_name_survives() {
    // The setters read their input before releasing what the key holds:
    // the key's own name, or a part of it, is a valid input.
    // SAFETY: a key created and destroyed here.
    unsafe {
        let key = hmac_key(c"ab");
        assert_eq!(xmlSecKeySetName(key, xmlSecKeyGetName(key)), 0);
        assert_eq!(CStr::from_ptr(xmlSecKeyGetName(key).cast()), c"ab");
        assert_eq!(xmlSecKeySetNameEx(key, xmlSecKeyGetName(key), 1), 0);
        assert_eq!(CStr::from_ptr(xmlSecKeyGetName(key).cast()), c"a");
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn use_with_fields_set_from_each_other_survive() {
    // Swapping the record's own strings must not read a freed one.
    // SAFETY: a record created and destroyed here.
    unsafe {
        let record = xmlSecKeyUseWithCreate(c"ab".as_ptr().cast(), c"cd".as_ptr().cast());
        assert_eq!(
            xmlSecKeyUseWithSet(record, (*record).identifier, (*record).application),
            0
        );
        assert_eq!(CStr::from_ptr((*record).application.cast()), c"cd");
        assert_eq!(CStr::from_ptr((*record).identifier.cast()), c"ab");
        xmlSecKeyUseWithDestroy(record);
    }
}

#[test]
fn checking_a_value_the_key_already_holds_in_its_list_detaches_it() {
    // Data the key owns in its list, passed to a key that has a value, is
    // destroyed as libxmlsec1 documents, after it leaves the list: a freed
    // entry left there would be used and freed again by the key, and the
    // key's value stays as it was.
    use super::{xmlSecKeyCheckAndSetValue, xmlSecKeyGetData};
    // SAFETY: objects created and destroyed here.
    unsafe {
        let key = hmac_key(c"k");
        let listed = xmlSecKeyDataCreate(symkeys::aes());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(listed, [0x31; 16].as_ptr(), 16),
            0
        );
        assert_eq!(xmlSecKeyAdoptData(key, listed), 0);
        let mut req = std::mem::MaybeUninit::<XmlSecKeyReq>::zeroed();
        assert_eq!(xmlSecKeyReqInitialize(req.as_mut_ptr()), 0);
        let value = xmlSecKeyGetValue(key);
        assert_eq!(xmlSecKeyCheckAndSetValue(key, listed, req.as_mut_ptr()), 0);
        assert!(xmlSecKeyGetData(key, symkeys::aes()).is_null());
        assert_eq!(xmlSecKeyGetValue(key), value);
        xmlSecKeyReqFinalize(req.as_mut_ptr());
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_sized_name_leaves_out_its_terminating_nul_and_refuses_an_inner_one() {
    // The name is an identity store lookups compare as a NUL-terminated
    // string: a size counting the terminating NUL names the same key, while
    // a NUL inside the name would make it match a shorter requested name, so
    // it is refused and the key keeps its name.
    // SAFETY: a key created and destroyed here; each name holds its size.
    unsafe {
        let key = hmac_key(c"k");
        assert_eq!(xmlSecKeySetNameEx(key, c"ab".as_ptr().cast(), 3), 0);
        assert_eq!(CStr::from_ptr(xmlSecKeyGetName(key).cast()), c"ab");
        assert_eq!(xmlSecKeySetNameEx(key, b"a\0b".as_ptr(), 3), -1);
        assert_eq!(CStr::from_ptr(xmlSecKeyGetName(key).cast()), c"ab");
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_sized_name_of_no_bytes_is_an_empty_name() {
    // Only a null name leaves the key without one: a caller that passes a
    // name of size zero named the key with the empty string, and a store
    // tells that apart from a key that has no name.
    // SAFETY: a key created and destroyed here.
    unsafe {
        let key = hmac_key(c"k");
        assert_eq!(xmlSecKeySetNameEx(key, c"x".as_ptr().cast(), 0), 0);
        let name = xmlSecKeyGetName(key);
        assert!(!name.is_null());
        assert_eq!(CStr::from_ptr(name.cast()), c"");
        assert_eq!(xmlSecKeySetNameEx(key, std::ptr::null(), 0), 0);
        assert!(xmlSecKeyGetName(key).is_null());
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_store_the_manager_already_owns_is_adopted_again_unchanged() {
    // Adopting the store the manager returns, or a data store it holds,
    // keeps it: releasing it first would leave the manager a freed store.
    use crate::ffi::keysdata::{
        XmlSecKeyDataStore, XmlSecKeyDataStoreKlass, xmlSecKeyDataStoreCreate,
    };
    use crate::ffi::keysmngr::{
        xmlSecKeyStoreCreate, xmlSecKeysMngrAdoptDataStore, xmlSecKeysMngrAdoptKeysStore,
        xmlSecKeysMngrCreate, xmlSecKeysMngrDestroy, xmlSecKeysMngrGetDataStore,
        xmlSecKeysMngrGetKeysStore, xmlSecSimpleKeysStoreGetKlass,
    };
    let data_klass = XmlSecKeyDataStoreKlass {
        klass_size: size_of::<XmlSecKeyDataStoreKlass>(),
        obj_size: size_of::<XmlSecKeyDataStore>(),
        name: c"test-data-store".as_ptr().cast(),
        initialize: None,
        finalize: None,
        reserved0: std::ptr::null_mut(),
        reserved1: std::ptr::null_mut(),
    };
    // SAFETY: a manager and stores created here, the klass outliving them.
    unsafe {
        let mngr = xmlSecKeysMngrCreate();
        let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
        let owned = xmlSecKeysMngrGetKeysStore(mngr);
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, owned), 0);
        assert_eq!(xmlSecKeysMngrGetKeysStore(mngr), store);
        let data = xmlSecKeyDataStoreCreate(&raw const data_klass);
        assert_eq!(xmlSecKeysMngrAdoptDataStore(mngr, data), 0);
        let held = xmlSecKeysMngrGetDataStore(mngr, (&raw const data_klass).cast());
        assert_eq!(xmlSecKeysMngrAdoptDataStore(mngr, held), 0);
        assert_eq!(
            xmlSecKeysMngrGetDataStore(mngr, (&raw const data_klass).cast()),
            data
        );
        xmlSecKeysMngrDestroy(mngr);
    }
}

#[test]
fn a_key_store_klass_too_small_for_its_object_is_refused() {
    // A store klass whose object cannot hold the store header, or which has
    // no name, is refused before anything is allocated or written.
    use crate::ffi::keysmngr::{XmlSecKeyStore, XmlSecKeyStoreKlass, xmlSecKeyStoreCreate};
    let klass = |obj_size: usize, name: *const u8| XmlSecKeyStoreKlass {
        klass_size: size_of::<XmlSecKeyStoreKlass>(),
        obj_size,
        name,
        initialize: None,
        finalize: None,
        find_key: None,
        find_key_from_x509_data: None,
        reserved0: std::ptr::null_mut(),
    };
    let short = klass(size_of::<XmlSecKeyStore>() - 1, c"short".as_ptr().cast());
    let unnamed = klass(size_of::<XmlSecKeyStore>(), std::ptr::null());
    // SAFETY: klasses that outlive the calls; nothing is created.
    unsafe {
        assert!(xmlSecKeyStoreCreate(&raw const short).is_null());
        assert!(xmlSecKeyStoreCreate(&raw const unnamed).is_null());
    }
}
