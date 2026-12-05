//! Key-data klass registry and binary values without a C caller; custom
//! klasses and stores are compared with libxmlsec1 by the differential C
//! program.

use std::ffi::CStr;

use super::{
    XmlSecKeyDataKlass, xmlSecKeyDataIdListFindByName, xmlSecKeyDataIdsGet,
    xmlSecKeyDataIdsGetEnabled, xmlSecKeyDataIdsInit, xmlSecKeyDataIdsShutdown,
};
use crate::ffi::list::{xmlSecPtrListGetItem, xmlSecPtrListGetSize};

/// The names of the klasses in a registry list.
///
/// # Safety
/// `list` is an initialized key-data klass list.
unsafe fn names(list: *mut crate::ffi::list::XmlSecPtrList) -> Vec<String> {
    // SAFETY: by the caller's contract; klass names are static strings.
    unsafe {
        (0..xmlSecPtrListGetSize(list))
            .map(|pos| {
                let klass = xmlSecPtrListGetItem(list, pos).cast::<XmlSecKeyDataKlass>();
                CStr::from_ptr((*klass).name.cast())
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }
}

/// `AgreementMethod` is read only as a `KeyInfo` child: it has no
/// `RetrievalMethod` Type URI and is not usable through one, as libxmlsec1
/// declares it, while `EncryptedKey` keeps both.
#[test]
fn an_agreement_method_is_not_reachable_through_a_retrieval_method() {
    // SAFETY: the getters return static klasses.
    unsafe {
        let agreement = &*super::xmlSecKeyDataAgreementMethodGetKlass();
        assert!(agreement.href.is_null());
        assert_eq!(agreement.usage, super::USAGE_KEY_INFO_NODE);
        let encrypted = &*super::xmlSecKeyDataEncryptedKeyGetKlass();
        assert!(!encrypted.href.is_null());
        assert_ne!(encrypted.usage & super::USAGE_RETRIEVAL_METHOD_NODE_XML, 0);
    }
}

/// The registry holds libxmlsec1's `KeyInfo` child klasses in its order;
/// `KeyValue` is registered but not enabled, so lookups in the enabled list
/// miss it.
#[test]
fn registry_enables_all_defaults_but_key_value() {
    // SAFETY: this test owns the registries for its process.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(
            names(xmlSecKeyDataIdsGet()),
            [
                "key-name",
                "retrieval-method",
                "key-info-reference",
                "enc-key",
                "agreement-method",
                "derived-key",
                "key-value",
            ]
        );
        assert_eq!(names(xmlSecKeyDataIdsGetEnabled()).len(), 6);
        let any = 0xFFFFF;
        assert!(
            !xmlSecKeyDataIdListFindByName(
                xmlSecKeyDataIdsGet(),
                c"key-value".as_ptr().cast(),
                any
            )
            .is_null()
        );
        assert!(
            xmlSecKeyDataIdListFindByName(
                xmlSecKeyDataIdsGetEnabled(),
                c"key-value".as_ptr().cast(),
                any
            )
            .is_null()
        );
        xmlSecKeyDataIdsShutdown();
        assert_eq!(xmlSecPtrListGetSize(xmlSecKeyDataIdsGet()), 0);
    }
}
