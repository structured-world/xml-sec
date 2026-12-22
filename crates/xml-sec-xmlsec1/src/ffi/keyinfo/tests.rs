//! `KeyInfo` processing honours the context's flags and enabled list where
//! they decide what is read or written.

use xml_sec::policy::KeySourceKind;
use xml_sec::xmldsig::UriTypeSet;
use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc, xsReadMemory};

use super::{MODE_WRITE, xmlSecKeyInfoCtxCreate, xmlSecKeyInfoCtxDestroy, xmlSecKeyInfoNodeRead};
use crate::ffi::errors;
use crate::ffi::keys::{
    TYPE_SYMMETRIC, xmlSecKeyCreate, xmlSecKeyDestroy, xmlSecKeyGetName, xmlSecKeyGetValue,
    xmlSecKeySetName, xmlSecKeySetValue,
};
use crate::ffi::keysdata::{
    xmlSecKeyDataBinaryValueSetBuffer, xmlSecKeyDataCreate, xmlSecKeyDataIdsInit,
    xmlSecKeyDataValueGetKlass, xmlSecKeyDataXmlRead, xmlSecKeyDataXmlWrite,
};
use crate::ffi::keysmngr::{
    xmlSecKeyStoreCreate, xmlSecKeysMngrAdoptKeysStore, xmlSecKeysMngrCreate,
    xmlSecKeysMngrDestroy, xmlSecKeysMngrGetKey, xmlSecSimpleKeysStoreAdoptKey,
    xmlSecSimpleKeysStoreGetKlass,
};
use crate::ffi::list::xmlSecPtrListAdd;
use crate::ffi::policy;
use crate::ffi::tests::own_process;
use crate::ffi::transforms::io::{xmlSecIOInit, xmlSecIORegisterCallbacks, xmlSecIOShutdown};
use crate::ffi::tree::{XmlDoc, nodes};
use crate::ffi::{asymkeys, symkeys};

/// `XMLSEC_KEYINFO_FLAGS_KEYNAME_STOP_ON_UNKNOWN`, deprecated and read by
/// nothing.
const KEYNAME_STOP_ON_UNKNOWN: u32 = 0x0000_0004;

/// `XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH`.
const LAX_KEY_SEARCH: u32 = 0x0000_8000;

fn parse(xml: &str) -> *mut XmlDoc {
    // SAFETY: the bytes and their length.
    let doc = unsafe {
        xsReadMemory(
            xml.as_ptr().cast(),
            i32::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    assert!(!doc.is_null(), "the document parses");
    doc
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

/// Reads the `KeyInfo` element of `xml` with `ctx` and returns the result
/// and the reasons reported meanwhile.
///
/// # Safety
/// `ctx` is a reading context.
unsafe fn read_reported(
    xml: &str,
    ctx: *mut super::XmlSecKeyInfoCtx,
) -> (std::ffi::c_int, Vec<std::ffi::c_int>) {
    let doc = parse(xml);
    // SAFETY: the callback has the callback's signature; the key and the
    // document are released here.
    unsafe {
        REASONS.lock().expect("reasons").clear();
        errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
        let key = xmlSecKeyCreate();
        let read = xmlSecKeyInfoNodeRead(xsDocGetRootElement(doc), key, ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
        (read, REASONS.lock().expect("reasons").clone())
    }
}

#[test]
fn a_retrieval_method_reaches_only_the_uri_classes_policy_admits_for_keys() {
    own_process();
    // The library admits every URI class for a signature's references but
    // only same-document ones for key retrieval: an external RetrievalMethod
    // is refused for its class before anything is dereferenced.
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let enabled = &raw mut (*ctx).enabled_key_data;
        let retrieval = crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass();
        assert_eq!(xmlSecPtrListAdd(enabled, retrieval.cast_mut().cast()), 0);
        assert_eq!(
            xmlSecPtrListAdd(enabled, asymkeys::rsa().cast_mut().cast()),
            0
        );
        let (read, reasons) = read_reported(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><RetrievalMethod \
             URI=\"http://example.com/key\" \
             Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/></KeyInfo>",
            ctx,
        );
        assert_eq!(read, -1);
        assert_eq!(reasons.first(), Some(&errors::R_INVALID_URI_TYPE));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn an_encryption_reaches_only_the_uri_classes_its_policy_admits_for_keys() {
    // The KeyInfo of an encryption's key is read under the encryption
    // policy's URI classes, as any other operation's: an external
    // RetrievalMethod is refused for its class unless that policy admits it.
    own_process();
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><RetrievalMethod \
               URI=\"http://example.com/key\" \
               Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/></KeyInfo>";
    for (external, refused) in [(false, true), (true, false)] {
        xml_sec_libxml2::policy::republish_encryption(
            |encryption| {
                encryption.uris.retrieval_methods = if external {
                    UriTypeSet::ALL
                } else {
                    UriTypeSet::SAME_DOCUMENT
                };
            },
            |_| {},
        )
        .expect("the library policy compiles");
        // SAFETY: a context created and destroyed here.
        unsafe {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*ctx).operation = crate::ffi::transforms::OPERATION_ENCRYPT;
            // The context's own setting opens every class; the policy decides.
            (*ctx).retrieval_method_ctx.enabled_uris = 0xFFFF;
            let enabled = &raw mut (*ctx).enabled_key_data;
            let retrieval = crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass();
            assert_eq!(xmlSecPtrListAdd(enabled, retrieval.cast_mut().cast()), 0);
            assert_eq!(
                xmlSecPtrListAdd(enabled, asymkeys::rsa().cast_mut().cast()),
                0
            );
            let (_, reasons) = read_reported(xml, ctx);
            assert_eq!(
                reasons.first() == Some(&errors::R_INVALID_URI_TYPE),
                refused,
                "external admitted: {external}: {reasons:?}"
            );
            xmlSecKeyInfoCtxDestroy(ctx);
        }
    }
}

#[test]
fn an_empty_reference_uri_reaches_the_core() {
    own_process();
    // `URI=""` is a URI reference to the whole document (RFC 3986 section
    // 4.4), which the core reads; only an absent URI is refused before any
    // dereference, so the empty one is never reported as a missing attribute.
    // The absent one shows that each element reaches its own reader.
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let enabled = &raw mut (*ctx).enabled_key_data;
        for klass in [
            crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
            crate::ffi::keysdata::xmlSecKeyDataKeyInfoReferenceGetKlass(),
        ] {
            assert_eq!(xmlSecPtrListAdd(enabled, klass.cast_mut().cast()), 0);
        }
        for name in ["RetrievalMethod", "dsig11:KeyInfoReference"] {
            let reasons = |attributes: &str| {
                read_reported(
                    &format!(
                        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
                         xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
                         <{name}{attributes}/></KeyInfo>"
                    ),
                    ctx,
                )
                .1
            };
            let absent = reasons("");
            assert!(
                absent.contains(&errors::R_INVALID_NODE_ATTRIBUTE),
                "{name} without URI: {absent:?}"
            );
            let empty = reasons(" URI=\"\"");
            assert!(
                !empty.contains(&errors::R_INVALID_NODE_ATTRIBUTE),
                "{name} URI=\"\": {empty:?}"
            );
        }
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn key_info_reference_depth_is_bounded_by_policy_whatever_the_context_says() {
    own_process();
    // A KeyInfo referring to itself recurses until a bound stops it: the
    // policy's depth limit, not the far higher level the caller set.
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).max_key_info_reference_level = 1000;
        let (read, reasons) = read_reported(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" xml:id=\"self\">\
             <dsig11:KeyInfoReference URI=\"#self\"/></KeyInfo>",
            ctx,
        );
        assert_eq!(read, -1);
        assert_eq!(reasons.first(), Some(&errors::R_INVALID_SIZE));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn an_xml_result_is_recognized_whatever_its_byte_order_mark_or_encoding() {
    // The same XML element is XML with a UTF-8 byte order mark, or in UTF-16
    // of either byte order with its mark; UTF-16 without the mark is not an
    // XML document (XML 1.0 section 4.3.3), and DER data is not either.
    let element = "<X509Data xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>";
    let utf16 = |big: bool, mark: bool| -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut push = |unit: u16| {
            let pair = if big {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            };
            bytes.extend_from_slice(&pair);
        };
        if mark {
            push(0xFEFF);
        }
        element.encode_utf16().for_each(&mut push);
        bytes
    };
    let mut marked = vec![0xEF, 0xBB, 0xBF];
    marked.extend_from_slice(element.as_bytes());
    let here = crate::ffi::errors::here!("test");
    let pinned = crate::ffi::policy::Pinned::current(here).expect("the library policy");
    for (bytes, xml) in [
        (element.as_bytes().to_vec(), true),
        (marked, true),
        (utf16(true, true), true),
        (utf16(false, true), true),
        (utf16(true, false), false),
        (utf16(false, false), false),
        (vec![0x30, 0x82, 0x01, 0x0A], false),
    ] {
        let found = super::references::is_xml_element(
            &bytes,
            here,
            std::ptr::null(),
            (&pinned, crate::ffi::policy::Side::Verify),
            None,
        );
        assert_eq!(found, Ok(xml), "{bytes:02x?}");
    }
}

#[test]
fn the_xml_check_of_a_binary_retrieval_parses_within_the_reads_allowance() {
    // Whether a binary-typed RetrievalMethod's result is XML is decided by a
    // parse under the read's policy and its parse-work allowance: an
    // allowance too small for the result refuses the read as a limit,
    // rather than taking the bytes as binary data.
    own_process();
    crate::ffi::policy::republish(
        |verification| verification.resources.max_xml_parse_work_bytes = 8,
        |_| {},
    )
    .expect("the library policy compiles");
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
               <RetrievalMethod URI=\"#c\" \
               Type=\"http://www.w3.org/2000/09/xmldsig#rawX509Certificate\"/>\
               <X509Data Id=\"c\"><X509Certificate>AAAA</X509Certificate></X509Data>\
               </KeyInfo>";
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let enabled = &raw mut (*ctx).enabled_key_data;
        for klass in [
            crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
            crate::ffi::x509::data::raw_x509_cert(),
        ] {
            assert_eq!(xmlSecPtrListAdd(enabled, klass.cast_mut().cast()), 0);
        }
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!(read, -1);
        assert_eq!(
            reasons.first(),
            Some(&errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_binary_retrieval_type_refuses_an_xml_element() {
    // A RetrievalMethod whose Type is read only in binary form, here a raw
    // certificate, that dereferences to an XML element is a type mismatch
    // by default, as libxmlsec1 reports it; with the check off the binary
    // reader refuses the octets instead.
    own_process();
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
               <RetrievalMethod URI=\"#c\" \
               Type=\"http://www.w3.org/2000/09/xmldsig#rawX509Certificate\"/>\
               <X509Data Id=\"c\"><X509Certificate>AAAA</X509Certificate></X509Data>\
               </KeyInfo>";
    // SAFETY: contexts created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        for (flags, refused_as) in [
            (
                super::FLAGS_DEFAULT,
                Some(errors::R_RETRIEVAL_TYPE_MISMATCH),
            ),
            (0, None),
        ] {
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*ctx).flags = flags;
            let enabled = &raw mut (*ctx).enabled_key_data;
            for klass in [
                crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
                crate::ffi::x509::data::raw_x509_cert(),
            ] {
                assert_eq!(xmlSecPtrListAdd(enabled, klass.cast_mut().cast()), 0);
            }
            let (read, reasons) = read_reported(xml, ctx);
            assert_eq!(read, -1, "flags {flags:#x}: {reasons:?}");
            assert_eq!(
                reasons.contains(&errors::R_RETRIEVAL_TYPE_MISMATCH),
                refused_as.is_some(),
                "flags {flags:#x}: {reasons:?}"
            );
            xmlSecKeyInfoCtxDestroy(ctx);
        }
    }
}

#[test]
fn retrieval_method_depth_is_bounded_by_policy_whatever_the_context_says() {
    // A RetrievalMethod nested in a retrieved document is a key reference as
    // a KeyInfoReference is: the policy's depth bounds it, not the far higher
    // level the caller set, and the refusal comes before any dereference.
    own_process();
    policy::republish(
        |verification| verification.resources.max_key_info_reference_depth = 1,
        |_| {},
    )
    .expect("the library policy compiles");
    let doc = parse(
        "<RetrievalMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"#absent\" \
         Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/>",
    );
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).max_retrieval_method_level = 1000;
        // One level is already taken, as inside a retrieved document.
        (*ctx).cur_retrieval_method_level = 1;
        REASONS.lock().expect("reasons").clear();
        errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
        let key = xmlSecKeyCreate();
        let read = xmlSecKeyDataXmlRead(
            crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        let reasons = REASONS.lock().expect("reasons").clone();
        assert_eq!(read, -1);
        assert_eq!(
            reasons.first(),
            Some(&errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        (*ctx).cur_retrieval_method_level = 0;
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn key_reference_depth_counts_both_kinds_of_reference() {
    // The policy bounds the nesting of key references of either kind
    // together: inside a KeyInfoReference, a RetrievalMethod is the second
    // level, and the other way round, so a depth of one refuses both before
    // any dereference.
    own_process();
    policy::republish(
        |verification| verification.resources.max_key_info_reference_depth = 1,
        |_| {},
    )
    .expect("the library policy compiles");
    let cases = [
        (
            "<RetrievalMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"#absent\" \
             Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/>",
            crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
            (0, 1),
        ),
        (
            "<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#absent\"/>",
            crate::ffi::keysdata::xmlSecKeyDataKeyInfoReferenceGetKlass(),
            (1, 0),
        ),
    ];
    for (xml, klass, (retrievals, references)) in cases {
        let doc = parse(xml);
        // SAFETY: objects created and destroyed here.
        unsafe {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            // The level of the other kind is taken, as inside its document.
            (*ctx).cur_retrieval_method_level = retrievals;
            (*ctx).cur_key_info_reference_level = references;
            REASONS.lock().expect("reasons").clear();
            errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
            let key = xmlSecKeyCreate();
            let read = xmlSecKeyDataXmlRead(
                klass,
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            let reasons = REASONS.lock().expect("reasons").clone();
            assert_eq!(read, -1);
            assert_eq!(reasons.first(), Some(&errors::R_INVALID_SIZE), "{xml}");
            (*ctx).cur_retrieval_method_level = 0;
            (*ctx).cur_key_info_reference_level = 0;
            xmlSecKeyDestroy(key);
            xmlSecKeyInfoCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
    }
}

#[test]
fn encrypted_key_nesting_counts_as_key_reference_depth() {
    // An EncryptedKey in a KeyInfo nests key material as a key reference
    // does (XML Encryption 1.1 section 3.5.1): the policy's depth bounds the
    // levels of all three kinds together, whatever higher EncryptedKey level
    // the caller set, and refuses before anything is decrypted or read. On a
    // decryption that depth is the decryption policy's for every kind, so a
    // more generous verification depth admits none of them.
    own_process();
    policy::republish(
        |verification| verification.resources.max_key_info_reference_depth = 3,
        |_| {},
    )
    .expect("the library policy compiles");
    xml_sec_libxml2::policy::republish_encryption(
        |_| {},
        |decryption| decryption.resources.max_key_info_reference_depth = 1,
    )
    .expect("the library policy compiles");
    let encrypted_key = "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">\
                         <CipherData><CipherValue>AAAA</CipherValue></CipherData>\
                         </EncryptedKey>";
    let retrieval = "<RetrievalMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
                     URI=\"#absent\" Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/>";
    let reference =
        "<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#absent\"/>";
    // SAFETY: a registry initialized for the klass accessors.
    let (encrypted_klass, retrieval_klass, reference_klass) = unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        (
            crate::ffi::keysdata::xmlSecKeyDataEncryptedKeyGetKlass(),
            crate::ffi::keysdata::xmlSecKeyDataRetrievalMethodGetKlass(),
            crate::ffi::keysdata::xmlSecKeyDataKeyInfoReferenceGetKlass(),
        )
    };
    let cases = [
        (encrypted_key, encrypted_klass, (1, 0, 0)),
        (encrypted_key, encrypted_klass, (0, 1, 0)),
        (encrypted_key, encrypted_klass, (0, 0, 1)),
        (retrieval, retrieval_klass, (1, 0, 0)),
        (reference, reference_klass, (1, 0, 0)),
    ];
    for (xml, klass, (encrypted_keys, retrievals, references)) in cases {
        let doc = parse(xml);
        // SAFETY: objects created and destroyed here.
        unsafe {
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*ctx).operation = crate::ffi::transforms::OPERATION_DECRYPT;
            (*ctx).max_encrypted_key_level = 1000;
            (*ctx).max_retrieval_method_level = 1000;
            (*ctx).cur_encrypted_key_level = encrypted_keys;
            (*ctx).cur_retrieval_method_level = retrievals;
            (*ctx).cur_key_info_reference_level = references;
            REASONS.lock().expect("reasons").clear();
            errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
            let key = xmlSecKeyCreate();
            let read = xmlSecKeyDataXmlRead(
                klass,
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            let reasons = REASONS.lock().expect("reasons").clone();
            let levels = (encrypted_keys, retrievals, references);
            assert_eq!(read, -1, "{levels:?}");
            assert_eq!(
                reasons.first(),
                Some(&errors::R_INVALID_SIZE),
                "{levels:?} {reasons:?}"
            );
            (*ctx).cur_encrypted_key_level = 0;
            (*ctx).cur_retrieval_method_level = 0;
            (*ctx).cur_key_info_reference_level = 0;
            xmlSecKeyDestroy(key);
            xmlSecKeyInfoCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
    }
}

#[test]
fn a_read_reaches_at_most_the_contexts_key_info_children() {
    // Every child the read reaches counts, known or not, against the
    // context's maxKeyInfoChildren (10 initially); zero lifts the limit, and
    // the limit is a user preference a copy carries.
    own_process();
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
               <a xmlns=\"urn:test\"/><b xmlns=\"urn:test\"/><c xmlns=\"urn:test\"/>\
               </KeyInfo>";
    // SAFETY: contexts created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        // libxmlsec1 skips an unknown child silently under the lax schema and
        // reports it only when told to stop on it; the RetrievalMethod type
        // check is on by default.
        assert_eq!((*ctx).flags, super::FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF);
        assert_eq!((*ctx).max_key_info_children, 10);
        assert_eq!(read_reported(xml, ctx), (0, vec![]));
        (*ctx).max_key_info_children = 2;
        assert_eq!(
            read_reported(xml, ctx),
            (-1, vec![errors::R_MAX_KEYINFO_CHILDREN])
        );
        let copy = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(super::xmlSecKeyInfoCtxCopyUserPref(copy, ctx), 0);
        assert_eq!((*copy).max_key_info_children, 2);
        (*ctx).max_key_info_children = 0;
        assert_eq!(read_reported(xml, ctx), (0, vec![]));
        (*ctx).flags |= super::FLAGS_STOP_ON_UNKNOWN_CHILD;
        assert_eq!(
            read_reported(xml, ctx),
            (-1, vec![errors::R_UNEXPECTED_NODE])
        );
        xmlSecKeyInfoCtxDestroy(copy);
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn the_contexts_key_info_children_only_narrow_the_policy_limit() {
    // A deployment that narrows max_key_info_children binds every C read:
    // neither the context's initial 10 nor a zero (no limit of its own)
    // reaches past the compiled policy, while a smaller context value still
    // narrows it.
    own_process();
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
               <a xmlns=\"urn:test\"/><b xmlns=\"urn:test\"/><c xmlns=\"urn:test\"/>\
               </KeyInfo>";
    xml_sec_libxml2::policy::republish(
        |verification| verification.resources.max_key_info_children = 2,
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: contexts created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        // The unknown children are skipped silently; only the limit reports.
        let over = errors::R_MAX_KEYINFO_CHILDREN;
        assert_eq!(read_reported(xml, ctx), (-1, vec![over]));
        (*ctx).max_key_info_children = 0;
        assert_eq!(read_reported(xml, ctx), (-1, vec![over]));
        (*ctx).max_key_info_children = 1;
        assert_eq!(read_reported(xml, ctx), (-1, vec![over]));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

/// The status of reading [`X509_DATA_OF_THREE`] with `ctx` and the first
/// reason it reports, if any.
///
/// # Safety
/// `ctx` is a reading context that enables `X509Data`.
unsafe fn read_x509_children(
    ctx: *mut super::XmlSecKeyInfoCtx,
) -> (std::ffi::c_int, Option<std::ffi::c_int>) {
    // SAFETY: by the caller's contract.
    let (read, reasons) = unsafe { read_reported(X509_DATA_OF_THREE, ctx) };
    (read, reasons.first().copied())
}

/// [`read_x509_children`] of a read the limit refuses.
const OVER_X509_LIMIT: (std::ffi::c_int, Option<std::ffi::c_int>) =
    (-1, Some(errors::R_MAX_X509DATA_CHILDREN));

/// An `X509Data` of three children no schema of this library knows.
const X509_DATA_OF_THREE: &str = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data>\
    <a xmlns=\"urn:test\"/><b xmlns=\"urn:test\"/><c xmlns=\"urn:test\"/></X509Data></KeyInfo>";

/// A reading context of `mngr` that enables `X509Data`.
///
/// # Safety
/// `mngr` is a keys manager; the caller destroys the context.
unsafe fn x509_context(
    mngr: *mut crate::ffi::keysmngr::XmlSecKeysMngr,
) -> *mut super::XmlSecKeyInfoCtx {
    // SAFETY: by the caller's contract.
    unsafe {
        let ctx = xmlSecKeyInfoCtxCreate(mngr);
        let enabled = &raw mut (*ctx).enabled_key_data;
        let klass = crate::ffi::x509::x509_data();
        assert_eq!(xmlSecPtrListAdd(enabled, klass.cast_mut().cast()), 0);
        ctx
    }
}

#[test]
fn a_read_reaches_at_most_the_contexts_x509_data_children() {
    // Every X509Data child counts, known or not, against the context's
    // maxX509DataChildren (10 initially); a read of exactly the limit passes
    // it, zero lifts it, and a copy of the preferences carries it.
    own_process();
    // SAFETY: a manager and contexts created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(crate::ffi::x509::load::keys_mngr_init(mngr.cast()), 0);
        let ctx = x509_context(mngr);
        assert_eq!((*ctx).max_x509_data_children, 10);
        assert_eq!(read_x509_children(ctx), (0, None));
        (*ctx).max_x509_data_children = 3;
        assert_eq!(read_x509_children(ctx), (0, None), "the limit itself");
        (*ctx).max_x509_data_children = 2;
        assert_eq!(read_x509_children(ctx), OVER_X509_LIMIT);
        let copy = xmlSecKeyInfoCtxCreate(mngr);
        assert_eq!(super::xmlSecKeyInfoCtxCopyUserPref(copy, ctx), 0);
        assert_eq!((*copy).max_x509_data_children, 2);
        (*ctx).max_x509_data_children = 0;
        assert_eq!(read_x509_children(ctx), (0, None));
        xmlSecKeyInfoCtxDestroy(copy);
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
    }
}

#[test]
fn the_contexts_x509_data_children_only_narrow_the_policy_limit() {
    // A deployment that narrows max_x509_data_children binds every C read:
    // neither the context's initial 10 nor a zero reaches past the compiled
    // policy, while a smaller context value still narrows it.
    own_process();
    // SAFETY: a manager and a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(crate::ffi::x509::load::keys_mngr_init(mngr.cast()), 0);
        let ctx = x509_context(mngr);
        for (policy_limit, own, refused) in [
            (2, 10, true),
            (2, 0, true),
            (3, 0, false),
            (3, 10, false),
            (3, 2, true),
        ] {
            policy::republish(
                |verification| verification.resources.max_x509_data_children = policy_limit,
                |_| {},
            )
            .expect("the library policy compiles");
            (*ctx).max_x509_data_children = own;
            assert_eq!(
                read_x509_children(ctx),
                if refused { OVER_X509_LIMIT } else { (0, None) },
                "policy {policy_limit}, context {own}"
            );
        }
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
    }
}

#[test]
fn an_encrypted_key_after_the_key_has_its_value_is_skipped() {
    // An earlier EncryptedKey in the same KeyInfo already gave the key its
    // value: libxmlsec1 skips a later one without reading or reporting it,
    // and the value stays the first one.
    own_process();
    let doc = parse(
        "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">\
         <CipherData><CipherValue>AAAA</CipherValue></CipherData>\
         </EncryptedKey>",
    );
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).operation = crate::ffi::transforms::OPERATION_DECRYPT;
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::aes());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, [7_u8; 16].as_ptr(), 16),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        REASONS.lock().expect("reasons").clear();
        errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
        let read = xmlSecKeyDataXmlRead(
            crate::ffi::keysdata::xmlSecKeyDataEncryptedKeyGetKlass(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        let reasons = REASONS.lock().expect("reasons").clone();
        assert_eq!(read, 0);
        assert!(reasons.is_empty(), "{reasons:?}");
        assert_eq!((*key).value, data, "the first value is kept");
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn an_unknown_key_name_names_the_key_and_a_second_name_is_refused() {
    // A name the keys manager does not know still names the key, whatever
    // the deprecated XMLSEC_KEYINFO_FLAGS_KEYNAME_STOP_ON_UNKNOWN says; a
    // key already named otherwise is a mismatch.
    let alice = parse(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>alice</KeyName></KeyInfo>",
    );
    let bob = parse(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>bob</KeyName></KeyInfo>",
    );
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let mngr = xmlSecKeysMngrCreate();
        let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
        let ctx = xmlSecKeyInfoCtxCreate(mngr);
        (*ctx).flags = KEYNAME_STOP_ON_UNKNOWN;
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyInfoNodeRead(xsDocGetRootElement(alice), key, ctx),
            0
        );
        assert_eq!(
            std::ffi::CStr::from_ptr((*key).name.cast()),
            c"alice",
            "the unknown name names the key"
        );
        assert_eq!(
            xmlSecKeyInfoNodeRead(xsDocGetRootElement(alice), key, ctx),
            0
        );
        assert_eq!(
            xmlSecKeyInfoNodeRead(xsDocGetRootElement(bob), key, ctx),
            -1
        );
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(alice);
        xsFreeDoc(bob);
    }
}

#[test]
fn a_binary_value_is_written_only_by_its_own_klass() {
    // An HMAC secret handed to the AES writer would be written as an AES
    // key; both writers refuse a value of another klass.
    let doc = parse("<AESKeyValue xmlns=\"http://www.aleksey.com/xmlsec/2002\"/>");
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_WRITE;
        (*ctx).key_req.key_type = TYPE_SYMMETRIC;
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        let written = xmlSecKeyDataXmlWrite(
            symkeys::aes(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        assert_eq!(written, -1, "the XML writer refuses another klass");
        let mut buf = std::ptr::null_mut();
        let mut size = 0usize;
        let written = crate::ffi::keysdata::xmlSecKeyDataBinWrite(
            symkeys::aes(),
            key.cast(),
            &raw mut buf,
            &raw mut size,
            ctx.cast(),
        );
        assert_eq!(written, -1, "the binary writer refuses another klass");
        assert!(buf.is_null(), "nothing is handed out");
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_symmetric_value_past_the_resource_limit_is_refused_before_decoding() {
    // A document-supplied secret is external material: one decoding to more
    // octets than the policy's per-resource limit is refused, as a
    // DEREncodedKeyValue is, and a key of exactly the limit is read.
    own_process();
    let secret = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="; // 32 octets
    let read = |limit: usize| {
        policy::republish(
            |verification| verification.resources.max_external_resource_bytes = limit,
            |_| {},
        )
        .expect("the library policy compiles");
        let doc = parse(&format!(
            "<HMACKeyValue xmlns=\"http://www.aleksey.com/xmlsec/2002\">{secret}</HMACKeyValue>"
        ));
        // SAFETY: objects created and destroyed here.
        unsafe {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            let key = xmlSecKeyCreate();
            let read = xmlSecKeyDataXmlRead(
                symkeys::hmac(),
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            let installed = !xmlSecKeyGetValue(key).is_null();
            xmlSecKeyDestroy(key);
            xmlSecKeyInfoCtxDestroy(ctx);
            xsFreeDoc(doc);
            (read, installed)
        }
    };
    assert_eq!(read(16), (-1, false), "16 octets admit no 32-octet secret");
    assert_eq!(read(32), (0, true), "a secret of exactly the limit is read");
}

#[test]
fn binary_key_bytes_past_the_resource_limit_are_refused() {
    // Raw key bytes handed to a binary reader are external material as the
    // XML form of the same key is: past the per-resource limit they are
    // refused before they are copied, and read at exactly the limit.
    own_process();
    let secret = [0x41_u8; 32];
    let read = |limit: usize| {
        policy::republish(
            |verification| verification.resources.max_external_resource_bytes = limit,
            |_| {},
        )
        .expect("the library policy compiles");
        // SAFETY: objects created and destroyed here.
        unsafe {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            let key = xmlSecKeyCreate();
            let read = crate::ffi::keysdata::xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                ctx.cast(),
            );
            let installed = !xmlSecKeyGetValue(key).is_null();
            xmlSecKeyDestroy(key);
            xmlSecKeyInfoCtxDestroy(ctx);
            (read, installed)
        }
    };
    assert_eq!(read(16), (-1, false), "16 octets admit no 32-octet key");
    assert_eq!(read(32), (0, true), "a key of exactly the limit is read");
}

#[test]
fn an_rsa_key_value_past_the_resource_limit_is_refused() {
    // The components of an RSAKeyValue are external material too: a modulus
    // and exponent decoding past the per-resource limit are refused, as a
    // DEREncodedKeyValue is, and are read under a limit they fit.
    own_process();
    let modulus = "AQID".repeat(8); // 24 octets
    let read = |limit: usize| {
        policy::republish(
            |verification| verification.resources.max_external_resource_bytes = limit,
            |_| {},
        )
        .expect("the library policy compiles");
        let doc = parse(&format!(
            "<RSAKeyValue xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <Modulus>{modulus}</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"
        ));
        // SAFETY: objects created and destroyed here.
        unsafe {
            assert_eq!(xmlSecKeyDataIdsInit(), 0);
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            let key = xmlSecKeyCreate();
            let read = xmlSecKeyDataXmlRead(
                asymkeys::rsa(),
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            let installed = !xmlSecKeyGetValue(key).is_null();
            xmlSecKeyDestroy(key);
            xmlSecKeyInfoCtxDestroy(ctx);
            xsFreeDoc(doc);
            (read, installed)
        }
    };
    assert_eq!(read(16), (-1, false), "16 octets admit no 24-octet modulus");
    assert_eq!(read(27), (0, true), "modulus and exponent fit 27 octets");
}

#[test]
fn a_copy_onto_itself_changes_nothing() {
    // A context or a list copied onto itself already is the copy: the call
    // succeeds and leaves it as it was, without appending its own items.
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let enabled = &raw mut (*ctx).enabled_key_data;
        assert_eq!(
            xmlSecPtrListAdd(enabled, asymkeys::rsa().cast_mut().cast()),
            0
        );
        assert_eq!(super::xmlSecKeyInfoCtxCopyUserPref(ctx, ctx), 0);
        let transforms = &raw mut (*ctx).retrieval_method_ctx;
        assert_eq!(
            crate::ffi::transforms::ctx::xmlSecTransformCtxCopyUserPref(transforms, transforms),
            0
        );
        assert_eq!(crate::ffi::list::xmlSecPtrListCopy(enabled, enabled), 0);
        assert_eq!(crate::ffi::list::xmlSecPtrListGetSize(enabled), 1);
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn key_store_searches_of_one_read_share_the_candidate_budget() {
    // Every store entry a KeyName search inspects is a key candidate of the
    // read: once an unknown name has used the policy's allowance, a later
    // name of the same read fails it instead of searching the store again.
    own_process();
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        policy::republish(
            |verification| verification.resources.max_key_candidates = 3,
            |_| {},
        )
        .expect("the library policy compiles");
        let mngr = xmlSecKeysMngrCreate();
        let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
        for name in [c"k1", c"k2", c"k3"] {
            let key = xmlSecKeyCreate();
            let data = xmlSecKeyDataCreate(symkeys::hmac());
            assert_eq!(
                xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
                0
            );
            assert_eq!(xmlSecKeySetValue(key, data), 0);
            assert_eq!(xmlSecKeySetName(key, name.as_ptr().cast()), 0);
            assert_eq!(xmlSecSimpleKeysStoreAdoptKey(store, key), 0);
        }
        let ctx = xmlSecKeyInfoCtxCreate(mngr);
        let (read, reasons) = read_reported(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <KeyName>k3</KeyName></KeyInfo>",
            ctx,
        );
        assert_eq!(read, 0, "a name within the allowance is found");
        assert_eq!(reasons, [] as [i32; 0]);
        let (read, reasons) = read_reported(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <KeyName>unknown</KeyName><KeyName>k3</KeyName></KeyInfo>",
            ctx,
        );
        assert_eq!(read, -1, "the second search finds the allowance spent");
        assert_eq!(reasons.first(), Some(&errors::R_INVALID_SIZE));
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
    }
}

#[test]
fn a_lax_key_search_spends_the_candidates_of_its_lookup() {
    // `xmlSecKeysMngrGetKey` is one operation: an unknown name that used the
    // whole allowance leaves nothing for the lax search that follows, which
    // would otherwise start a fresh tally and return a fourth candidate.
    own_process();
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        policy::republish(
            |verification| verification.resources.max_key_candidates = 3,
            |_| {},
        )
        .expect("the library policy compiles");
        let mngr = xmlSecKeysMngrCreate();
        let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
        for name in [c"k1", c"k2", c"k3"] {
            let key = xmlSecKeyCreate();
            let data = xmlSecKeyDataCreate(symkeys::hmac());
            assert_eq!(
                xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
                0
            );
            assert_eq!(xmlSecKeySetValue(key, data), 0);
            assert_eq!(xmlSecKeySetName(key, name.as_ptr().cast()), 0);
            assert_eq!(xmlSecSimpleKeysStoreAdoptKey(store, key), 0);
        }
        let ctx = xmlSecKeyInfoCtxCreate(mngr);
        (*ctx).flags = LAX_KEY_SEARCH;
        let doc = parse(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
             <KeyName>unknown</KeyName></KeyInfo>",
        );
        let key = xmlSecKeysMngrGetKey(xsDocGetRootElement(doc), ctx);
        assert!(key.is_null(), "the lax search finds the allowance spent");
        xsFreeDoc(doc);
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
    }
}

#[test]
fn a_der_encoded_key_value_does_not_replace_a_key_already_found() {
    // A key resolved earlier (a manager entry, say) keeps its material: the
    // first value of a KeyInfo wins, so a later DEREncodedKeyValue is
    // skipped, as the other value readers skip it.
    const PEM: &str = include_str!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    let body: String = PEM
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let doc = parse(&format!(
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{body}</DEREncodedKeyValue>"
    ));
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        let read = xmlSecKeyDataXmlRead(
            asymkeys::der_encoded_key_value(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        assert_eq!(read, 0);
        assert_eq!(xmlSecKeyGetValue(key), data, "the found value stays");
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_key_source_the_policy_denies_is_refused() {
    // The verification policy's key sources decide what a document may use,
    // whatever klasses the context enables: a denied KeyName fails the read.
    own_process();
    let xml =
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>alice</KeyName></KeyInfo>";
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(
            read_reported(xml, ctx).0,
            0,
            "KeyName is permitted by default"
        );
        policy::republish(
            |verification| verification.key_sources.remove(KeySourceKind::KeyName),
            |_| {},
        )
        .expect("the library policy compiles");
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!(read, -1);
        assert_eq!(reasons.first(), Some(&errors::R_KEYDATA_DISABLED));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_key_source_the_policy_skips_is_read_as_absent() {
    // A policy that skips what it does not permit passes over a denied
    // source: the read succeeds without it, as libxmlsec1 passes over key
    // data it does not enable, instead of failing as a refusing policy does.
    own_process();
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><RetrievalMethod/><KeyName>alice</KeyName></KeyInfo>";
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        policy::republish(
            |verification| {
                verification
                    .key_sources
                    .remove(KeySourceKind::RetrievalMethod);
                verification.key_sources.set_skip_disabled(true);
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!(read, 0, "{reasons:?}");
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_retrieval_of_skipped_x509_data_is_passed_over_before_it_is_followed() {
    // With X509Data skipped and RetrievalMethod permitted, a RetrievalMethod
    // retrieving X509Data is passed over before its URI is dereferenced, as
    // the core passes it over: a target that does not exist does not fail
    // the read, which a policy permitting X509Data does follow and fail.
    own_process();
    let xml = concat!(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
        "<RetrievalMethod URI=\"#missing\" Type=\"http://www.w3.org/2000/09/xmldsig#X509Data\"/>",
        "<KeyName>alice</KeyName></KeyInfo>"
    );
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        policy::republish(
            |verification| verification.key_sources.set_skip_disabled(true),
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(
            read_reported(xml, ctx).0,
            -1,
            "a permitted X509Data is followed"
        );
        policy::republish(
            |verification| {
                verification.key_sources.remove(KeySourceKind::X509Data);
                verification.key_sources.set_skip_disabled(true);
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!(read, 0, "{reasons:?}");
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_key_value_of_a_skipped_type_is_passed_over_whole() {
    // With RsaKeyValue skipped, the whole KeyValue is passed over, as the
    // core skips it: an extra child after the RSAKeyValue, which a permitted
    // KeyValue refuses, does not fail the read.
    own_process();
    let xml =
        "<KeyValue xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><RSAKeyValue/><Extra/></KeyValue>";
    // SAFETY: a context, key and document created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let read = || {
            let doc = parse(xml);
            let key = xmlSecKeyCreate();
            let read = xmlSecKeyDataXmlRead(
                super::xmlSecKeyDataValueGetKlass(),
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            xmlSecKeyDestroy(key);
            xsFreeDoc(doc);
            read
        };
        assert_eq!(read(), -1, "a permitted KeyValue refuses the extra child");
        policy::republish(
            |verification| {
                verification.key_sources.remove(KeySourceKind::RsaKeyValue);
                verification.key_sources.set_skip_disabled(true);
            },
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(read(), 0);
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

/// What the external resource the reference reads holds.
const REFERENCED: &str =
    "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>alice</KeyName></KeyInfo>";
/// The octets of [`REFERENCED`] not yet read.
static SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

unsafe extern "C" fn matches(_uri: *const std::ffi::c_char) -> std::ffi::c_int {
    1
}

/// Opens the resource and, as another thread could at that moment,
/// republishes a policy under which the resource is too large to read.
unsafe extern "C" fn open_and_republish(_uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    SENT.store(0, std::sync::atomic::Ordering::Relaxed);
    policy::republish(
        |verification| verification.resources.max_external_resource_bytes = 1,
        |_| {},
    )
    .expect("the library policy compiles");
    std::ptr::NonNull::<u8>::dangling().as_ptr().cast()
}

unsafe extern "C" fn read_resource(
    _context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    let sent = SENT.load(std::sync::atomic::Ordering::Relaxed);
    let rest = &REFERENCED.as_bytes()[sent..];
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    SENT.store(sent + count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

unsafe extern "C" fn close(_context: *mut std::ffi::c_void) -> std::ffi::c_int {
    0
}

/// `xmlSecTransformUriTypeAny`.
const URI_TYPE_ANY: std::ffi::c_uint = 0xFFFF;

/// Lets the `KeyInfoReference`s of `ctx` dereference any URI, as a caller
/// of a context whose default admits only same-document ones does; the
/// policy's classes still apply.
///
/// # Safety
/// `ctx` is a context.
unsafe fn admit_external_references(ctx: *mut super::XmlSecKeyInfoCtx) {
    // SAFETY: by the caller's contract.
    unsafe { (*ctx).key_info_reference_ctx.enabled_uris = URI_TYPE_ANY };
}

#[test]
fn a_key_info_read_keeps_the_policy_it_started_under() {
    // A policy republished while a KeyInfo read follows a reference reaches
    // neither the chain the reference runs nor the rest of the read.
    own_process();
    policy::republish(
        |verification| verification.uris.key_info_references = UriTypeSet::ALL,
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: the callback list, the context and the key are used by this
    // test alone and released here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(
                Some(matches),
                Some(open_and_republish),
                Some(read_resource),
                Some(close)
            ),
            0
        );
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        admit_external_references(ctx);
        let doc = parse(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
             <dsig11:KeyInfoReference URI=\"test:key\"/></KeyInfo>",
        );
        let key = xmlSecKeyCreate();
        assert_eq!(xmlSecKeyInfoNodeRead(xsDocGetRootElement(doc), key, ctx), 0);
        let name = xmlSecKeyGetName(key);
        assert!(!name.is_null(), "the referenced KeyName is read");
        assert_eq!(std::ffi::CStr::from_ptr(name.cast()).to_bytes(), b"alice");
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecIOShutdown();
    }
}

/// An empty `KeyInfo`, which finds no key, so a read goes on to the next
/// reference.
const EMPTY: &str = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>";
/// The octets of [`EMPTY`] not yet read from the open resource.
static EMPTY_SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

unsafe extern "C" fn open_empty(_uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    EMPTY_SENT.store(0, std::sync::atomic::Ordering::Relaxed);
    std::ptr::NonNull::<u8>::dangling().as_ptr().cast()
}

unsafe extern "C" fn read_empty(
    _context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    let sent = EMPTY_SENT.load(std::sync::atomic::Ordering::Relaxed);
    let rest = &EMPTY.as_bytes()[sent..];
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    EMPTY_SENT.store(sent + count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

#[test]
fn the_references_of_one_read_share_its_resource_budget() {
    // Each reference fits the per-resource limit, but one read may not take
    // more than the aggregate limit across all of them: the second resource
    // passes it, so the read fails.
    own_process();
    let size = EMPTY.len();
    policy::republish(
        |verification| {
            verification.uris.key_info_references = UriTypeSet::ALL;
            verification.resources.max_external_resource_bytes = size;
            verification.resources.max_external_resource_total_bytes = size + size / 2;
        },
        |_| {},
    )
    .expect("the library policy compiles");
    let two = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
               xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
               <dsig11:KeyInfoReference URI=\"test:a\"/>\
               <dsig11:KeyInfoReference URI=\"test:b\"/></KeyInfo>";
    let one = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
               xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
               <dsig11:KeyInfoReference URI=\"test:a\"/></KeyInfo>";
    // SAFETY: the callback list and the context are used by this test alone
    // and released here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(
                Some(matches),
                Some(open_empty),
                Some(read_empty),
                Some(close)
            ),
            0
        );
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        admit_external_references(ctx);
        assert_eq!(read_reported(one, ctx).0, 0, "one resource fits");
        assert_eq!(read_reported(two, ctx).0, -1, "two pass the aggregate");
        assert_eq!(read_reported(one, ctx).0, 0, "a new read starts afresh");
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecIOShutdown();
    }
}

#[test]
fn the_references_of_one_read_share_its_parse_work_budget() {
    // Every same-document KeyInfoReference reparses its keyless target; each
    // parse fits the parse-work limit, but one read may not parse past it
    // across all of them, however many sibling references it holds.
    own_process();
    policy::republish(
        |verification| verification.resources.max_xml_parse_work_bytes = 1024,
        |_| {},
    )
    .expect("the library policy compiles");
    let read = |references: usize| {
        let xml = format!(
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
             <KeyInfo xml:id=\"t\"/>{}</KeyInfo>",
            "<dsig11:KeyInfoReference URI=\"#t\"/>".repeat(references)
        );
        // SAFETY: a context created and destroyed here.
        unsafe {
            let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            let result = read_reported(&xml, ctx);
            xmlSecKeyInfoCtxDestroy(ctx);
            result
        }
    };
    // SAFETY: the built-in klasses are registered once.
    unsafe { assert_eq!(xmlSecKeyDataIdsInit(), 0) };
    assert_eq!(read(1).0, 0, "one reparse fits the limit");
    let (result, reasons) = read(50);
    assert_eq!(result, -1, "fifty reparses pass the limit");
    assert!(reasons.contains(&errors::R_INVALID_SIZE), "{reasons:?}");
    assert_eq!(read(1).0, 0, "a new read starts afresh");
}

#[test]
fn a_key_reference_opens_its_uri_under_the_key_reference_classes() {
    // A policy admitting external key references while keeping a
    // signature's references in the document still reads the key
    // reference: the open follows the classes admitted for keys.
    own_process();
    policy::republish(
        |verification| {
            verification.uris.key_info_references = UriTypeSet::ALL;
            verification.uris.references = UriTypeSet::SAME_DOCUMENT;
        },
        |_| {},
    )
    .expect("the library policy compiles");
    let xml = "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
               xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">\
               <dsig11:KeyInfoReference URI=\"test:a\"/></KeyInfo>";
    // SAFETY: the callback list and the context are used by this test alone
    // and released here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(
                Some(matches),
                Some(open_empty),
                Some(read_empty),
                Some(close)
            ),
            0
        );
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        // A fresh context dereferences only same-document URIs, whatever the
        // policy admits.
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!(read, -1);
        assert_eq!(reasons.first(), Some(&errors::R_INVALID_URI_TYPE));
        admit_external_references(ctx);
        let (read, reasons) = read_reported(xml, ctx);
        assert_eq!((read, reasons), (0, Vec::new()));
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecIOShutdown();
    }
}

#[test]
fn a_key_value_the_requirements_refuse_fails_the_read() {
    // libxmlsec1 sets a value through xmlSecKeyCheckAndSetValue: an EC value
    // read while an RSA key is required fails the read and leaves the key
    // empty, while the RSA value becomes its value.
    const EC: &str = include_str!("../../../../../tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem");
    const RSA: &str = include_str!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    let body = |pem: &str| -> String {
        pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect()
    };
    let element = |pem: &str| {
        parse(&format!(
            "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{}</DEREncodedKeyValue>",
            body(pem)
        ))
    };
    let (ec, rsa) = (element(EC), element(RSA));
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).key_req.key_id = asymkeys::rsa().cast();
        let key = xmlSecKeyCreate();
        for (doc, expected_read, expected_value) in [(ec, -1, false), (rsa, 0, true)] {
            let read = xmlSecKeyDataXmlRead(
                asymkeys::der_encoded_key_value(),
                key.cast(),
                xsDocGetRootElement(doc).cast(),
                ctx.cast(),
            );
            assert_eq!(read, expected_read);
            assert_eq!(!xmlSecKeyGetValue(key).is_null(), expected_value);
        }
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(ec);
        xsFreeDoc(rsa);
    }
}

#[test]
fn a_value_is_matched_by_klass_and_size_not_by_key_type() {
    // xmlSecKeyCheckAndSetValue matches a value as xmlSecKeyReqMatchKeyValue
    // does, by klass and size: a public RSA value becomes the key's value
    // even when a private key is required, and the match of the whole key
    // refuses it afterwards; a KeyName that finds a stored key replaces it.
    const RSA: &str = include_str!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    let body: String = RSA
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let doc = parse(&format!(
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{body}</DEREncodedKeyValue>"
    ));
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).key_req.key_id = asymkeys::rsa().cast();
        (*ctx).key_req.key_type = crate::ffi::keys::TYPE_PRIVATE;
        let key = xmlSecKeyCreate();
        let read = xmlSecKeyDataXmlRead(
            asymkeys::der_encoded_key_value(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        assert_eq!(read, 0);
        assert!(!xmlSecKeyGetValue(key).is_null());
        assert_eq!(
            crate::ffi::keys::xmlSecKeyMatch(key, std::ptr::null(), &raw mut (*ctx).key_req),
            0
        );
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn every_key_value_read_is_a_candidate_of_the_read() {
    // Each key value a read reaches is a candidate, charged before the
    // reader runs: with every child read, the first RSA value becomes the
    // key's value and the two after it are skipped, yet three values spend
    // an allowance of three, and an allowance of two refuses the third.
    const RSA: &str = include_str!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    own_process();
    let der = |pem: &str| -> String {
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        format!("<dsig11:DEREncodedKeyValue>{body}</dsig11:DEREncodedKeyValue>")
    };
    let xml = format!(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
         xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">{}{}{}</KeyInfo>",
        der(RSA),
        der(RSA),
        der(RSA)
    );
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).key_req.key_id = asymkeys::rsa().cast();
        (*ctx).flags |= super::FLAGS_DONT_STOP_ON_KEY_FOUND;
        let enabled = &raw mut (*ctx).enabled_key_data;
        assert_eq!(
            xmlSecPtrListAdd(enabled, asymkeys::der_encoded_key_value().cast_mut().cast()),
            0
        );
        policy::republish(
            |verification| verification.resources.max_key_candidates = 3,
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(read_reported(&xml, ctx).0, 0, "three candidates fit three");
        policy::republish(
            |verification| verification.resources.max_key_candidates = 2,
            |_| {},
        )
        .expect("the library policy compiles");
        let (read, reasons) = read_reported(&xml, ctx);
        assert_eq!(read, -1, "the third value finds the allowance spent");
        assert_eq!(reasons.first(), Some(&errors::R_INVALID_SIZE));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_der_encoded_key_value_that_fits_the_limit_exactly_is_read() {
    // A P-256 SubjectPublicKeyInfo is 91 octets: 124 Base64 characters,
    // two of them padding. Under a limit of exactly 91 octets it is read;
    // the padding is not counted as decoded data.
    const PEM: &str =
        include_str!("../../../../../tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem");
    own_process();
    let body: String = PEM
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    policy::republish(
        |verification| verification.resources.max_external_resource_bytes = 91,
        |_| {},
    )
    .expect("the library policy compiles");
    let doc = parse(&format!(
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{body}</DEREncodedKeyValue>"
    ));
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        let read = xmlSecKeyDataXmlRead(
            asymkeys::der_encoded_key_value(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        assert_eq!(read, 0);
        assert!(!xmlSecKeyGetValue(key).is_null(), "the key has a value");
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_der_encoded_key_value_past_the_resource_limit_is_refused_before_decoding() {
    // The encoded text is bounded by what it can decode to, against the
    // per-resource limit, before any buffer is sized for it.
    const PEM: &str = include_str!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");
    own_process();
    let body: String = PEM
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    policy::republish(
        |verification| verification.resources.max_external_resource_bytes = 64,
        |_| {},
    )
    .expect("the library policy compiles");
    let doc = parse(&format!(
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{body}</DEREncodedKeyValue>"
    ));
    // SAFETY: objects created and destroyed here; the callback has the
    // callback's signature.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        REASONS.lock().expect("reasons").clear();
        errors::xmlSecErrorsSetCallback(Some(record as errors::ErrorsCallback));
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        let read = xmlSecKeyDataXmlRead(
            asymkeys::der_encoded_key_value(),
            key.cast(),
            xsDocGetRootElement(doc).cast(),
            ctx.cast(),
        );
        assert_eq!(read, -1);
        assert_eq!(
            REASONS.lock().expect("reasons").first(),
            Some(&errors::R_INVALID_SIZE)
        );
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_key_value_of_a_klass_the_enabled_list_leaves_out_is_not_written() {
    // An enabled list of KeyValue and RSA admits an RSA value: an HMAC
    // secret is not written, though the requirement admits symmetric keys.
    let doc = parse("<KeyValue xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>");
    // SAFETY: objects created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_WRITE;
        (*ctx).key_req.key_type = TYPE_SYMMETRIC;
        let enabled = &raw mut (*ctx).enabled_key_data;
        assert_eq!(
            xmlSecPtrListAdd(enabled, xmlSecKeyDataValueGetKlass().cast_mut().cast()),
            0
        );
        assert_eq!(
            xmlSecPtrListAdd(enabled, asymkeys::rsa().cast_mut().cast()),
            0
        );
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecKeyDataBinaryValueSetBuffer(data, b"secret".as_ptr(), 6),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        assert_eq!(xmlSecKeySetName(key, c"k".as_ptr().cast()), 0);
        let node = xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecKeyDataXmlWrite(
                xmlSecKeyDataValueGetKlass(),
                key.cast(),
                node.cast(),
                ctx.cast()
            ),
            0
        );
        assert!(nodes::first_child(node).is_null(), "nothing is written");
        xmlSecKeyDestroy(key);
        xmlSecKeyInfoCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}
