//! Which klasses a `KeyInfo` context reads through: the ones it enables, or
//! the registry's enabled ones when it names none. A child of any other klass
//! is passed over, or refused when the caller stops on it, and a
//! `RetrievalMethod` naming one is always refused. The registries and the
//! report callback are process-global, so each test runs in its own process.

use std::ffi::{c_int, c_uint};

use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc, xsReadMemory};

use super::{
    FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD, FLAGS_STOP_ON_UNKNOWN_CHILD, MODE_WRITE,
    XmlSecKeyInfoCtx, xmlSecKeyInfoCtxCreate, xmlSecKeyInfoCtxDestroy, xmlSecKeyInfoNodeRead,
    xmlSecKeyInfoNodeWrite,
};
use crate::ffi::accessors::xmlSecKeyInfoCtxAddEnabledKeyData;
use crate::ffi::asymkeys;
use crate::ffi::keys::{xmlSecKeyCreate, xmlSecKeyDestroy};
use crate::ffi::keysdata::{
    XmlSecKeyDataKlass, xmlSecKeyDataIdsInit, xmlSecKeyDataIdsRegister,
    xmlSecKeyDataIdsRegisterDisabled, xmlSecKeyDataNameGetKlass,
    xmlSecKeyDataRetrievalMethodGetKlass, xmlSecKeyDataValueGetKlass,
};
use crate::ffi::list::xmlSecPtrListGetSize;
use crate::ffi::registry::tests::{record_reports, reports, start};

/// `XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_UNKNOWN_HREF`.
const RETRMETHOD_STOP_ON_UNKNOWN_HREF: c_uint = 0x0000_0010;

const DISABLED: &str = "xmlSecKeyInfoNodeRead|key-value||46|details=NULL";

/// Runs the `KeyInfo` whose content is `content` through `ctx`, with only the
/// flags `flags`, and gives the result with the reports made.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn run(ctx: *mut XmlSecKeyInfoCtx, flags: c_uint, content: &str) -> (c_int, Vec<String>) {
    start();
    let xml = format!("<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{content}</KeyInfo>");
    // SAFETY: by the caller's contract; the document and key are released.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            i32::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        (*ctx).flags = flags;
        let key = xmlSecKeyCreate();
        let root = xsDocGetRootElement(doc);
        reports();
        let result = if (*ctx).mode == MODE_WRITE {
            xmlSecKeyInfoNodeWrite(root, key, ctx)
        } else {
            xmlSecKeyInfoNodeRead(root, key, ctx)
        };
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
        (result, reports())
    }
}

/// Enables `klasses` for `ctx`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn enable(ctx: *mut XmlSecKeyInfoCtx, klasses: &[*const XmlSecKeyDataKlass]) {
    for &klass in klasses {
        // SAFETY: by the caller's contract; the klasses are static.
        assert_eq!(unsafe { xmlSecKeyInfoCtxAddEnabledKeyData(ctx, klass) }, 0);
    }
}

#[test]
fn a_disabled_child_is_passed_over_or_refused_by_name() {
    record_reports();
    // SAFETY: contexts created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        // KeyValue is registered, but not enabled, by default.
        assert_eq!(run(ctx, 0, "<KeyValue/>"), (0, vec![]));
        assert_eq!(
            run(ctx, FLAGS_STOP_ON_UNKNOWN_CHILD, "<KeyValue/>"),
            (-1, vec![DISABLED.to_owned()])
        );
        // An element no klass has is not a disabled one.
        assert_eq!(run(ctx, 0, "<Other/>"), (0, vec![]));
        assert_eq!(
            run(ctx, FLAGS_STOP_ON_UNKNOWN_CHILD, "<Other/>"),
            (
                -1,
                vec!["xmlSecKeyInfoNodeRead|KeyInfo||27|node=Other".to_owned()]
            )
        );
        // The context's own list decides alone: it admits what the registry
        // disables and leaves out what it enables.
        enable(ctx, &[xmlSecKeyDataValueGetKlass()]);
        assert_eq!(
            run(ctx, FLAGS_STOP_ON_UNKNOWN_CHILD, "<KeyValue/>"),
            (0, vec![])
        );
        assert_eq!(
            run(ctx, FLAGS_STOP_ON_UNKNOWN_CHILD, "<KeyName>k</KeyName>"),
            (
                -1,
                vec!["xmlSecKeyInfoNodeRead|key-name||46|details=NULL".to_owned()]
            )
        );
        xmlSecKeyInfoCtxDestroy(ctx);

        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_WRITE;
        assert_eq!(run(ctx, 0, "<KeyValue/>"), (0, vec![]));
        assert_eq!(
            run(ctx, FLAGS_STOP_ON_UNKNOWN_CHILD, "<KeyValue/>"),
            (-1, vec![DISABLED.replace("Read", "Write")])
        );
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_disabled_key_value_is_passed_over_or_refused_by_name() {
    record_reports();
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecKeyDataIdsRegisterDisabled(asymkeys::rsa()), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        enable(ctx, &[xmlSecKeyDataValueGetKlass()]);
        let one = "<KeyValue><RSAKeyValue/></KeyValue>";
        assert_eq!(run(ctx, 0, one), (0, vec![]));
        assert_eq!(
            run(ctx, FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD, one),
            (
                -1,
                vec![
                    "xmlSecKeyDataValueXmlRead|rsa||46|details=NULL".to_owned(),
                    "xmlSecKeyInfoNodeRead|key-value|xmlSecKeyDataXmlRead|1|node=KeyValue"
                        .to_owned(),
                ]
            )
        );
        // A second element is refused whatever becomes of the first.
        let (read, reasons) = run(ctx, 0, "<KeyValue><RSAKeyValue/><Second/></KeyValue>");
        assert_eq!(read, -1);
        assert_eq!(
            reasons.first().map(String::as_str),
            Some("xmlSecKeyDataValueXmlRead|key-value||27|node=Second")
        );
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_retrieval_of_a_type_that_is_not_enabled_is_refused() {
    record_reports();
    // SAFETY: a context created and destroyed here.
    unsafe {
        assert_eq!(xmlSecKeyDataIdsInit(), 0);
        assert_eq!(xmlSecKeyDataIdsRegisterDisabled(asymkeys::rsa()), 0);
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let refused = (
            -1,
            vec![
                "xmlSecKeyInfoNodeRead|retrieval-method|xmlSecKeyDataXmlRead|1|\
                 node=RetrievalMethod"
                    .to_owned(),
            ],
        );
        for flags in [0, RETRMETHOD_STOP_ON_UNKNOWN_HREF] {
            for name in [
                "urn:unknown",
                "http://www.w3.org/2000/09/xmldsig#RSAKeyValue",
            ] {
                let xml = format!("<RetrievalMethod URI=\"#k\" Type=\"{name}\"/>");
                assert_eq!(run(ctx, flags, &xml), refused, "{name}");
            }
        }
        // Without a Type the retrieved element names its klass, which is
        // passed over when disabled, unless the caller requires a Type.
        let untyped = "<RetrievalMethod URI=\"#k\"/><KeyValue Id=\"k\"/>";
        assert_eq!(run(ctx, 0, untyped), (0, vec![]));
        let (read, reasons) = run(ctx, RETRMETHOD_STOP_ON_UNKNOWN_HREF, untyped);
        assert_eq!(read, -1);
        assert!(reasons[0].ends_with("missing"), "{reasons:?}");
        // The type the registry enables is read.
        assert_eq!(xmlSecKeyDataIdsRegister(asymkeys::rsa()), 0);
        let (read, reasons) = run(
            ctx,
            0,
            "<RetrievalMethod URI=\"#absent\" \
             Type=\"http://www.w3.org/2000/09/xmldsig#RSAKeyValue\"/>",
        );
        assert_eq!(read, -1);
        assert!(reasons.len() > 1, "the URI is dereferenced: {reasons:?}");
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_context_enables_a_klass_once() {
    // SAFETY: a context created and destroyed here.
    unsafe {
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        enable(
            ctx,
            &[
                xmlSecKeyDataNameGetKlass(),
                xmlSecKeyDataRetrievalMethodGetKlass(),
                xmlSecKeyDataNameGetKlass(),
            ],
        );
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*ctx).enabled_key_data), 2);
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}
