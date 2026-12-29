#![expect(
    clippy::expect_used,
    reason = "the signatures, keys and library policies these tests set up are valid; a failure is the test's failure"
)]

use super::*;

use std::sync::Arc;

use xml_sec_libxml2::ffi::tree::{Doc, xsDocGetRootElement, xsFreeDoc, xsReadMemory};

use crate::ffi::policy::Side;

use crate::ffi::crypto::{
    xmlSecCryptoAppInit, xmlSecCryptoAppShutdown, xmlSecCryptoDLLoadLibrary, xmlSecCryptoInit,
    xmlSecCryptoShutdown,
};
use crate::ffi::keys::xmlSecKeyCreate;
use crate::ffi::keysdata::xmlSecKeyDataBinRead;
use crate::ffi::library::{xmlSecInit, xmlSecShutdown};
use crate::ffi::list::{xmlSecPtrListGetItem, xmlSecPtrListGetSize};
use crate::ffi::symkeys;
use crate::ffi::tests::own_process;
use crate::ffi::xmltree::{xmlSecAddIDsWithNs, xmlSecFindNode};

/// An HMAC-SHA256 signature of `#data` libxmlsec1 wrote with the secret
/// `secret-of-thirty-two-octets-long`, its value replaced.
const TAMPERED: &str = concat!(
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
    "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
    "<Reference URI=\"#data\"><Transforms>",
    "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
    "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms>",
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
    "<DigestValue>wFIbO8Tk9pDpGXaiAtlgRAKPJ6BFdyxSkyGlEOhZm/M=</DigestValue>",
    "</Reference></SignedInfo>",
    "<SignatureValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</SignatureValue>",
    "</Signature></Envelope>"
);

#[test]
fn a_failed_signature_value_leaves_its_references_undereferenced() {
    // The core checks the signature value before it dereferences anything a
    // signer did not authenticate; libxmlsec1 digests the references first
    // and reports them OK.
    own_process();
    let secret = b"secret-of-thirty-two-octets-long";
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            TAMPERED.as_ptr().cast(),
            i32::try_from(TAMPERED.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        (*ctx).sign_key = key;
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!((*ctx).status, STATUS_INVALID);
        assert_eq!((*ctx).failure_reason, FAILURE_SIGNATURE);
        let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
            .cast::<XmlSecDSigReferenceCtx>();
        assert_eq!((*reference).status, STATUS_UNKNOWN);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The verification snapshot the key lookup found pinned in its read
/// context, by address; zero when none was pinned.
static LOOKUP_PIN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A key manager's lookup that records the revision pinned for it and hands
/// back the HMAC key of [`TAMPERED`].
unsafe extern "C" fn recording_lookup(
    _node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    // SAFETY: the read context the operation passes.
    let pinned = unsafe { crate::ffi::policy::pinned((*ctx).reserved0) };
    LOOKUP_PIN.store(
        pinned.map_or(0, |pinned| Arc::as_ptr(&pinned.verification).addr()),
        std::sync::atomic::Ordering::Relaxed,
    );
    let secret = b"secret-of-thirty-two-octets-long";
    // SAFETY: a key and a read context created here; the HMAC klass reads
    // the key.
    unsafe {
        let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                read.cast(),
            ),
            0
        );
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        key
    }
}

#[test]
fn the_signature_key_is_looked_up_under_the_operations_revision() {
    // The key manager's lookup reads KeyInfo for the operation: it finds the
    // revision the operation pinned at its start, not whatever revision is
    // current when the lookup runs.
    own_process();
    let entry = crate::ffi::policy::verification().expect("the library policy compiles");
    // SAFETY: the library, a document, a manager and a context set up and
    // torn down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            TAMPERED.as_ptr().cast(),
            i32::try_from(TAMPERED.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(recording_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!(
            LOOKUP_PIN.load(std::sync::atomic::Ordering::Relaxed),
            Arc::as_ptr(&entry).addr()
        );
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// How many times the detached resource was opened.
static DETACHED_OPENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Octets of the detached resource already served by the current open.
static DETACHED_SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// What the detached resource holds when first opened; a later open serves
/// [`DETACHED_LATER`].
const DETACHED_FIRST: &[u8] = b"the bytes that were signed";
const DETACHED_LATER: &[u8] = b"bytes served on a later open";

unsafe extern "C" fn detached_matches(_uri: *const std::ffi::c_char) -> std::ffi::c_int {
    1
}

unsafe extern "C" fn detached_open(_uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    let opens = DETACHED_OPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    DETACHED_SENT.store(0, std::sync::atomic::Ordering::Relaxed);
    let content = if opens == 0 {
        DETACHED_FIRST
    } else {
        DETACHED_LATER
    };
    content.as_ptr().cast_mut().cast()
}

unsafe extern "C" fn detached_read(
    context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    let served = if context.cast_const() == DETACHED_FIRST.as_ptr().cast() {
        DETACHED_FIRST
    } else {
        DETACHED_LATER
    };
    let sent = DETACHED_SENT.load(std::sync::atomic::Ordering::Relaxed);
    let rest = &served[sent..];
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    DETACHED_SENT.store(sent + count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

unsafe extern "C" fn detached_close(_context: *mut std::ffi::c_void) -> std::ffi::c_int {
    0
}

#[test]
fn a_forged_signature_opens_none_of_its_external_references() {
    // The SignatureValue is checked before any reference is dereferenced:
    // a forgery naming an external URI makes the caller's callbacks open
    // nothing, where libxmlsec1 reads every reference first.
    own_process();
    let document = TAMPERED.replace(
        "</SignedInfo>",
        concat!(
            "<Reference URI=\"test:detached\">",
            "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
            "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>",
            "</Reference></SignedInfo>"
        ),
    );
    let secret = b"secret-of-thirty-two-octets-long";
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        assert_eq!(
            crate::ffi::transforms::io::xmlSecIORegisterCallbacks(
                Some(detached_matches),
                Some(detached_open),
                Some(detached_read),
                Some(detached_close),
            ),
            0
        );
        let doc = xsReadMemory(
            document.as_ptr().cast(),
            i32::try_from(document.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        (*ctx).sign_key = key;
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!((*ctx).status, STATUS_INVALID);
        assert_eq!((*ctx).failure_reason, FAILURE_SIGNATURE);
        assert_eq!(DETACHED_OPENS.load(std::sync::atomic::Ordering::Relaxed), 0);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_stored_pre_digest_holds_the_bytes_that_were_signed() {
    // A detached reference is read once for signing; the kept pre-digest
    // buffer holds those bytes, not what a second read of the URI returns.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:detached\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    let secret = b"secret-of-thirty-two-octets-long";
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        assert_eq!(
            crate::ffi::transforms::io::xmlSecIORegisterCallbacks(
                Some(detached_matches),
                Some(detached_open),
                Some(detached_read),
                Some(detached_close),
            ),
            0
        );
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        (*ctx).sign_key = key;
        (*ctx).enabled_reference_uris = 0xFFFF;
        (*ctx).flags |= FLAGS_STORE_SIGNEDINFO_REFERENCES;
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
            .cast::<XmlSecDSigReferenceCtx>();
        let kept = crate::ffi::transforms::builtin::xmlSecTransformMemBufGetBuffer(
            (*reference).pre_digest_mem_buf_method,
        );
        assert_eq!(
            std::slice::from_raw_parts(
                crate::ffi::buffer::xmlSecBufferGetData(kept),
                crate::ffi::buffer::xmlSecBufferGetSize(kept),
            ),
            DETACHED_FIRST
        );
        assert_eq!(DETACHED_OPENS.load(std::sync::atomic::Ordering::Relaxed), 1);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn stored_buffers_come_from_the_signing_and_spend_nothing_beyond_it() {
    // The Base64 output limit is cumulative for one operation. With the
    // storage flags set, the pre-digest bytes and the canonical SignedInfo
    // come from the core's one run under that limit, decoded to exactly
    // its size here; the reference's own chain does not run again on a
    // fresh allowance and decode them a second time.
    own_process();
    // `MDEyMzQ1Njc4OWFiY2RlZg==` decodes to sixteen octets.
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#encoded\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object Id=\"encoded\">MDEyMzQ1Njc4OWFiY2RlZg==</Object></Signature>"
    );
    let secret = b"secret-of-thirty-two-octets-long";
    crate::ffi::policy::republish(
        |_| {},
        |signing| signing.resources.max_base64_transform_output_bytes = 16,
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        (*ctx).sign_key = key;
        (*ctx).flags |= FLAGS_STORE_SIGNATURE | FLAGS_STORE_SIGNEDINFO_REFERENCES;
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
            .cast::<XmlSecDSigReferenceCtx>();
        let kept = crate::ffi::transforms::builtin::xmlSecTransformMemBufGetBuffer(
            (*reference).pre_digest_mem_buf_method,
        );
        assert_eq!(
            std::slice::from_raw_parts(
                crate::ffi::buffer::xmlSecBufferGetData(kept),
                crate::ffi::buffer::xmlSecBufferGetSize(kept),
            ),
            b"0123456789abcdef"
        );
        let signed_info = crate::ffi::transforms::builtin::xmlSecTransformMemBufGetBuffer(
            (*ctx).pre_sign_mem_buf_method,
        );
        assert!(crate::ffi::buffer::xmlSecBufferGetSize(signed_info) > 16);
        // Nothing was decoded outside the operation's own count.
        assert_eq!(
            crate::ffi::transforms::ctx::run_spent(&raw mut (*reference).transform_ctx)
                .base64_output,
            0
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn storing_signed_info_alone_keeps_no_reference_bytes() {
    // FLAGS_STORE_SIGNATURE keeps the canonical SignedInfo only: a detached
    // reference's bytes are not retained, so they do not count against the
    // canonicalized-bytes limit, while asking for them does count.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:detached\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    let limit = |bytes: usize| {
        crate::ffi::policy::republish(
            |verification| verification.resources.max_canonicalized_bytes = bytes,
            |signing| signing.resources.max_canonicalized_bytes = bytes,
        )
        .expect("the library policy compiles");
    };
    // SAFETY: the library, documents, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let run = |sign: bool, flags: std::ffi::c_uint| {
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).enabled_reference_uris = 0xFFFF;
            (*ctx).flags |= flags;
            let status = if sign {
                xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc))
            } else {
                xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc))
            };
            let kept = crate::ffi::transforms::builtin::xmlSecTransformMemBufGetBuffer(
                (*ctx).pre_sign_mem_buf_method,
            );
            let size = crate::ffi::buffer::xmlSecBufferGetSize(kept);
            // A verification returns 0 for an invalid signature too.
            let outcome = (*ctx).status;
            xmlSecDSigCtxDestroy(ctx);
            (status, size, outcome)
        };
        let (status, signed_info, _) = run(true, FLAGS_STORE_SIGNATURE);
        assert_eq!(status, 0);
        // The SignedInfo fits; it and the reference's bytes do not.
        limit(signed_info + CONSTANT.len() - 1);
        for sign in [true, false] {
            let (status, _, outcome) = run(sign, FLAGS_STORE_SIGNATURE);
            assert_eq!((status, outcome), (0, STATUS_SUCCEEDED), "sign: {sign}");
            assert_eq!(
                run(
                    sign,
                    FLAGS_STORE_SIGNATURE | FLAGS_STORE_SIGNEDINFO_REFERENCES
                )
                .0,
                -1,
                "sign: {sign}, the reference's bytes kept too"
            );
        }
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// A pre-execute callback that appends a Base64 decoder to the chain.
unsafe extern "C" fn appending(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    // SAFETY: the operation's live chain.
    let added = unsafe {
        crate::ffi::transforms::ctx::xmlSecTransformCtxCreateAndAppend(
            ctx,
            crate::ffi::transforms::builtin::base64(),
        )
    };
    if added.is_null() { -1 } else { 0 }
}

/// A pre-execute callback that moves the first transform's `here` node to
/// another live node of the document.
unsafe extern "C" fn moving_here(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    // SAFETY: the operation's live chain and nodes.
    unsafe {
        let Some(first) = (*ctx).first.as_mut() else {
            return -1;
        };
        first.here_node = crate::ffi::tree::nodes::parent(first.here_node);
    }
    0
}

/// A pre-execute callback that lowers its chain's `maxDepth`, which the
/// operation's policy read before the callback ran.
unsafe extern "C" fn lowering_max_depth(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    // SAFETY: the operation's live chain.
    unsafe { (*ctx).max_depth = 1 };
    0
}

/// The signature context a [`moving_signed_info_here`] callback reaches
/// through state of its own.
static SIGNING: std::sync::atomic::AtomicPtr<XmlSecDSigCtx> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// A Reference's pre-execute callback that points the first transform of
/// the signature's `SignedInfo` chain at another `here` node, reaching that
/// chain through [`SIGNING`] rather than its argument.
unsafe extern "C" fn moving_signed_info_here(
    _ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    let signing = SIGNING.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: the operation's live context, chain and nodes.
    unsafe {
        let Some(first) = (*signing).transform_ctx.first.as_mut() else {
            return -1;
        };
        first.here_node = crate::ffi::tree::nodes::parent(first.here_node);
    }
    0
}

#[test]
fn a_reference_callback_changing_the_signed_info_chain_fails_the_operation() {
    // Every chain the core runs from the document is watched until the last
    // pre-execute callback returns: a Reference's callback that changes the
    // SignedInfo chain, whose own callback already ran, is refused too.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#o\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object Id=\"o\">c2lnbmVk</Object></Signature>"
    );
    // SAFETY: the library, documents, keys and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        for (callback, signed) in [(None, true), (Some(moving_signed_info_here as _), false)] {
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            SIGNING.store(ctx, std::sync::atomic::Ordering::Relaxed);
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).reference_pre_execute_callback = callback;
            let (status, reasons) = reported(|| xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)));
            assert_eq!(status == 0, signed, "{reasons:?}");
            if !signed {
                assert!(
                    reasons.contains(&crate::ffi::errors::R_NOT_IMPLEMENTED),
                    "{reasons:?}"
                );
            }
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_chain_changed_by_a_pre_execute_callback_fails_the_operation() {
    // The core runs a Reference's transforms from the document, so a
    // callback inserting a transform into the C chain, pointing one at
    // another `here` node, or lowering the chain's maxDepth after the
    // operation's policy read it, would be lost: the operation fails instead
    // of signing data the chain no longer describes.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#o\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object Id=\"o\">c2lnbmVk</Object></Signature>"
    );
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        for (callback, signed) in [
            (None, true),
            (Some(appending as _), false),
            (Some(moving_here as _), false),
            (Some(lowering_max_depth as _), false),
        ] {
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).reference_pre_execute_callback = callback;
            assert_eq!(
                xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)) == 0,
                signed,
                "callback changing the chain: {}",
                !signed
            );
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The reasons reported during [`reported`], in order.
static REASONS: std::sync::Mutex<Vec<std::ffi::c_int>> = std::sync::Mutex::new(Vec::new());

/// The messages reported during [`reported`], in order.
static MESSAGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    _subject: *const std::ffi::c_char,
    reason: std::ffi::c_int,
    message: *const std::ffi::c_char,
) {
    let text = |text: *const std::ffi::c_char| {
        // SAFETY: the library passes null or NUL-terminated strings.
        unsafe { text.as_ref() }.map_or_else(String::new, |_| {
            // SAFETY: as above.
            unsafe { std::ffi::CStr::from_ptr(text) }
                .to_string_lossy()
                .into_owned()
        })
    };
    // Shown with a failing assertion's output.
    eprintln!("{}: {reason}: {}", text(func), text(message));
    REASONS.lock().expect("one test thread").push(reason);
    MESSAGES
        .lock()
        .expect("one test thread")
        .push(text(message));
}

/// The messages the last [`reported`] run reported.
fn reported_messages() -> Vec<String> {
    MESSAGES.lock().expect("one test thread").clone()
}

/// `run`'s result and the reasons reported while it ran.
pub(crate) fn reported<T>(run: impl FnOnce() -> T) -> (T, Vec<std::ffi::c_int>) {
    REASONS.lock().expect("one test thread").clear();
    MESSAGES.lock().expect("one test thread").clear();
    // SAFETY: the callback has the callback's signature.
    unsafe {
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
    }
    let result = run();
    // SAFETY: restores the default callback.
    unsafe { crate::ffi::errors::xmlSecErrorsClearCallback() };
    (result, REASONS.lock().expect("one test thread").clone())
}

#[test]
fn the_legacy_relationship_flag_takes_only_the_whole_document() {
    // XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY selects libxmlsec1's historical
    // output, written from the whole document; as libxmlsec1 master does, a
    // Reference whose enveloped signature transform removed a part is
    // refused, where the 2012 edition signs it.
    own_process();
    let template = |enveloped: bool| {
        format!(
            concat!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
                "<Relationship Id=\"rId1\" Type=\"urn:t:a\" Target=\"a.xml\"/>",
                "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
                "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
                "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
                "<Reference URI=\"\"><Transforms>{}",
                "<Transform Algorithm=\"http://schemas.openxmlformats.org/package/2006/RelationshipTransform\">",
                "<m:RelationshipReference ",
                "xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" ",
                "SourceId=\"rId1\"/></Transform>",
                "<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>",
                "</Transforms>",
                "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
                "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
                "</Signature></Relationships>"
            ),
            if enveloped {
                "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>"
            } else {
                ""
            }
        )
    };
    // SAFETY: the library, documents, keys and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        // The status and reasons of a signing with the signature and the
        // transform-context flags given.
        let sign = |flags: c_uint, transform_flags: c_uint| {
            let template = template(true);
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).flags |= flags;
            (*ctx).transform_ctx.flags |= transform_flags;
            let signature = xmlSecFindNode(
                xsDocGetRootElement(doc),
                c"Signature".as_ptr().cast(),
                c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
            );
            let result = reported(|| xmlSecDSigCtxSign(ctx, signature));
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
            result
        };
        let (status, reasons) = sign(0, 0);
        assert_eq!(status, 0, "the 2012 edition signs: {reasons:?}");
        // Either flag selects the historical output: libxmlsec1 copies the
        // transform context's flags into every reference's.
        for (flags, transform_flags) in [
            (FLAGS_RELATIONSHIP_LEGACY, 0),
            (0, TRANSFORMCTX_RELATIONSHIP_LEGACY),
        ] {
            let (status, reasons) = sign(flags, transform_flags);
            assert_eq!(status, -1, "{reasons:?}");
            assert_eq!(
                reasons.first(),
                Some(&crate::ffi::errors::R_XMLSEC_FAILED),
                "{reasons:?}"
            );
        }
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn the_signature_context_max_depth_bounds_its_relationship_transforms() {
    // libxmlsec1 copies the transform context's maxDepth into every
    // reference's, where its Relationship transform reads it: the text the
    // selected Relationship holds is a list at depth 2, which the 2012
    // edition walks to remove, so a depth of 1 refuses the part, 2 and 0 (no
    // limit) sign.
    own_process();
    let template = concat!(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
        "<Relationship Id=\"rId1\" Type=\"urn:t:a\" Target=\"a.xml\">text</Relationship>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
        "<Transform Algorithm=\"http://schemas.openxmlformats.org/package/2006/RelationshipTransform\">",
        "<m:RelationshipReference ",
        "xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" ",
        "SourceId=\"rId1\"/></Transform>",
        "<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>",
        "</Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Relationships>"
    );
    // SAFETY: the library, documents, keys and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let sign = |max_depth: c_uint| {
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).transform_ctx.max_depth = max_depth;
            let signature = xmlSecFindNode(
                xsDocGetRootElement(doc),
                c"Signature".as_ptr().cast(),
                c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
            );
            let result = reported(|| xmlSecDSigCtxSign(ctx, signature));
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
            result
        };
        let (status, reasons) = sign(0);
        assert_eq!(status, 0, "{reasons:?}");
        let (status, reasons) = sign(2);
        assert_eq!(status, 0, "{reasons:?}");
        let (status, reasons) = sign(1);
        assert_eq!(status, -1, "{reasons:?}");
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_retried_operation_runs_under_the_revision_it_begins_with() {
    // A call refused before anything was read leaves the context reusable;
    // the corrected call that follows begins a new operation under the
    // revision published by then, not the one the refused call pinned. Here
    // the first revision requires a longer HMAC key than the context holds.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#o\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object Id=\"o\">c2lnbmVk</Object></Signature>"
    );
    let minimum = |bits: usize| {
        crate::ffi::policy::republish(|_| {}, |signing| signing.hmac.minimum_key_bits = bits)
            .expect("the library policy compiles");
    };
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let signature = xsDocGetRootElement(doc);
        let object = xmlSecFindNode(
            signature,
            c"Object".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        // A live node that is not a Signature: the refused call reaches the
        // point where it pins the revision.
        assert!(!object.is_null(), "the Object is found");
        minimum(512);
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxSign(ctx, object), -1, "not a Signature");
        minimum(256);
        let (status, reasons) = reported(|| xmlSecDSigCtxSign(ctx, signature));
        assert_eq!(status, 0, "{reasons:?}");
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_reference_processed_on_its_own_takes_the_default_digest_method() {
    // A Reference without a DigestMethod, processed outside a signature,
    // takes the context's defDigestMethodId as libxmlsec1's does; without a
    // default it is refused.
    own_process();
    let xml = concat!(
        "<Reference xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"\">",
        "<DigestValue/></Reference>"
    );
    // SAFETY: the library, a document and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        for (default, processed) in [
            (std::ptr::null(), -1),
            (crate::ffi::crypto::xmlSecTransformSha256GetKlass(), 0),
        ] {
            let doc = xsReadMemory(
                xml.as_ptr().cast(),
                i32::try_from(xml.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).operation = OPERATION_SIGN;
            (*ctx).def_digest_method_id = default;
            let reference = xmlSecDSigReferenceCtxCreate(ctx, ORIGIN_SIGNED_INFO);
            assert_eq!(
                xmlSecDSigReferenceCtxProcessNode(reference, xsDocGetRootElement(doc)),
                processed,
                "a default: {}",
                !default.is_null()
            );
            xmlSecDSigReferenceCtxDestroy(reference);
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_signing_references_stylesheet_is_read_under_the_signing_policy() {
    // The Reference's transforms are read after its operation is known: a
    // stylesheet past verification's XSLT workspace but within signing's is
    // read for a signing Reference, not refused under verification's limit.
    own_process();
    let xml = concat!(
        "<Reference xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
        "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">",
        "<xsl:template match=\"/\"><a>1234567</a></xsl:template></xsl:stylesheet>",
        "</Transform></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>"
    );
    // SAFETY: the library, a document and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        crate::ffi::policy::republish(
            |verification| verification.resources.max_xslt_workspace_bytes = 64,
            |_| {},
        )
        .expect("the library policy compiles");
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            i32::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).operation = OPERATION_SIGN;
        let reference = xmlSecDSigReferenceCtxCreate(ctx, ORIGIN_SIGNED_INFO);
        let processed = xmlSecDSigReferenceCtxProcessNode(reference, xsDocGetRootElement(doc));
        xmlSecDSigReferenceCtxDestroy(reference);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
        assert_eq!(processed, 0);
    }
}

#[test]
fn a_verified_references_transforms_are_counted_under_the_verification_policy_as_read() {
    // The operation is known when a Reference is read, verification
    // included: a list past verification's limit is refused by the read, not
    // left to signing's larger limit until the chain runs.
    own_process();
    let xml = concat!(
        "<Reference xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue>AAAA</DigestValue></Reference>"
    );
    // SAFETY: the library, a document and contexts set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        crate::ffi::policy::republish(
            |verification| verification.resources.max_transforms_per_reference = 2,
            |_| {},
        )
        .expect("the library policy compiles");
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            i32::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).operation = crate::ffi::transforms::OPERATION_VERIFY;
        let reference = xmlSecDSigReferenceCtxCreate(ctx, ORIGIN_SIGNED_INFO);
        let (processed, reasons) =
            reported(|| xmlSecDSigReferenceCtxProcessNode(reference, xsDocGetRootElement(doc)));
        xmlSecDSigReferenceCtxDestroy(reference);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
        assert_eq!(processed, -1);
        assert!(
            reasons.contains(&crate::ffi::errors::R_MAX_TRANSFORMS_CHILDREN),
            "{reasons:?}"
        );
    }
}

#[test]
fn a_fragment_of_an_external_reference_reads_the_resource_without_it() {
    // The library profile dereferences a fragment of an external resource,
    // as libxmlsec1 does: the callbacks are asked for the resource, never
    // its fragment, and the core parses it to select in it. The constant
    // payload is not XML, so the selection fails the operation rather than
    // sign the whole resource.
    own_process();
    CONSTANT_OPENED.lock().expect("opened URIs").clear();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:detached#chapter1\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), -1);
        assert_eq!(
            *CONSTANT_OPENED.lock().expect("opened URIs"),
            ["test:detached"],
            "the resource is read without its fragment"
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// What the constant resource serves on every open.
const CONSTANT: &[u8] = b"one payload under every base";
/// Octets of [`CONSTANT`] already served by the current open.
static CONSTANT_SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// How many times the constant resource was opened.
static CONSTANT_OPENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The URIs the constant resource was opened under, in order.
static CONSTANT_OPENED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn constant_open(uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    // SAFETY: the transform passes a NUL-terminated URI.
    let uri = unsafe { std::ffi::CStr::from_ptr(uri) }
        .to_string_lossy()
        .into_owned();
    CONSTANT_OPENED.lock().expect("opened URIs").push(uri);
    CONSTANT_OPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    CONSTANT_SENT.store(0, std::sync::atomic::Ordering::Relaxed);
    CONSTANT.as_ptr().cast_mut().cast()
}

unsafe extern "C" fn constant_read(
    _context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    let sent = CONSTANT_SENT.load(std::sync::atomic::Ordering::Relaxed);
    let rest = &CONSTANT[sent..];
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    CONSTANT_SENT.store(sent + count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

/// Registers the constant resource as the input callbacks of every URI.
///
/// # Safety
/// The library is initialized.
unsafe fn serve_constant() {
    // SAFETY: by the caller's contract.
    let registered = unsafe {
        crate::ffi::transforms::io::xmlSecIORegisterCallbacks(
            Some(detached_matches),
            Some(constant_open),
            Some(constant_read),
            Some(detached_close),
        )
    };
    assert_eq!(registered, 0);
}

/// The HMAC key of [`TAMPERED`], read for `ctx`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn hmac_key(ctx: *mut XmlSecDSigCtx) -> *mut crate::ffi::keys::XmlSecKey {
    let secret = b"secret-of-thirty-two-octets-long";
    // SAFETY: a key created here, read through the context's read context.
    unsafe {
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        key
    }
}

#[test]
fn a_reference_context_holds_its_digest_after_the_operation() {
    // As libxmlsec1 leaves them: after signing a reference's result is the
    // Base64 digest written into its DigestValue; after verifying it is an
    // empty buffer, as libxmlsec1's checking digest transform outputs nothing.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    let result_of = |ctx: *mut XmlSecDSigCtx| {
        // SAFETY: the context's first SignedInfo reference and its buffer.
        unsafe {
            let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
                .cast::<XmlSecDSigReferenceCtx>();
            let result = (*reference).result;
            assert!(!result.is_null(), "the reference holds its digest");
            std::slice::from_raw_parts(
                crate::ffi::buffer::xmlSecBufferGetData(result),
                crate::ffi::buffer::xmlSecBufferGetSize(result),
            )
            .to_vec()
        }
    };
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        let digest_value = xmlSecFindNode(
            signature,
            c"DigestValue".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let written = crate::ffi::tree::nodes::content(digest_value).expect("a written digest");
        assert_eq!(result_of(ctx), written.as_bytes());
        xmlSecDSigCtxDestroy(ctx);

        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
            .cast::<XmlSecDSigReferenceCtx>();
        let result = (*reference).result;
        assert!(!result.is_null(), "a verified reference has a result");
        assert_eq!(crate::ffi::buffer::xmlSecBufferGetSize(result), 0);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_signing_canonicalization_method_reads_under_the_signing_policy() {
    // The CanonicalizationMethod is read before any signing transform joins
    // the chain: its InclusiveNamespaces without PrefixList is still decided
    // by the signing policy, not the verification one.
    own_process();
    xml_sec_libxml2::policy::republish(
        |verification| {
            verification.xml.absent_prefix_list = xml_sec::policy::AbsentPrefixList::Refuse;
        },
        |signing| {
            signing.xml.absent_prefix_list = xml_sec::policy::AbsentPrefixList::NoPrefix;
        },
    )
    .expect("the library policy compiles");
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">",
        "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "</CanonicalizationMethod>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        xmlSecDSigCtxDestroy(ctx);
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(
            xmlSecDSigCtxVerify(ctx, signature),
            -1,
            "the verification policy refuses the parameter"
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn one_uri_under_two_bases_names_two_resources() {
    // `payload.bin` resolves against each Reference's own XML Base (RFC 3986
    // section 5.2): the two references name two resources, each read and
    // signed, and both verify. Each is opened under the URI its element
    // writes, as libxmlsec1 opens it, once per reference and operation.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference xml:base=\"test:one/\" URI=\"payload.bin\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference xml:base=\"test:two/\" URI=\"payload.bin\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        xmlSecDSigCtxDestroy(ctx);

        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc)), 0);
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        xmlSecDSigCtxDestroy(ctx);
        assert_eq!(
            *CONSTANT_OPENED.lock().expect("opened URIs"),
            ["payload.bin"; 4],
            "two opens when signing, two when verifying"
        );
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// The two `Reference` elements of the `SignedInfo` of the `Signature`
/// `root`, after its two method elements.
///
/// # Safety
/// `root` is a live `Signature` element with two references.
unsafe fn two_references(root: *mut XmlNode) -> (*mut XmlNode, *mut XmlNode) {
    use crate::ffi::tree::nodes::next;
    use crate::ffi::xmltree::xmlSecGetNextElementNode as element;
    // SAFETY: by the caller's contract.
    unsafe {
        let signed_info = element(xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root));
        let canonicalization = element(xml_sec_libxml2::ffi::tree::xsNodeGetChildren(signed_info));
        let first = element(next(element(next(canonicalization))));
        (first, element(next(first)))
    }
}

/// What `xsDSigCtxListResources` reports for the template `tmpl` of `ctx`.
///
/// # Safety
/// `ctx` is a live context and `tmpl` a live node.
unsafe fn listed_resources(
    ctx: *mut XmlSecDSigCtx,
    tmpl: *mut XmlNode,
) -> Vec<crate::ffi::resources::tests::Entry> {
    let mut entries = Vec::new();
    // SAFETY: by the caller's contract; the test's own vector.
    let listed = unsafe {
        crate::ffi::resources::xsDSigCtxListResources(
            ctx,
            tmpl,
            Some(crate::ffi::resources::tests::collect),
            (&raw mut entries).cast(),
        )
    };
    assert_eq!(listed, 0, "the listing completes");
    entries
}

/// Adds `bytes` under `key` to `ctx`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn add_resource(ctx: *mut XmlSecDSigCtx, key: &std::ffi::CStr, bytes: &[u8]) {
    // SAFETY: by the caller's contract.
    let added = unsafe {
        crate::ffi::resources::xsDSigCtxAddResource(
            ctx,
            key.as_ptr().cast(),
            bytes.as_ptr(),
            bytes.len(),
        )
    };
    assert_eq!(added, 0);
}

#[test]
fn a_write_key_info_context_keeps_supplied_bytes_over_a_reset_and_a_copy() {
    // The signature context keeps the bytes a caller supplied in its write
    // KeyInfo context. Resetting that member or copying preferences into it,
    // which callers do, neither forgets nor releases them.
    own_process();
    // SAFETY: the library and contexts set up and torn down here, on this
    // thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        add_resource(ctx, c"test:payload.bin", b"supplied");
        let supplied = (*ctx).key_info_write_ctx.key_req.reserved2;
        assert!(!supplied.is_null());
        let write = &raw mut (*ctx).key_info_write_ctx;
        crate::ffi::keyinfo::xmlSecKeyInfoCtxReset(write);
        assert_eq!((*ctx).key_info_write_ctx.key_req.reserved2, supplied);
        let preferences = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(
            crate::ffi::keyinfo::xmlSecKeyInfoCtxCopyUserPref(write, preferences),
            0
        );
        assert_eq!((*ctx).key_info_write_ctx.key_req.reserved2, supplied);
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(preferences);
        xmlSecDSigCtxDestroy(ctx);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_template_lists_its_references_and_signs_from_added_bytes() {
    // Each external Reference is listed under the key its XML Base resolves
    // it to, attributed to its element. Once their bytes are added nothing
    // is listed, signing and verifying open no callback, and a verification
    // reading the callbacks' other bytes fails: the added bytes were signed.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference xml:base=\"test:one/\" URI=\"payload.bin\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference xml:base=\"test:two/\" URI=\"payload.bin\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let root = xsDocGetRootElement(doc);
        let (first, second) = two_references(root);
        let list = |ctx| listed_resources(ctx, root);
        let add = |ctx, key: &std::ffi::CStr, bytes: &[u8]| add_resource(ctx, key, bytes);

        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        let written = Some("payload.bin".to_owned());
        assert_eq!(
            list(ctx),
            [
                (
                    3,
                    first,
                    0,
                    written.clone(),
                    "test:one/payload.bin".to_owned()
                ),
                (3, second, 0, written, "test:two/payload.bin".to_owned()),
            ]
        );
        add(ctx, c"test:one/payload.bin", b"first added payload");
        add(ctx, c"test:two/payload.bin", b"second added payload");
        assert!(list(ctx).is_empty(), "added resources are not listed");
        assert_eq!(xmlSecDSigCtxSign(ctx, root), 0);
        xmlSecDSigCtxDestroy(ctx);

        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        add(ctx, c"test:one/payload.bin", b"first added payload");
        add(ctx, c"test:two/payload.bin", b"second added payload");
        assert_eq!(xmlSecDSigCtxVerify(ctx, root), 0);
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        xmlSecDSigCtxDestroy(ctx);
        assert!(
            CONSTANT_OPENED.lock().expect("opened URIs").is_empty(),
            "no callback was asked while the bytes were added"
        );

        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxVerify(ctx, root), 0);
        assert_ne!(
            (*ctx).status,
            STATUS_SUCCEEDED,
            "the callbacks' bytes are not the ones signed"
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_stylesheet_reads_the_bytes_added_to_the_context() {
    // With the library's read check allowing local files, a Reference's
    // stylesheet reads `document()` from the bytes added to the context, as
    // a Reference reads them: signing and verifying open no callback, and a
    // verification given other bytes fails, so the added bytes were signed.
    own_process();
    let template = concat!(
        "<root><data/><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
        "<Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
        "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">",
        "<xsl:output method=\"text\"/><xsl:template match=\"/\">",
        "<xsl:value-of select=\"document('names.xml')/names/name\"/>",
        "</xsl:template></xsl:stylesheet></Transform></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        allow_stylesheet_file_reads();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let root = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let run = |names: &[u8], sign: bool| {
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            add_resource(ctx, c"names.xml", names);
            let status = if sign {
                assert_eq!(xmlSecDSigCtxSign(ctx, root), 0);
                STATUS_SUCCEEDED
            } else {
                assert_eq!(xmlSecDSigCtxVerify(ctx, root), 0);
                (*ctx).status
            };
            xmlSecDSigCtxDestroy(ctx);
            status
        };
        let names = b"<names><name>a</name></names>";
        run(names, true);
        assert_eq!(run(names, false), STATUS_SUCCEEDED);
        assert!(
            CONSTANT_OPENED.lock().expect("opened URIs").is_empty(),
            "no callback was asked while the bytes were added"
        );
        assert_ne!(
            run(b"<names><name>b</name></names>", false),
            STATUS_SUCCEEDED,
            "other bytes are not the ones signed"
        );
        // The read check decides before the added bytes are looked at.
        crate::ffi::tests::set_default_check(
            xml_sec_libxslt::security::SecurityOption::ReadFile,
            Some(xml_sec_libxslt::security::SecurityCheck::Forbid),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        add_resource(ctx, c"names.xml", names);
        assert_eq!(xmlSecDSigCtxSign(ctx, root), -1);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_template_listing_is_held_to_the_enabled_reference_uris() {
    // A context that enables only same-document references refuses to list
    // an external one, as signing would refuse to read it.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    // SAFETY: the library, a document and a context set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
        assert_eq!(
            crate::ffi::resources::xsDSigCtxListResources(
                ctx,
                xsDocGetRootElement(doc),
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            ),
            -1
        );
        assert!(entries.is_empty(), "nothing is listed before the refusal");
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_template_listing_refuses_a_stray_child_before_reading_later_objects() {
    // Signing refuses a child of Signature it does not expect where its walk
    // reaches it, before any Object after it is read; the listing walks the
    // template the same way, so the Manifest behind the stray child is never
    // read and the refusal is the unexpected node, not that Manifest.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Stray/>",
        "<Object><Manifest><Reference URI=\"test:other\"><Transforms>",
        "<Transform Algorithm=\"urn:test:unknown\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></Manifest></Object></Signature>"
    );
    // SAFETY: the library, a document and a context set up and torn down
    // here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).enabled_reference_uris = 0xFFFF;
        let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
        let (listed, reasons) = reported(|| {
            crate::ffi::resources::xsDSigCtxListResources(
                ctx,
                xsDocGetRootElement(doc),
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            )
        });
        assert_eq!(listed, -1);
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_UNEXPECTED_NODE),
            "{reasons:?}"
        );
        assert!(entries.is_empty(), "nothing is listed before the refusal");
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// Octets a key lookup charges as read from an external key reference.
const KEY_READ_OCTETS: usize = 16;

/// A key manager's lookup that charges [`KEY_READ_OCTETS`] to the
/// operation's external-resource allowance, as a `KeyInfo` read dereferencing
/// an external key reference does, and hands back the HMAC key of
/// [`TAMPERED`].
unsafe extern "C" fn charging_lookup(
    node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    // SAFETY: the read context the operation passes.
    if let Some(spent) = unsafe { crate::ffi::policy::spent((*ctx).reserved0) } {
        spent.set(crate::ffi::policy::Spent {
            external_resources: KEY_READ_OCTETS,
            ..crate::ffi::policy::Spent::default()
        });
    }
    // SAFETY: by this callback's contract.
    unsafe { recording_lookup(node, ctx) }
}

#[test]
fn a_key_read_and_the_references_share_one_allowance() {
    // The KeyInfo read and the signature's references belong to one
    // operation: what the key read spent counts against the references'
    // reads, so the two together cannot pass the aggregate limit.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    let total = KEY_READ_OCTETS + CONSTANT.len();
    // SAFETY: the library, documents, a manager and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(charging_lookup);
        // One octet short fails; the exact total signs, so the refusal is the
        // shared allowance and nothing is counted twice.
        for (limit, signed) in [(total - 1, -1), (total, 0)] {
            crate::ffi::policy::republish(
                |_| {},
                |signing| {
                    signing.resources.max_external_resource_bytes = CONSTANT.len();
                    signing.resources.max_external_resource_total_bytes = limit;
                },
            )
            .expect("the library policy compiles");
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecDSigCtxCreate(mngr);
            (*ctx).enabled_reference_uris = 0xFFFF;
            assert_eq!(
                xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)),
                signed,
                "{total} octets under {limit}"
            );
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_resource_two_references_name_is_read_once() {
    // Both references resolve to one key: signing opens and reads the
    // resource once. The core charges each reference it digests, so the
    // allowance still covers both digests, as many references to one large
    // resource cost that much work.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    crate::ffi::policy::republish(
        |_| {},
        |signing| {
            signing.resources.max_external_resource_bytes = CONSTANT.len();
            signing.resources.max_external_resource_total_bytes = CONSTANT.len() * 2;
        },
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        let (status, reasons) = reported(|| xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)));
        assert_eq!(status, 0, "{reasons:?}");
        assert_eq!(CONSTANT_OPENS.load(std::sync::atomic::Ordering::Relaxed), 1);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_key_read_past_the_operations_limit_fails_the_signing() {
    // What the key read spent is checked against the signing's own aggregate
    // limit even when every reference is in the document: no later read
    // would check it.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: the library, documents, a manager and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(charging_lookup);
        for (limit, signed) in [(KEY_READ_OCTETS - 1, -1), (KEY_READ_OCTETS, 0)] {
            crate::ffi::policy::republish(
                |_| {},
                |signing| signing.resources.max_external_resource_total_bytes = limit,
            )
            .expect("the library policy compiles");
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
            assert_eq!(
                xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
                0
            );
            let signature = xmlSecFindNode(
                xsDocGetRootElement(doc),
                c"Signature".as_ptr().cast(),
                c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
            );
            let ctx = xmlSecDSigCtxCreate(mngr);
            assert_eq!(xmlSecDSigCtxSign(ctx, signature), signed, "under {limit}");
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// A key manager's lookup whose read had a resource refused by a limit, as a
/// `KeyInfo` read refused an external key reference, and that still hands
/// back the HMAC key of [`TAMPERED`].
unsafe extern "C" fn refused_lookup(
    node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    // SAFETY: the read context the operation passes.
    if let Some(spent) = unsafe { crate::ffi::policy::spent((*ctx).reserved0) } {
        spent.set(crate::ffi::policy::Spent {
            refused_by: Some(crate::ffi::transforms::ctx::Limit {
                name: "max_external_resource_total_bytes",
                max: 0,
            }),
            ..spent.get()
        });
    }
    // SAFETY: by this callback's contract.
    unsafe { recording_lookup(node, ctx) }
}

#[test]
fn a_key_read_refused_by_a_limit_fails_the_operation() {
    // A resource limit that refused a read of the KeyInfo ends the operation
    // even when the key it looks up is found and every reference is in the
    // document, so no later read would see the refusal.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: the library, documents, a manager and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        crate::ffi::policy::republish(|_| {}, |_| {}).expect("the library policy compiles");
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        // Control: the same lookup without the refusal signs and verifies.
        (*mngr).get_key = Some(recording_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        xmlSecDSigCtxDestroy(ctx);
        (*mngr).get_key = Some(refused_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), -1, "signing");
        xmlSecDSigCtxDestroy(ctx);
        let ctx = xmlSecDSigCtxCreate(mngr);
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), -1, "verification");
        assert_ne!((*ctx).status, STATUS_SUCCEEDED);
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// Octets a key lookup charges as decoded by a Base64 transform of its read.
const KEY_READ_DECODED: usize = 16;

/// A key manager's lookup that charges [`KEY_READ_DECODED`] to the
/// operation's Base64 output allowance, as a `KeyInfo` read decoding an
/// `EncryptedKey` does, and hands back the HMAC key of [`TAMPERED`].
unsafe extern "C" fn decoding_lookup(
    node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    // SAFETY: the read context the operation passes.
    if let Some(spent) = unsafe { crate::ffi::policy::spent((*ctx).reserved0) } {
        spent.set(crate::ffi::policy::Spent {
            base64_output: KEY_READ_DECODED,
            ..spent.get()
        });
    }
    // SAFETY: by this callback's contract.
    unsafe { recording_lookup(node, ctx) }
}

#[test]
fn a_key_read_and_the_signing_share_one_base64_allowance() {
    // The Base64 output limit is cumulative per operation: what the key read
    // decoded counts against the Base64 transform the core runs for a
    // reference, rather than the core starting a fresh allowance.
    own_process();
    // `MDEyMzQ1Njc4OWFiY2RlZg==` decodes to sixteen octets.
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#encoded\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object Id=\"encoded\">MDEyMzQ1Njc4OWFiY2RlZg==</Object></Signature>"
    );
    let decoded = 16;
    // SAFETY: the library, documents, a manager and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(decoding_lookup);
        let total = KEY_READ_DECODED + decoded;
        for (limit, signed) in [(total - 1, -1), (total, 0)] {
            crate::ffi::policy::republish(
                |_| {},
                |signing| signing.resources.max_base64_transform_output_bytes = limit,
            )
            .expect("the library policy compiles");
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
            assert_eq!(
                xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
                0
            );
            let ctx = xmlSecDSigCtxCreate(mngr);
            assert_eq!(
                xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)),
                signed,
                "{total} octets decoded under {limit}"
            );
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn an_ignored_manifest_reads_none_of_its_resources() {
    // The operation's policy ignores Manifests: their references are never
    // dereferenced, so an authentic signature signs and verifies while the
    // caller's callbacks open nothing its Manifest names.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object><Manifest><Reference URI=\"test:manifest\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue>AAAA</DigestValue></Reference></Manifest></Object>",
        "</Signature></Envelope>"
    );
    crate::ffi::policy::republish(
        |verification| {
            verification.manifest_processing = xml_sec::policy::ManifestProcessing::Ignore;
        },
        |signing| signing.manifest_processing = xml_sec::policy::ManifestProcessing::Ignore,
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        // The caller admits every reference URI type, so only the policy
        // decides what is read.
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        xmlSecDSigCtxDestroy(ctx);
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        assert_eq!(CONSTANT_OPENS.load(std::sync::atomic::Ordering::Relaxed), 0);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_manifest_the_policy_ignores_is_not_read() {
    // The policy ignores Manifests while the context's flag is unset: no
    // Manifest reference is parsed, so one with a DigestMethod nothing
    // implements does not fail an operation that never processes it.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object><Manifest><Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"urn:unimplemented-digest\"/>",
        "<DigestValue>AAAA</DigestValue></Reference></Manifest></Object>",
        "</Signature></Envelope>"
    );
    crate::ffi::policy::republish(
        |verification| {
            verification.manifest_processing = xml_sec::policy::ManifestProcessing::Ignore;
        },
        |signing| signing.manifest_processing = xml_sec::policy::ManifestProcessing::Ignore,
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*ctx).manifest_references), 0);
        xmlSecDSigCtxDestroy(ctx);
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), 0);
        assert_eq!((*ctx).status, STATUS_SUCCEEDED);
        assert_eq!(xmlSecPtrListGetSize(&raw mut (*ctx).manifest_references), 0);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_resource_past_its_limit_fails_the_verification() {
    // A resource read on demand passes the policy's aggregate limit: the
    // core treats an exhausted budget as a refusal of the whole operation,
    // so the call fails rather than completing with an invalid status.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::policy::republish(
            |verification| {
                verification.resources.max_external_resource_total_bytes = CONSTANT.len() - 1;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc)), -1);
        assert_eq!((*ctx).status, STATUS_UNKNOWN);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_reference_callback_reads_no_more_than_the_core_can_take() {
    // Octets the core charged without the C layer counting them (bytes the
    // caller added, a stylesheet's reads) narrow what a later Reference may
    // read: its callbacks read at most one octet past the core's remainder,
    // rather than up to the whole aggregate limit before the core refuses.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:supplied\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    let supplied: &[u8] = b"bytes the caller added to the context";
    let remainder = CONSTANT.len() / 2;
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        add_resource(ctx, c"test:supplied", supplied);
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::policy::republish(
            |verification| {
                verification.resources.max_external_resource_total_bytes =
                    supplied.len() + remainder;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        add_resource(ctx, c"test:supplied", supplied);
        assert_eq!(xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc)), -1);
        // The read reached the limit: one octet past the remainder, no
        // fewer (an open with no read) and no more.
        assert_eq!(
            CONSTANT_SENT.load(std::sync::atomic::Ordering::Relaxed),
            remainder + 1,
            "the callbacks served past a remainder of {remainder}"
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_signing_stylesheet_reads_no_more_than_the_references_read_first_leave() {
    // Signing reads every external Reference before the core runs, and the
    // core charges those octets only when it digests each one. A stylesheet
    // of an earlier Reference runs before that, so its callbacks read at most
    // one octet past what those reads left of the total, not up to the whole
    // total before the core refuses.
    own_process();
    let template = concat!(
        "<root><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
        "<Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
        "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">",
        "<xsl:output method=\"text\"/><xsl:template match=\"/\">",
        "<xsl:value-of select=\"count(document('test:names'))\"/>",
        "</xsl:template></xsl:stylesheet></Transform></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"
    );
    // What the Reference read first leaves of the total.
    let left = 10;
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        allow_stylesheet_file_reads();
        crate::ffi::policy::republish(
            |_| {},
            |signing| {
                signing.resources.max_external_resource_total_bytes = CONSTANT.len() + left;
            },
        )
        .expect("the library policy compiles");
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let root = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        assert_eq!(xmlSecDSigCtxSign(ctx, root), -1);
        assert_eq!(
            *CONSTANT_OPENED.lock().expect("opened URIs"),
            ["test:payload", "test:names"],
            "the Reference is read first, the stylesheet's resource after it"
        );
        // The stylesheet's read reached the limit: one octet past what was
        // left, no fewer (an open with no read) and no more.
        assert_eq!(
            CONSTANT_SENT.load(std::sync::atomic::Ordering::Relaxed),
            left + 1,
            "the stylesheet's callbacks served past {left} left"
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_reference_callback_after_a_key_read_reads_no_more_than_the_core_can_take() {
    // Octets the KeyInfo read spent narrow the core's policy, while the
    // callbacks are bounded by the operation's own ceiling: a Reference read
    // after both a key read and bytes the caller added reads at most one
    // octet past the core's remainder, not the key read's octets more.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"test:supplied\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference URI=\"test:payload\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"
    );
    let supplied: &[u8] = b"bytes the caller added to the context";
    let remainder = CONSTANT.len() / 2;
    // SAFETY: the library, a document, a manager, keys and contexts set up
    // and torn down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        serve_constant();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        add_resource(ctx, c"test:supplied", supplied);
        assert_eq!(xmlSecDSigCtxSign(ctx, xsDocGetRootElement(doc)), 0);
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::policy::republish(
            |verification| {
                verification.resources.max_external_resource_total_bytes =
                    KEY_READ_OCTETS + supplied.len() + remainder;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(charging_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        (*ctx).enabled_reference_uris = 0xFFFF;
        add_resource(ctx, c"test:supplied", supplied);
        assert_eq!(xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc)), -1);
        // The read reached the limit: one octet past the remainder, no
        // fewer (an open with no read) and no more.
        assert_eq!(
            CONSTANT_SENT.load(std::sync::atomic::Ordering::Relaxed),
            remainder + 1,
            "the callbacks served past a remainder of {remainder}"
        );
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// Lets a stylesheet read local files: the library's default block allows
/// its `ReadFile` check.
fn allow_stylesheet_file_reads() {
    crate::ffi::tests::set_default_check(
        xml_sec_libxslt::security::SecurityOption::ReadFile,
        Some(xml_sec_libxslt::security::SecurityCheck::Allow),
    );
}

/// Whether a resource opened under `test:broken` fails after its bytes.
static BROKEN_FAILS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Octets the faulty callbacks served, over every open: of `test:broken`
/// while it fails, of `test:names`, and of every other resource.
static FAULTY_SERVED: [std::sync::atomic::AtomicUsize; 3] = [
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
];

/// What [`FAULTY_SERVED`] holds, each counter then reset.
fn faulty_served() -> Served {
    let [broken, names, other] = FAULTY_SERVED
        .each_ref()
        .map(|served| served.swap(0, std::sync::atomic::Ordering::Relaxed));
    Served {
        broken,
        names,
        other,
    }
}

/// Octets the faulty callbacks served, by resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Served {
    /// Of `test:broken` while it fails.
    broken: usize,
    /// Of the stylesheet's `test:names`.
    names: usize,
    /// Of every other resource.
    other: usize,
}

impl Served {
    fn total(self) -> usize {
        self.broken + self.names + self.other
    }
}
/// Octets of [`CONSTANT`] the current open of the faulty callbacks served.
static FAULTY_SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Opens of `test:names` by the faulty callbacks, read or not.
static FAULTY_NAMES_OPENED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What [`FAULTY_NAMES_OPENED`] holds, then reset.
fn faulty_names_opened() -> usize {
    FAULTY_NAMES_OPENED.swap(0, std::sync::atomic::Ordering::Relaxed)
}

/// What the faulty callbacks serve under `test:names`, as long as [`CONSTANT`].
const FAULTY_NAMES: &[u8] = b"<names>one two three</names>";

/// Serves [`FAULTY_NAMES`] under `test:names` and [`CONSTANT`] under every
/// other URI; `test:broken` fails after its bytes while [`BROKEN_FAILS`] is
/// set. The context says which.
unsafe extern "C" fn faulty_open(uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    // SAFETY: the transform passes a NUL-terminated URI.
    let uri = unsafe { std::ffi::CStr::from_ptr(uri) };
    FAULTY_SENT.store(0, std::sync::atomic::Ordering::Relaxed);
    let breaks = uri == c"test:broken" && BROKEN_FAILS.load(std::sync::atomic::Ordering::Relaxed);
    if uri == c"test:names" {
        FAULTY_NAMES_OPENED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        FAULTY_NAMES.as_ptr().cast_mut().cast()
    } else if breaks {
        DETACHED_LATER.as_ptr().cast_mut().cast()
    } else {
        CONSTANT.as_ptr().cast_mut().cast()
    }
}

/// Reads what [`faulty_open`] chose, then fails when the open was a breaking
/// one.
unsafe extern "C" fn faulty_read(
    context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    let served = if context.cast_const() == FAULTY_NAMES.as_ptr().cast() {
        FAULTY_NAMES
    } else {
        CONSTANT
    };
    let sent = FAULTY_SENT.load(std::sync::atomic::Ordering::Relaxed);
    let rest = &served[sent..];
    if rest.is_empty() && context.cast_const() == DETACHED_LATER.as_ptr().cast() {
        return -1;
    }
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    FAULTY_SENT.store(sent + count, std::sync::atomic::Ordering::Relaxed);
    let counter = if context.cast_const() == DETACHED_LATER.as_ptr().cast() {
        0
    } else if context.cast_const() == FAULTY_NAMES.as_ptr().cast() {
        1
    } else {
        2
    };
    FAULTY_SERVED[counter].fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

/// The `<Reference>` of a stylesheet reading `test:names`.
const NAMES_REFERENCE: &str = concat!(
    "<Reference URI=\"\"><Transforms>",
    "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>",
    "<Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
    "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">",
    "<xsl:output method=\"text\"/><xsl:template match=\"/\">",
    "<xsl:value-of select=\"count(document('test:names'))\"/>",
    "</xsl:template></xsl:stylesheet></Transform></Transforms>",
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
    "<DigestValue/></Reference>"
);

/// A detached `<Reference>` to `uri`.
fn detached_reference(uri: &str) -> String {
    format!(
        "<Reference URI=\"{uri}\"><DigestMethod \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue/></Reference>"
    )
}

/// Sets the library up with the faulty callbacks and stylesheet file reads
/// allowed, and parses a signature template of `references`: the document
/// and its Signature.
///
/// # Safety
/// The caller owns the process's library state.
unsafe fn faulty_template(references: &str) -> (*mut Doc, *mut XmlNode) {
    let template = format!(
        "<root><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>\
         <CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         <SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\
         {references}</SignedInfo><SignatureValue/></Signature></root>"
    );
    // SAFETY: by the caller's contract.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        assert_eq!(
            crate::ffi::transforms::io::xmlSecIORegisterCallbacks(
                Some(detached_matches),
                Some(faulty_open),
                Some(faulty_read),
                Some(detached_close),
            ),
            0
        );
        allow_stylesheet_file_reads();
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let root = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        (doc, root)
    }
}

/// Runs `operation` on the Signature `root` with `supplied` bytes added,
/// under `limits` on `side`, a per-resource limit and a total, or the
/// default ones: its return value with the context's status and failure
/// reason, and the octets the faulty callbacks served.
///
/// # Safety
/// The library is set up as [`faulty_template`] does and `root` is live.
unsafe fn faulty_run(
    (operation, side): (
        unsafe extern "C" fn(*mut XmlSecDSigCtx, *mut XmlNode) -> std::ffi::c_int,
        Side,
    ),
    root: *mut XmlNode,
    supplied: Option<(&std::ffi::CStr, &[u8])>,
    limits: Option<(usize, usize)>,
) -> ((std::ffi::c_int, std::ffi::c_int, std::ffi::c_int), Served) {
    let limit = |resources: &mut xml_sec::policy::ResourcePolicy| {
        if let Some((each, total)) = limits {
            resources.max_external_resource_bytes = each;
            resources.max_external_resource_total_bytes = total;
        }
    };
    crate::ffi::policy::republish(
        |verification| {
            if side == Side::Verify {
                limit(&mut verification.resources);
            }
        },
        |signing| {
            if side == Side::Sign {
                limit(&mut signing.resources);
            }
        },
    )
    .expect("the library policy compiles");
    faulty_served();
    // SAFETY: by the caller's contract.
    unsafe {
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        if let Some((uri, bytes)) = supplied {
            add_resource(ctx, uri, bytes);
        }
        let returned = operation(ctx, root);
        let outcome = (returned, (*ctx).status, (*ctx).failure_reason);
        xmlSecDSigCtxDestroy(ctx);
        (outcome, faulty_served())
    }
}

/// Tears down the library state [`faulty_template`] set up.
///
/// # Safety
/// As [`faulty_template`].
unsafe fn faulty_teardown(doc: *mut Doc) {
    BROKEN_FAILS.store(false, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: by the caller's contract.
    unsafe {
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_failed_references_octets_and_a_stylesheets_reads_share_the_total() {
    // A Reference whose callbacks fail after serving octets leaves them
    // spent though the core charged nothing, and a stylesheet's reads are
    // charged by the core alone: every later read, a Reference's or the
    // stylesheet's, stays within what all of them left of the total, and a
    // read refused for it ends the operation's reads and fails it.
    own_process();
    let references = format!(
        "{}{}{NAMES_REFERENCE}",
        detached_reference("test:broken"),
        detached_reference("test:payload")
    );
    let len = CONSTANT.len();
    assert_eq!(FAULTY_NAMES.len(), len);
    let verify = (xmlSecDSigCtxVerify as _, Side::Verify);
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        assert_eq!(faulty_run(sign, root, None, None).0.0, 0);
        BROKEN_FAILS.store(true, std::sync::atomic::Ordering::Relaxed);
        // The failed octets leave the per-resource limit whole: under a
        // total far above all three reads, each later read takes its whole
        // resource though the limit on one, the 32-octet key's, is below
        // twice its length. The failed Reference fails the verification.
        let (outcome, served) = faulty_run(verify, root, None, Some((32, 10 * len)));
        assert_eq!(outcome, (0, STATUS_INVALID, FAILURE_REFERENCE));
        let whole = Served {
            broken: len,
            names: len,
            other: len,
        };
        assert_eq!(served, whole);
        // Ten octets left for the stylesheet: it reads one past them, and
        // that refusal, the last read, fails the operation.
        let total = 2 * len + 10;
        let ((status, ..), served) = faulty_run(verify, root, None, Some((total, total)));
        assert_eq!((status, served.names), (-1, 11), "{served:?}");
        assert_eq!(served.total(), 2 * len + 11);
        // Ten octets left for the payload: it reads one past them, and the
        // stylesheet after that refusal reads nothing.
        let total = len + 10;
        let ((status, ..), served) = faulty_run(verify, root, None, Some((total, total)));
        assert_eq!(
            (status, served),
            (
                -1,
                Served {
                    broken: len,
                    names: 0,
                    other: 11,
                }
            )
        );
        faulty_teardown(doc);
    }
}

#[test]
fn supplied_bytes_fit_what_a_failed_reads_octets_leave() {
    // Bytes the caller supplied for a Reference are held to what the
    // operation's reads left of the total, the octets of a failed read the
    // core never charged included: past it they are refused, and the
    // refusal fails the operation.
    own_process();
    let supplied = [0x55; 50];
    let references = format!(
        "{}{}",
        detached_reference("test:broken"),
        detached_reference("test:supplied")
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let added = Some((c"test:supplied", supplied.as_slice()));
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        assert_eq!(faulty_run(sign, root, added, None).0.0, 0);
        BROKEN_FAILS.store(true, std::sync::atomic::Ordering::Relaxed);
        let verify = (xmlSecDSigCtxVerify as _, Side::Verify);
        // The supplied bytes fit the total alone, not beside the failed
        // read's octets.
        let total = CONSTANT.len() + supplied.len() - 1;
        let ((status, ..), served) = faulty_run(verify, root, added, Some((total, total)));
        assert_eq!((status, served.broken), (-1, CONSTANT.len()));
        // With room for both, the failed Reference alone fails it.
        let (outcome, _) = faulty_run(verify, root, added, Some((total + 1, total + 1)));
        assert_eq!(outcome, (0, STATUS_INVALID, FAILURE_REFERENCE));
        faulty_teardown(doc);
    }
}

#[test]
fn a_context_read_limit_fails_the_verification_without_a_core_overrun() {
    // The context's uriReadBytesLimit, narrower than what the core offers,
    // stops a Reference's read one octet past it: the verification fails as
    // libxmlsec1's does, reporting that limit, and the core is told only the
    // octets transferred, so it reports no overrun of its own allowance.
    own_process();
    let references = format!(
        "{}{}",
        detached_reference("test:payload"),
        detached_reference("test:other")
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        assert_eq!(faulty_run(sign, root, None, None).0.0, 0);
        crate::ffi::policy::republish(|_| {}, |_| {}).expect("the library policy compiles");
        faulty_served();
        let ((returned, served), reasons) = reported(|| {
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).enabled_reference_uris = 0xFFFF;
            (*ctx).transform_ctx.uri_read_bytes_limit = 4;
            let returned = xmlSecDSigCtxVerify(ctx, root);
            xmlSecDSigCtxDestroy(ctx);
            (returned, faulty_served())
        });
        assert_eq!((returned, served.other), (-1, 5), "{served:?} {reasons:?}");
        let messages = reported_messages();
        assert!(
            messages
                .iter()
                .any(|message| message.contains("uriReadBytesLimit")),
            "{messages:?}"
        );
        assert!(
            !messages
                .iter()
                .any(|message| message.contains("external resource bytes")),
            "{messages:?}"
        );
        faulty_teardown(doc);
    }
}

#[test]
fn a_context_read_limit_reports_no_overrun_for_a_reference_it_did_not_read() {
    // The first Reference is offered nine octets and the context's
    // uriReadBytesLimit of four stops it after five; the second is offered
    // the four left, and the recorded refusal keeps its read from starting.
    // That Reference transferred nothing, so the core is told nothing and
    // reports no overrun of its own total for it.
    own_process();
    let references = format!(
        "{}{}",
        detached_reference("test:payload"),
        detached_reference("test:other")
    );
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        assert_eq!(faulty_run(sign, root, None, None).0.0, 0);
        crate::ffi::policy::republish(
            |verification| {
                // Room for the 32-octet HMAC key file; the total makes the
                // offers nine and four.
                verification.resources.max_external_resource_bytes = 32;
                verification.resources.max_external_resource_total_bytes = 9;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        faulty_served();
        let ((returned, served), _) = reported(|| {
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).enabled_reference_uris = 0xFFFF;
            (*ctx).transform_ctx.uri_read_bytes_limit = 4;
            let returned = xmlSecDSigCtxVerify(ctx, root);
            xmlSecDSigCtxDestroy(ctx);
            (returned, faulty_served())
        });
        assert_eq!((returned, served.other), (-1, 5), "{served:?}");
        let messages = reported_messages();
        assert!(
            messages
                .iter()
                .any(|message| message.contains("uriReadBytesLimit")),
            "{messages:?}"
        );
        assert!(
            !messages
                .iter()
                .any(|message| message.contains("external resource bytes")),
            "{messages:?}"
        );
        faulty_teardown(doc);
    }
}

#[test]
fn a_context_read_limit_ends_the_stylesheets_reads() {
    // A Reference read the context's uriReadBytesLimit refused ends the
    // operation's reads, as a refusal of the core's own limits does: a later
    // Reference's stylesheet asks no callback for its document.
    own_process();
    let references = format!("{}{NAMES_REFERENCE}", detached_reference("test:payload"));
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        assert_eq!(faulty_run(sign, root, None, None).0.0, 0);
        crate::ffi::policy::republish(|_| {}, |_| {}).expect("the library policy compiles");
        faulty_served();
        faulty_names_opened();
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).sign_key = hmac_key(ctx);
        (*ctx).enabled_reference_uris = 0xFFFF;
        (*ctx).transform_ctx.uri_read_bytes_limit = 4;
        let returned = xmlSecDSigCtxVerify(ctx, root);
        xmlSecDSigCtxDestroy(ctx);
        let served = faulty_served();
        assert_eq!(
            (returned, served.other, served.names),
            (-1, 5, 0),
            "{served:?}"
        );
        // Not opened at all: an open can act on the caller's side even when
        // nothing is read.
        assert_eq!(faulty_names_opened(), 0);
        faulty_teardown(doc);
    }
}

#[test]
fn a_signing_stylesheet_reads_within_the_supplied_and_read_references() {
    // Signing reads the Reference callbacks before the core runs and the
    // core charges a supplied Reference when it digests it: a stylesheet of
    // a Reference between them reads within what both leave of the total,
    // each counted once.
    own_process();
    let supplied = [0x55; 28];
    let references = format!(
        "{}{NAMES_REFERENCE}{}",
        detached_reference("test:supplied"),
        detached_reference("test:payload")
    );
    let left = 10;
    // SAFETY: the library, a document, keys and contexts set up and torn
    // down here, on this thread alone.
    unsafe {
        let (doc, root) = faulty_template(&references);
        let added = Some((c"test:supplied", supplied.as_slice()));
        let sign = (xmlSecDSigCtxSign as _, Side::Sign);
        let total = supplied.len() + CONSTANT.len() + left;
        let ((status, ..), served) = faulty_run(sign, root, added, Some((total, total)));
        assert_eq!(status, -1);
        assert_eq!(
            served,
            Served {
                broken: 0,
                names: left + 1,
                other: CONSTANT.len(),
            }
        );
        faulty_teardown(doc);
    }
}

/// A key manager's lookup that republishes snapshots refusing any
/// canonicalization longer than sixteen octets while it answers, then hands
/// back the HMAC key of [`TAMPERED`].
unsafe extern "C" fn narrowing_lookup(
    node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    crate::ffi::policy::republish(
        |verification| verification.resources.max_canonicalized_bytes = 16,
        |signing| signing.resources.max_canonicalized_bytes = 16,
    )
    .expect("the library policy compiles");
    // SAFETY: by this callback's contract.
    unsafe { recording_lookup(node, ctx) }
}

#[test]
fn the_kept_signed_info_is_canonicalized_under_the_operations_revision() {
    // A republish while the key is looked up takes effect for later
    // operations: this signing keeps the revision it began with, for the
    // core's run and for the SignedInfo it keeps for the caller alike.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: the library, a document, a manager and a context set up and
    // torn down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(narrowing_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        (*ctx).flags |= FLAGS_STORE_SIGNATURE | FLAGS_STORE_SIGNEDINFO_REFERENCES;
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        let kept = crate::ffi::transforms::builtin::xmlSecTransformMemBufGetBuffer(
            (*ctx).pre_sign_mem_buf_method,
        );
        assert!(
            crate::ffi::buffer::xmlSecBufferGetSize(kept) > 16,
            "the whole SignedInfo was kept"
        );
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// A key manager's lookup that republishes snapshots admitting only
/// SHA-512 digests while it answers, then hands back the HMAC key of
/// [`TAMPERED`].
unsafe extern "C" fn digest_narrowing_lookup(
    node: *mut XmlNode,
    ctx: *mut crate::ffi::keyinfo::XmlSecKeyInfoCtx,
) -> *mut crate::ffi::keys::XmlSecKey {
    let only_sha512 = || {
        Some(std::collections::BTreeSet::from([
            xml_sec::xmldsig::DigestAlgorithm::Sha512,
        ]))
    };
    crate::ffi::policy::republish(
        |verification| verification.digest_algorithms = only_sha512(),
        |signing| signing.digest_algorithms = only_sha512(),
    )
    .expect("the library policy compiles");
    // SAFETY: by this callback's contract.
    unsafe { recording_lookup(node, ctx) }
}

#[test]
fn references_read_after_the_key_keep_the_operations_revision() {
    // The references are read after the key is looked up; a republish during
    // that lookup, here one refusing their SHA-256 digest, takes effect for
    // later operations, not for this one's references.
    own_process();
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: the library, a document, a manager and a context set up and
    // torn down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let mngr = crate::ffi::keysmngr::xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(digest_narrowing_lookup);
        let ctx = xmlSecDSigCtxCreate(mngr);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        xmlSecDSigCtxDestroy(ctx);
        crate::ffi::keysmngr::xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn references_beyond_the_policy_limit_are_refused_before_their_contexts_exist() {
    // An untrusted signature names more references than the operation
    // admits: the read stops at the limit instead of building a context and
    // a transform chain for every one and leaving the refusal to the core.
    own_process();
    let reference = concat!(
        "<Reference URI=\"#data\"><Transforms>",
        "<Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms>",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue>AAAA</DigestValue></Reference>"
    );
    let document = format!(
        "{}{}{}{}{}",
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>\
         <Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>\
         <CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         <SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        reference,
        reference,
        "</SignedInfo><SignatureValue>AAAA</SignatureValue>",
        "</Signature></Envelope>"
    );
    crate::ffi::policy::republish(
        |verification| verification.resources.max_references = 1,
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsReadMemory(
            document.as_ptr().cast(),
            i32::try_from(document.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let secret = b"secret-of-thirty-two-octets-long";
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::hmac(),
                key.cast(),
                secret.as_ptr(),
                secret.len(),
                (&raw mut (*ctx).key_info_read_ctx).cast(),
            ),
            0
        );
        (*ctx).sign_key = key;
        assert_eq!(xmlSecDSigCtxVerify(ctx, signature), -1);
        assert_eq!(
            crate::ffi::list::xmlSecPtrListGetSize(&raw mut (*ctx).signed_info_references),
            1
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn a_contexts_max_references_counts_signed_info_and_manifests_together() {
    // libxmlsec1's maxReferences bounds the references of one context's
    // operations, SignedInfo's and its Manifests' together: the count itself
    // passes, one below refuses as that limit, zero lifts it and still leaves
    // the policy's bound. A listing before the signing takes nothing from it.
    own_process();
    let template = concat!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference URI=\"#m\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "<Object><Manifest Id=\"m\">",
        "<Reference URI=\"#o\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference>",
        "<Reference URI=\"#o\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></Manifest></Object><Object Id=\"o\">data</Object></Signature>"
    );
    // Signs a fresh template under `limit`, after a listing if `list`.
    let sign = |limit: usize, list: bool| {
        // SAFETY: a document, a key and a context set up and torn down here.
        unsafe {
            let doc = xsReadMemory(
                template.as_ptr().cast(),
                i32::try_from(template.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
            assert_eq!(
                xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
                0
            );
            let root = xsDocGetRootElement(doc);
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            (*ctx).sign_key = hmac_key(ctx);
            (*ctx).max_references = limit;
            if list {
                assert_eq!(listed_resources(ctx, root), []);
                assert_eq!((*ctx).cur_references, 0, "a listing counts nothing");
            }
            let (signed, reasons) = reported(|| xmlSecDSigCtxSign(ctx, root));
            let counted = (*ctx).cur_references;
            xmlSecDSigCtxDestroy(ctx);
            xsFreeDoc(doc);
            (signed, reasons, counted)
        }
    };
    // SAFETY: the library set up and torn down here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
    }
    let over = crate::ffi::errors::R_MAX_REFERENCES;
    assert_eq!(sign(3, true), (0, vec![], 3));
    assert_eq!(sign(0, true), (0, vec![], 3));
    let (signed, reasons, counted) = sign(2, false);
    assert_eq!(signed, -1);
    assert_eq!(counted, 2, "the refused reference is not counted");
    assert_eq!(reasons.first(), Some(&over), "{reasons:?}");
    assert_eq!(
        reported_messages().first().map(String::as_str),
        Some("cur=3;max=2")
    );
    crate::ffi::policy::republish(|_| {}, |signing| signing.resources.max_references = 2)
        .expect("the library policy compiles");
    let (signed, reasons, _) = sign(0, false);
    assert_eq!(signed, -1, "zero lifts only the context's own limit");
    assert!(!reasons.contains(&over), "{reasons:?}");
    // SAFETY: as above.
    unsafe {
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

#[test]
fn status_and_failure_strings_are_libxmlsec1s() {
    // The strings applications print and compare.
    assert_eq!(status_string(STATUS_SUCCEEDED), c"OK");
    assert_eq!(status_string(STATUS_INVALID), c"FAILED");
    assert_eq!(status_string(STATUS_UNKNOWN), c"ERROR");
    assert_eq!(status_string(42), c"ERROR");
    assert_eq!(failure_string(FAILURE_REFERENCE), c"REFERENCE");
    assert_eq!(failure_string(FAILURE_SIGNATURE), c"SIGNATURE");
    assert_eq!(failure_string(FAILURE_KEY_NOT_FOUND), c"KEY-NOT-FOUND");
    assert_eq!(failure_string(FAILURE_UNKNOWN), c"UNKNOWN");
    assert_eq!(failure_string(-1), c"UNKNOWN");
}

/// Opens a C stream that writes to `path`.
fn open_for_writing(path: &std::path::Path) -> std::io::Result<*mut libc::FILE> {
    #[cfg(not(windows))]
    let stream = {
        // The path's own bytes: a Unix temporary directory need not be UTF-8.
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: both strings are NUL-terminated.
        unsafe { libc::fopen(name.as_ptr(), c"wb".as_ptr()) }
    };
    #[cfg(windows)]
    let stream = {
        use std::os::windows::ffi::OsStrExt;
        // `fopen` reads a name in the system code page; the C runtime's wide
        // variant, which `libc` does not declare, takes the native one.
        unsafe extern "C" {
            fn _wfopen(name: *const u16, mode: *const u16) -> *mut libc::FILE;
        }
        let wide = |text: &std::ffi::OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
        let (name, mode) = (wide(path.as_os_str()), wide("wb".as_ref()));
        // SAFETY: both strings are NUL-terminated.
        unsafe { _wfopen(name.as_ptr(), mode.as_ptr()) }
    };
    if stream.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stream)
}

/// What `dump` writes to a C stream.
fn dumped(dump: impl FnOnce(*mut c_void)) -> std::io::Result<String> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("dump");
    let stream = open_for_writing(&path)?;
    dump(stream.cast());
    // SAFETY: the stream opened above, closed once.
    if unsafe { libc::fclose(stream) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::fs::read_to_string(path)
}

/// Asserts that `text` has `parts` in this order.
fn assert_in_order(text: &str, parts: &[&str]) {
    let mut rest = text;
    for part in parts {
        let Some((_, after)) = rest.split_once(part) else {
            panic!("no {part:?} in the rest of the dump:\n{rest}\nof:\n{text}");
        };
        rest = after;
    }
}

/// `bytes` as the dumps print a buffer: lowercase hexadecimal, a line break
/// after every 32 octets.
fn hex_lines(bytes: &[u8]) -> String {
    let mut text = String::new();
    for line in bytes.chunks(32) {
        for byte in line {
            for digit in [byte >> 4, byte & 0xf] {
                text.push(char::from_digit(digit.into(), 16).expect("a hexadecimal digit"));
            }
        }
        if line.len() == 32 {
            text.push('\n');
        }
    }
    text
}

/// The octets of a buffer a context keeps.
///
/// # Safety
/// `buffer` is null or a live buffer.
unsafe fn kept_bytes(buffer: *mut XmlSecBuffer) -> Vec<u8> {
    assert!(!buffer.is_null(), "the context keeps the buffer");
    // SAFETY: a live buffer by the caller's contract.
    unsafe {
        std::slice::from_raw_parts(
            xmlSecBufferGetData(buffer),
            crate::ffi::buffer::xmlSecBufferGetSize(buffer),
        )
        .to_vec()
    }
}

/// A document signed with an HMAC key and the context that signed it, keeping
/// the signed and the digested octets.
///
/// # Safety
/// The library is started; the caller releases both.
unsafe fn signed_keeping_octets() -> (*mut Doc, *mut XmlSecDSigCtx) {
    let template = concat!(
        "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"sig\"><SignedInfo>",
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>",
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>",
        "<Reference Id=\"ref\" Type=\"urn:type\" URI=\"#data\">",
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<DigestValue/></Reference></SignedInfo><SignatureValue/>",
        "</Signature></Envelope>"
    );
    // SAFETY: a document, a key and a context created here, by the caller's
    // contract.
    unsafe {
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            i32::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            xmlSecAddIDsWithNs(doc, std::ptr::null_mut(), ids.as_ptr(), std::ptr::null()),
            0
        );
        let signature = xmlSecFindNode(
            xsDocGetRootElement(doc),
            c"Signature".as_ptr().cast(),
            c"http://www.w3.org/2000/09/xmldsig#".as_ptr().cast(),
        );
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).flags = FLAGS_STORE_SIGNATURE | FLAGS_STORE_SIGNEDINFO_REFERENCES;
        (*ctx).sign_key = hmac_key(ctx);
        assert_eq!(xmlSecDSigCtxSign(ctx, signature), 0);
        (doc, ctx)
    }
}

#[test]
fn a_dump_is_titled_by_the_operation_the_context_ran() -> std::io::Result<()> {
    // As libxmlsec1 master titles them: a context that ran neither operation
    // is an unknown one, not a verification, and so are its references.
    own_process();
    for (operation, title, element, reference_title, reference_element) in [
        (
            OPERATION_SIGN,
            "= SIGNATURE CONTEXT\n",
            "SignatureContext",
            "= REFERENCE CALCULATION CONTEXT\n",
            "ReferenceCalculationContext",
        ),
        (
            OPERATION_VERIFY,
            "= VERIFICATION CONTEXT\n",
            "VerificationContext",
            "= REFERENCE VERIFICATION CONTEXT\n",
            "ReferenceVerificationContext",
        ),
        (
            0,
            "= UNKNOWN CONTEXT\n",
            "UnknownContext",
            "= UNKNOWN CONTEXT\n",
            "UnknownContext",
        ),
    ] {
        // SAFETY: contexts created and destroyed here, dumped to live
        // streams.
        unsafe {
            let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
            let reference = xmlSecDSigReferenceCtxCreate(ctx, ORIGIN_SIGNED_INFO);
            (*ctx).operation = operation;
            for (text, title) in [
                (dumped(|stream| xmlSecDSigCtxDebugDump(ctx, stream))?, title),
                (
                    dumped(|stream| xmlSecDSigReferenceCtxDebugDump(reference, stream))?,
                    reference_title,
                ),
            ] {
                assert!(text.starts_with(title), "{operation}: {text}");
            }
            for (text, element) in [
                (
                    dumped(|stream| xmlSecDSigCtxDebugXmlDump(ctx, stream))?,
                    element,
                ),
                (
                    dumped(|stream| xmlSecDSigReferenceCtxDebugXmlDump(reference, stream))?,
                    reference_element,
                ),
            ] {
                assert!(
                    text.starts_with(&format!("<{element} status=\"ERROR\"")),
                    "{operation}: {text}"
                );
                assert!(
                    text.ends_with(&format!("</{element}>\n")),
                    "{operation}: {text}"
                );
            }
            (*ctx).operation = 0;
            xmlSecDSigReferenceCtxDestroy(reference);
            xmlSecDSigCtxDestroy(ctx);
        }
    }
    Ok(())
}

#[test]
fn a_list_of_transforms_is_dumped_one_to_a_line() -> std::io::Result<()> {
    // SAFETY: a context and its list created and destroyed here; the klass
    // is static and the dump goes to a live stream.
    unsafe {
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let klass = super::super::transforms::builtin::xmlSecTransformBase64GetKlass();
        assert_eq!(xmlSecDSigCtxEnableReferenceTransform(ctx, klass), 0);
        assert_eq!(xmlSecDSigCtxEnableReferenceTransform(ctx, klass), 0);
        let text = dumped(|stream| {
            super::super::transforms::xmlSecTransformIdListDebugXmlDump(
                (*ctx).enabled_reference_transforms,
                stream,
            );
        })?;
        xmlSecDSigCtxDestroy(ctx);
        assert_eq!(
            text,
            concat!(
                "<TransformIdsList>\n",
                "<TransformId name=\"base64\" />\n",
                "<TransformId name=\"base64\" />\n",
                "</TransformIdsList>\n"
            )
        );
    }
    Ok(())
}

#[test]
fn a_signed_contexts_dumps_show_what_it_holds() -> std::io::Result<()> {
    // Both forms print the attributes read from the document, the methods,
    // the key, the reference counts and, when the context keeps them, the
    // octets that were signed and digested, in libxmlsec1 master's order.
    own_process();
    // SAFETY: the library, a document, a key and a context set up and torn
    // down here, on this thread alone; the dumps go to live streams.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let (doc, ctx) = signed_keeping_octets();
        let reference = xmlSecPtrListGetItem(&raw mut (*ctx).signed_info_references, 0)
            .cast::<XmlSecDSigReferenceCtx>();
        let signed = kept_bytes(xmlSecDSigCtxGetPreSignBuffer(ctx));
        assert!(signed.starts_with(b"<SignedInfo "));
        let digested = kept_bytes(xmlSecDSigReferenceCtxGetPreDigestBuffer(reference));
        assert_eq!(
            digested,
            b"<Data xmlns=\"urn:envelope\" Id=\"data\">payload</Data>"
        );
        let value = hex_lines(&kept_bytes((*ctx).result));
        let digest = hex_lines(&kept_bytes((*reference).result));
        let signed = hex_lines(&signed);
        let digested = hex_lines(&digested);

        let text = dumped(|stream| xmlSecDSigCtxDebugDump(ctx, stream))?;
        assert_in_order(
            &text,
            &[
                "= SIGNATURE CONTEXT\n== Status: OK\n== Failure reason: UNKNOWN\n",
                "== flags: 0x0000000a\n== flags2: 0x00000000\n",
                "== enabled reference uris: 0x00000003\n== Id: \"sig\"\n",
                "== Key Info Read Ctx:\n",
                "== Key Info Write Ctx:\n",
                "== Signature Transform Ctx:\n",
                "== Signature Method:\n",
                "hmac-sha256",
                "== Signature Key:\n",
                "== References (cur/max): 1/10\n",
                "== SignedInfo References List:\n=== list size: 1\n",
                "= REFERENCE CALCULATION CONTEXT\n== Status: OK\n",
                "== Id: \"ref\"\n== URI: \"#data\"\n== Type: \"urn:type\"\n",
                "== Reference Transform Ctx:\n",
                "== Digest Method:\n",
                "sha256",
                &format!("== Result - start buffer:\n{digest}\n== Result - end buffer:\n"),
                &format!(
                    "== PreDigest data - start buffer:\n{digested}\n== PreDigest data - end buffer:\n"
                ),
                "== Manifest References List:\n=== list size: 0\n",
                &format!("== Result - start buffer:\n{value}\n== Result - end buffer:\n"),
                &format!(
                    "== PreSign data - start buffer:\n{signed}\n== PreSign data - end buffer:\n"
                ),
            ],
        );

        let xml = dumped(|stream| xmlSecDSigCtxDebugXmlDump(ctx, stream))?;
        assert_in_order(
            &xml,
            &[
                "<SignatureContext status=\"OK\" failureReason=\"UNKNOWN\">\n",
                "<Flags>0000000a</Flags>\n<Flags2>00000000</Flags2>\n",
                "<EnabledReferenceUris>0x00000003</EnabledReferenceUris>\n<Id>sig</Id>\n",
                "<KeyInfoReadCtx>\n",
                "</KeyInfoReadCtx>\n<KeyInfoWriteCtx>\n",
                "</KeyInfoWriteCtx>\n<SignatureTransformCtx>\n",
                // A transform without a URI, as a missing string is printed.
                "<Transform name=\"membuf-transform\" href=\"NULL\" />\n",
                "</SignatureTransformCtx>\n<SignatureMethod>\n",
                "hmac-sha256",
                "</SignatureMethod>\n<SignatureKey>\n",
                "</SignatureKey>\n<References cur=\"1\" max=\"10\" />\n",
                "<SignedInfoReferences>\n<List size=\"1\">\n",
                "<ReferenceCalculationContext status=\"OK\">\n",
                "<Id>ref</Id>\n<URI>#data</URI>\n<Type>urn:type</Type>\n",
                "<ReferenceTransformCtx>\n",
                "</ReferenceTransformCtx>\n<DigestMethod>\n",
                "sha256",
                &format!("</DigestMethod>\n<Result>{digest}</Result>\n"),
                &format!("<PreDigestData>{digested}</PreDigestData>\n"),
                "</ReferenceCalculationContext>\n</List>\n</SignedInfoReferences>\n",
                "<ManifestReferences>\n<List size=\"0\">\n</List>\n</ManifestReferences>\n",
                &format!("<Result>\n{value}\n</Result>\n"),
                &format!("<PreSignData>\n{signed}\n</PreSignData>\n</SignatureContext>\n"),
            ],
        );
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
    Ok(())
}

#[test]
fn a_created_context_has_libxmlsec1s_defaults_and_finalizes_to_zero() {
    // SAFETY: a context created and destroyed here; a stack context
    // initialized and finalized here.
    unsafe {
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null());
        let context = &*ctx;
        // The empty and the same-document URI.
        assert_eq!(context.enabled_reference_uris, 0x0003);
        assert_eq!(context.key_info_read_ctx.mode, MODE_READ);
        assert_eq!(context.key_info_write_ctx.mode, MODE_WRITE);
        assert_eq!(context.key_info_write_ctx.key_req.key_type, TYPE_PUBLIC);
        assert_eq!(context.status, STATUS_UNKNOWN);
        assert_eq!((context.max_references, context.cur_references), (10, 0));
        assert!(xmlSecDSigCtxGetPreSignBuffer(ctx).is_null());
        xmlSecDSigCtxDestroy(ctx);

        let mut stack = std::mem::MaybeUninit::<XmlSecDSigCtx>::uninit();
        assert_eq!(
            xmlSecDSigCtxInitialize(stack.as_mut_ptr(), std::ptr::null_mut()),
            0
        );
        xmlSecDSigCtxFinalize(stack.as_mut_ptr());
        let bytes =
            std::slice::from_raw_parts(stack.as_ptr().cast::<u8>(), size_of::<XmlSecDSigCtx>());
        assert!(bytes.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn enabling_transforms_needs_a_klass_and_a_fresh_context() {
    // SAFETY: a context created and destroyed here; the klass is static.
    unsafe {
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        let klass = super::super::transforms::builtin::xmlSecTransformBase64GetKlass();
        assert_eq!(xmlSecDSigCtxEnableReferenceTransform(ctx, klass), 0);
        assert_eq!(xmlSecDSigCtxEnableSignatureTransform(ctx, klass), 0);
        assert_eq!(
            xmlSecDSigCtxEnableReferenceTransform(ctx, std::ptr::null()),
            -1
        );
        // libxmlsec1 asserts an unknown status: an operation that ran set
        // it, whether or not it kept a result, and fixed the transforms.
        (*ctx).status = STATUS_INVALID;
        assert_eq!(xmlSecDSigCtxEnableReferenceTransform(ctx, klass), -1);
        assert_eq!(xmlSecDSigCtxEnableSignatureTransform(ctx, klass), -1);
        xmlSecDSigCtxDestroy(ctx);
    }
}

#[test]
fn a_reference_context_inherits_the_signature_contexts_settings() {
    // SAFETY: contexts created and destroyed here.
    unsafe {
        let ctx = xmlSecDSigCtxCreate(std::ptr::null_mut());
        (*ctx).flags = FLAGS_USE_VISA3D_HACK | FLAGS_ALLOW_EMPTY_INPUT_DSIG;
        (*ctx).enabled_reference_uris = 0x0004;
        let mut marker = 7_u8;
        (*ctx).user_data = (&raw mut marker).cast();
        let reference = xmlSecDSigReferenceCtxCreate(ctx, ORIGIN_MANIFEST);
        assert!(!reference.is_null());
        let context = &*reference;
        assert_eq!(context.origin, ORIGIN_MANIFEST);
        assert_eq!(context.transform_ctx.enabled_uris, 0x0004);
        assert_eq!(context.transform_ctx.user_data, (&raw mut marker).cast());
        assert_eq!(
            context.transform_ctx.flags,
            TRANSFORMCTX_VISA3D | FLAGS_ALLOW_EMPTY_INPUT
        );
        assert!(xmlSecDSigReferenceCtxGetPreDigestBuffer(reference).is_null());
        xmlSecDSigReferenceCtxDestroy(reference);
        xmlSecDSigCtxDestroy(ctx);
    }
}
