//! The HMAC klasses enforce the library policy of their operation when a key
//! is set: the method, the secret length and the output length. A test that
//! republishes the library policy runs in a process of its own, so no other
//! test observes its snapshot.

use std::ffi::c_int;

use crate::ffi::tests::own_process;

use super::super::super::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize, xmlSecBufferSetData};
use super::super::super::keys::{xmlSecKeyCreate, xmlSecKeyDestroy, xmlSecKeySetValue};
use super::super::super::keysdata::{xmlSecKeyDataBinaryValueGetBuffer, xmlSecKeyDataCreate};
use super::super::super::policy;
use super::super::super::symkeys;
use super::super::ctx::{
    xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxCreate, xmlSecTransformCtxCreateAndAppend,
    xmlSecTransformCtxDestroy,
};
use super::super::{
    OPERATION_SIGN, OPERATION_VERIFY, STATUS_OK, xmlSecTransformSetKey, xmlSecTransformVerify,
};
use super::{hmac_sha256, read_node, xmlSecTransformHmacSetMinOutputBitsSize};
use xml_sec::xmldsig::SignatureAlgorithm;
use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc, xsReadMemory};

/// `setKey` of an HMAC-SHA256 transform of `operation` with `secret`.
fn set_key(operation: c_int, secret: &[u8]) -> c_int {
    // SAFETY: every object is created and released here.
    unsafe {
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecBufferSetData(
                xmlSecKeyDataBinaryValueGetBuffer(data),
                secret.as_ptr(),
                secret.len()
            ),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = operation;
        let result = xmlSecTransformSetKey(transform, key.cast());
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        result
    }
}

#[test]
fn a_secret_below_the_policy_minimum_is_refused() {
    // The policy's minimum HMAC key length holds for both operations; a
    // compliant secret is accepted.
    for operation in [OPERATION_SIGN, OPERATION_VERIFY] {
        assert_eq!(set_key(operation, &[0x42]), -1, "operation {operation}");
        assert_eq!(set_key(operation, &[0x42; 32]), 0, "operation {operation}");
    }
}

#[test]
fn a_method_the_policy_excludes_is_refused() {
    // The method must be admitted by the policy of the operation, as for the
    // asymmetric signature methods.
    own_process();
    let without = |methods: &mut Option<std::collections::BTreeSet<SignatureAlgorithm>>| {
        if let Some(methods) = methods {
            methods.remove(&SignatureAlgorithm::HmacSha256);
        }
    };
    policy::republish(
        |verification| without(&mut verification.signature_algorithms),
        |signing| without(&mut signing.signature_algorithms),
    )
    .expect("the library policy compiles");
    for operation in [OPERATION_SIGN, OPERATION_VERIFY] {
        assert_eq!(set_key(operation, &[0x42; 32]), -1, "operation {operation}");
    }
}

#[test]
fn an_hmac_key_under_an_expired_policy_is_refused() {
    // A snapshot whose authorized lifetime has ended admits no key, as a core
    // operation checks the lifetime at entry.
    own_process();
    crate::ffi::tests::end_signature_authorization();
    for operation in [OPERATION_SIGN, OPERATION_VERIFY] {
        assert_eq!(set_key(operation, &[0x42; 32]), -1, "operation {operation}");
    }
}

/// An HMAC-SHA256 key holding `secret`.
///
/// # Safety
/// The caller destroys the key.
unsafe fn hmac_key(secret: &[u8]) -> *mut super::super::super::keys::XmlSecKey {
    // SAFETY: a klass of the built-in table; the key adopts the data.
    unsafe {
        let key = xmlSecKeyCreate();
        let data = xmlSecKeyDataCreate(symkeys::hmac());
        assert_eq!(
            xmlSecBufferSetData(
                xmlSecKeyDataBinaryValueGetBuffer(data),
                secret.as_ptr(),
                secret.len()
            ),
            0
        );
        assert_eq!(xmlSecKeySetValue(key, data), 0);
        key
    }
}

#[test]
fn a_finished_mac_keeps_its_key() {
    // Once the MAC has run, its result belongs to the key it ran with: a
    // second key is refused, as libxmlsec1 refuses a key for an initialized
    // context.
    // SAFETY: every object is created and released here.
    unsafe {
        let (first, second) = (hmac_key(&[0x42; 32]), hmac_key(&[0x43; 32]));
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = OPERATION_SIGN;
        assert_eq!(xmlSecTransformSetKey(transform, first.cast()), 0);
        assert_eq!(xmlSecTransformCtxBinaryExecute(ctx, b"data".as_ptr(), 4), 0);
        assert_eq!(xmlSecTransformSetKey(transform, second.cast()), -1);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(first);
        xmlSecKeyDestroy(second);
    }
}

#[test]
fn a_key_is_admitted_under_the_revision_its_method_was_read_with() {
    // The output length read under one revision is the run's; a minimum
    // raised before the key is set does not refuse the key, since the run
    // keeps the revision it started with.
    own_process();
    let xml = "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
               Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\">\
               <HMACOutputLength>128</HMACOutputLength></SignatureMethod>";
    // SAFETY: every object is created and released here.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let key = hmac_key(&[0x42; 32]);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = OPERATION_VERIFY;
        assert_eq!(
            read_node(transform, xsDocGetRootElement(doc).cast(), ctx),
            0
        );
        policy::republish(
            |verification| verification.hmac.minimum_output_bits = 256,
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_verification_profile_needing_targets_is_not_published() {
    // The library's runs check no expected targets, so the core refuses to
    // compile a profile that needs them and the library keeps the revision
    // in force: its keys are admitted as before.
    own_process();
    assert_eq!(
        policy::republish(
            |verification| {
                verification.signature_constraints = xml_sec::policy::SignatureConstraints::Saml;
            },
            |_| {},
        ),
        None
    );
    assert_eq!(set_key(OPERATION_VERIFY, &[0x42; 32]), 0);
    assert_eq!(set_key(OPERATION_SIGN, &[0x42; 32]), 0);
}

#[test]
fn a_key_is_admitted_under_the_revision_a_method_without_a_length_was_read_with() {
    // A method read without HMACOutputLength still fixes the run's
    // revision: a key-length minimum raised before the key is set does not
    // refuse a key the run's revision admits.
    own_process();
    let xml = "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
               Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>";
    // SAFETY: every object is created and released here.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let key = hmac_key(&[0x42; 32]);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = OPERATION_VERIFY;
        assert_eq!(
            read_node(transform, xsDocGetRootElement(doc).cast(), ctx),
            0
        );
        policy::republish(
            |verification| verification.hmac.minimum_key_bits = 512,
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_verification_key_needs_the_preset_key_source() {
    // A key set on a verifying transform is one the caller resolved: a
    // verification policy without that source refuses it, as the asymmetric
    // signature transforms do. Signing has no key-source rule.
    own_process();
    policy::republish(
        |verification| {
            verification
                .key_sources
                .remove(xml_sec::policy::KeySourceKind::PresetKey);
        },
        |_| {},
    )
    .expect("the library policy compiles");
    assert_eq!(set_key(OPERATION_VERIFY, &[0x42; 32]), -1);
    assert_eq!(set_key(OPERATION_SIGN, &[0x42; 32]), 0);
}

/// `readNode` of an HMAC-SHA256 transform of `operation` over a signature
/// method truncated to `bits`.
fn read_output_length(operation: c_int, bits: usize) -> c_int {
    let xml = format!(
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\">\
         <HMACOutputLength>{bits}</HMACOutputLength></SignatureMethod>"
    );
    // SAFETY: every object is created and released here.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null(), "the document parses");
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = operation;
        let result = read_node(transform, xsDocGetRootElement(doc).cast(), ctx);
        xmlSecTransformCtxDestroy(ctx);
        xsFreeDoc(doc);
        result
    }
}

#[test]
fn a_zero_output_length_is_invalid_node_content() {
    // A zero HMACOutputLength is the document's fault, reported as invalid
    // node content as libxmlsec1 reports it, not as a library failure: the
    // policy's output-length range refuses it like any other short length.
    let (read, reasons) =
        crate::ffi::xmldsig::tests::reported(|| read_output_length(OPERATION_VERIFY, 0));
    assert_eq!(read, -1);
    assert_eq!(
        reasons.first(),
        Some(&crate::ffi::errors::R_INVALID_NODE_CONTENT),
        "{reasons:?}"
    );
}

#[test]
fn an_output_length_is_read_under_the_policy_of_the_operation() {
    // A signing transform takes its output length from the signing policy:
    // a length the verification policy admits but the signing policy does
    // not is refused when signing and still read when verifying.
    own_process();
    // Half the SHA-256 output, the shortest truncation the method permits.
    let bits = 128;
    policy::republish(|_| {}, |signing| signing.hmac.minimum_output_bits = 256)
        .expect("the library policy compiles");
    assert_eq!(read_output_length(OPERATION_VERIFY, bits), 0);
    assert_eq!(read_output_length(OPERATION_SIGN, bits), -1);
}

#[test]
fn a_run_admits_the_key_again_under_its_own_policy() {
    // A key admitted when it was set is admitted again under the revision
    // the run starts with: a minimum raised in between refuses the run.
    own_process();
    for operation in [OPERATION_SIGN, OPERATION_VERIFY] {
        // SAFETY: every object is created and released here.
        unsafe {
            let key = xmlSecKeyCreate();
            let data = xmlSecKeyDataCreate(symkeys::hmac());
            let secret = [0x42_u8; 32];
            assert_eq!(
                xmlSecBufferSetData(
                    xmlSecKeyDataBinaryValueGetBuffer(data),
                    secret.as_ptr(),
                    secret.len()
                ),
                0
            );
            assert_eq!(xmlSecKeySetValue(key, data), 0);
            let ctx = xmlSecTransformCtxCreate();
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
            (*transform).operation = operation;
            assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
            xmlSecTransformHmacSetMinOutputBitsSize(512);
            assert_eq!(
                xmlSecTransformCtxBinaryExecute(ctx, b"data".as_ptr(), 4),
                -1,
                "operation {operation}"
            );
            xmlSecTransformHmacSetMinOutputBitsSize(0);
            xmlSecTransformCtxDestroy(ctx);
            xmlSecKeyDestroy(key);
        }
    }
}

/// Runs an HMAC-SHA256 transform of `operation` truncated to `bits` over
/// `data` with a fixed key; signing returns the MAC, verifying compares it
/// with `expected` and returns 1 for a match, 0 for a mismatch.
fn run_truncated(operation: c_int, bits: usize, expected: &[u8]) -> Vec<u8> {
    let xml = format!(
        "<SignatureMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\">\
         <HMACOutputLength>{bits}</HMACOutputLength></SignatureMethod>"
    );
    // SAFETY: every object is created and released here.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let key = hmac_key(&[0x42; 32]);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, hmac_sha256());
        (*transform).operation = operation;
        assert_eq!(
            read_node(transform, xsDocGetRootElement(doc).cast(), ctx),
            0
        );
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(xmlSecTransformCtxBinaryExecute(ctx, b"data".as_ptr(), 4), 0);
        let result = if operation == OPERATION_SIGN {
            let output = (*ctx).result;
            std::slice::from_raw_parts(xmlSecBufferGetData(output), xmlSecBufferGetSize(output))
                .to_vec()
        } else {
            assert_eq!(
                xmlSecTransformVerify(transform, expected.as_ptr(), expected.len(), ctx),
                0
            );
            vec![u8::from((*transform).status == STATUS_OK)]
        };
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
        result
    }
}

#[test]
fn a_truncated_mac_with_unused_bits_set_does_not_verify() {
    // A 132-bit MAC fills 17 octets, the last one with four unused low bits.
    // Signing writes them as zero; a value with them set is another encoding
    // of the same MAC, and accepting it would let anyone alter a stored
    // SignatureValue without the key, so only the zero form verifies.
    let mac = run_truncated(OPERATION_SIGN, 132, &[]);
    assert_eq!(mac.len(), 17);
    assert_eq!(mac[16] & 0x0F, 0);
    assert_eq!(run_truncated(OPERATION_VERIFY, 132, &mac), [1]);
    let mut altered = mac.clone();
    altered[16] |= 0x01;
    assert_eq!(run_truncated(OPERATION_VERIFY, 132, &altered), [0]);
}

#[test]
fn a_minimum_output_length_above_the_largest_mac_is_capped() {
    // libxmlsec1 caps the setter at its largest accepted HMAC output (1024
    // bits): a bigger minimum would refuse every document, and the getter
    // reports the capped value.
    own_process();
    xmlSecTransformHmacSetMinOutputBitsSize(5000);
    assert_eq!(super::xmlSecTransformHmacGetMinOutputBitsSize(), 1024);
    xmlSecTransformHmacSetMinOutputBitsSize(1024);
    assert_eq!(super::xmlSecTransformHmacGetMinOutputBitsSize(), 1024);
}

#[test]
fn the_full_output_meets_the_minimum_output_length() {
    // Without HMACOutputLength the full MAC is the output, and it too must
    // reach the configured minimum.
    own_process();
    xmlSecTransformHmacSetMinOutputBitsSize(512);
    for operation in [OPERATION_SIGN, OPERATION_VERIFY] {
        assert_eq!(set_key(operation, &[0x42; 32]), -1, "operation {operation}");
    }
}
