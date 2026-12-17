//! The signature klasses bound the signed bytes they collect by the library
//! policy, and sign and verify any message, the empty one included. A test
//! that republishes the library policy runs in a process of its own.

use std::ffi::c_int;

use crate::ffi::tests::own_process;

use super::super::super::app::key_load_memory;
use super::super::super::buffer::{xmlSecBufferAppend, xmlSecBufferGetData, xmlSecBufferGetSize};
use super::super::super::keys::{XmlSecKey, xmlSecKeyDestroy};
use super::super::super::policy;
use super::super::ctx::{
    xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxCreate, xmlSecTransformCtxCreateAndAppend,
    xmlSecTransformCtxDestroy,
};
use super::super::{
    OPERATION_SIGN, OPERATION_VERIFY, STATUS_OK, xmlSecTransformExecute, xmlSecTransformPushBin,
    xmlSecTransformSetKey, xmlSecTransformVerify,
};
use super::rsa_sha256;
use xml_sec::xmldsig::SignatureAlgorithm;

/// `xmlSecKeyDataFormatPem`.
const FORMAT_PEM: c_int = 2;

/// The key a PEM fixture holds.
fn key(pem: &[u8]) -> *mut XmlSecKey {
    // SAFETY: the fixture's bytes; no password is needed.
    let key = unsafe {
        key_load_memory(
            pem.as_ptr(),
            pem.len(),
            FORMAT_PEM,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert!(!key.is_null(), "the fixture loads");
    key.cast()
}

fn private_key() -> *mut XmlSecKey {
    key(include_bytes!(
        "../../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
    ))
}

fn public_key() -> *mut XmlSecKey {
    key(include_bytes!(
        "../../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem"
    ))
}

/// Runs RSA-SHA256 in `operation` with `key` over `input`; the signature
/// value when signing, the status when verifying `value`.
fn run(
    operation: c_int,
    key: *mut XmlSecKey,
    input: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, c_int> {
    run_with_flags(0, operation, key, input, value)
}

/// [`run`] in a context with the transform context flags `flags`.
fn run_with_flags(
    flags: std::ffi::c_uint,
    operation: c_int,
    key: *mut XmlSecKey,
    input: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, c_int> {
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags = flags;
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = operation;
        let mut result = Err(-1);
        if xmlSecTransformSetKey(transform, key.cast()) == 0
            && xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()) == 0
        {
            result = if operation == OPERATION_SIGN {
                let output = (*ctx).result;
                Ok(std::slice::from_raw_parts(
                    xmlSecBufferGetData(output),
                    xmlSecBufferGetSize(output),
                )
                .to_vec())
            } else if xmlSecTransformVerify(transform, value.as_ptr(), value.len(), ctx) == 0 {
                Err((*transform).status)
            } else {
                Err(-1)
            };
        }
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        result
    }
}

#[test]
fn the_signed_bytes_are_bounded_by_the_policy() {
    // Collected input beyond the policy's canonicalized-bytes limit is
    // refused before the buffer grows.
    own_process();
    policy::republish(
        |verification| verification.resources.max_canonicalized_bytes = 8,
        |signing| signing.resources.max_canonicalized_bytes = 8,
    )
    .expect("the library policy compiles");
    assert_eq!(
        run(OPERATION_SIGN, private_key(), &[0x41; 16], &[]),
        Err(-1)
    );
    assert_eq!(
        run(OPERATION_VERIFY, public_key(), &[0x41; 16], &[0; 256]),
        Err(-1)
    );
}

#[test]
fn a_run_keeps_the_policy_it_started_under() {
    // A policy republished between two chunks of one verifying run reaches
    // neither the bound on the collected bytes nor the verification: the run
    // finishes under the snapshot it took at its first chunk.
    own_process();
    let value = run(OPERATION_SIGN, private_key(), &[0x41; 16], &[]).expect("the message signs");
    let key = public_key();
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_VERIFY;
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        let half = [0x41_u8; 8];
        assert_eq!(
            xmlSecTransformPushBin(transform, half.as_ptr(), half.len(), 0, ctx),
            0
        );
        policy::republish(
            |verification| {
                verification.resources.max_canonicalized_bytes = 8;
                if let Some(methods) = verification.signature_algorithms.as_mut() {
                    methods.remove(&SignatureAlgorithm::RsaSha256);
                }
            },
            |_| {},
        )
        .expect("the library policy compiles");
        assert_eq!(
            xmlSecTransformPushBin(transform, half.as_ptr(), half.len(), 1, ctx),
            0
        );
        assert_eq!(
            xmlSecTransformVerify(transform, value.as_ptr(), value.len(), ctx),
            0
        );
        assert_eq!((*transform).status, STATUS_OK);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_run_under_a_policy_not_in_force_takes_no_input() {
    // A run whose policy has expired is refused at its first chunk, before
    // any byte is collected, as a digest run is.
    own_process();
    crate::ffi::tests::end_signature_authorization();
    for (operation, key) in [
        (OPERATION_SIGN, private_key()),
        (OPERATION_VERIFY, public_key()),
    ] {
        // SAFETY: every object is created and released here.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
            (*transform).operation = operation;
            assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
            let chunk = [0x41_u8; 8];
            assert_eq!(
                xmlSecTransformPushBin(transform, chunk.as_ptr(), chunk.len(), 0, ctx),
                -1,
                "operation {operation}"
            );
            xmlSecTransformCtxDestroy(ctx);
            xmlSecKeyDestroy(key);
        }
    }
}

#[test]
fn a_signing_chain_runs_under_the_signing_policy() {
    // The chain's shared limits come from the operation it serves: with a
    // signing limit of one transform and a verification limit of sixteen, a
    // two-transform chain is refused when it signs and runs when it verifies.
    own_process();
    policy::republish(
        |verification| verification.resources.max_transforms_per_reference = 16,
        |signing| signing.resources.max_transforms_per_reference = 1,
    )
    .expect("the library policy compiles");
    let input = b"QUFB";
    for (operation, key, expected) in [
        (OPERATION_SIGN, private_key(), -1),
        (OPERATION_VERIFY, public_key(), 0),
    ] {
        // SAFETY: every object is created and released here.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            let base64 = xmlSecTransformCtxCreateAndAppend(
                ctx,
                super::super::builtin::xmlSecTransformBase64GetKlass(),
            );
            (*base64).operation = super::super::OPERATION_DECODE;
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
            (*transform).operation = operation;
            assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
            assert_eq!(
                xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()),
                expected,
                "operation {operation}"
            );
            xmlSecTransformCtxDestroy(ctx);
            xmlSecKeyDestroy(key);
        }
    }
}

#[test]
fn a_verification_key_drops_the_private_key_set_before() {
    // The last key set is the transform's key: a public key installed after
    // a private one leaves nothing to sign with, so switching the operation
    // back cannot sign with the earlier key.
    let (private, public) = (private_key(), public_key());
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_SIGN;
        assert_eq!(xmlSecTransformSetKey(transform, private.cast()), 0);
        (*transform).operation = OPERATION_VERIFY;
        assert_eq!(xmlSecTransformSetKey(transform, public.cast()), 0);
        (*transform).operation = OPERATION_SIGN;
        let input = [0x41_u8; 16];
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()),
            -1
        );
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(private);
        xmlSecKeyDestroy(public);
    }
}

#[test]
fn a_signing_key_the_policy_refuses_takes_no_input() {
    // The key is admitted under the run's policy before the first chunk: an
    // RSA-2048 key under a 4096-bit minimum is refused there, not after the
    // input was collected.
    own_process();
    policy::republish(
        |_| {},
        |signing| signing.rsa_keys.minimum_modulus_bits = 4096,
    )
    .expect("the library policy compiles");
    let key = private_key();
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_SIGN;
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        let chunk = [0x41_u8; 8];
        assert_eq!(
            xmlSecTransformPushBin(transform, chunk.as_ptr(), chunk.len(), 0, ctx),
            -1
        );
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_key_set_while_signing_leaves_the_run_its_key() {
    // As libxmlsec1 binds the key to its signing context when a run starts,
    // a key set between two chunks of a run reaches the next run, not this
    // one: the run still signs with the key it was admitted with.
    let (first, second) = (private_key(), private_key());
    let input = [0x41_u8; 16];
    // SAFETY: every object is created and released here.
    let value = unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_SIGN;
        // The value passes on to a memory buffer, as a pushed run's output
        // leaves its transform.
        let sink = xmlSecTransformCtxCreateAndAppend(
            ctx,
            super::super::builtin::xmlSecTransformMemBufGetKlass(),
        );
        assert_eq!(xmlSecTransformSetKey(transform, first.cast()), 0);
        assert_eq!(
            xmlSecTransformPushBin(transform, input.as_ptr(), 8, 0, ctx),
            0
        );
        assert_eq!(xmlSecTransformSetKey(transform, second.cast()), 0);
        assert_eq!(
            xmlSecTransformPushBin(transform, input[8..].as_ptr(), 8, 1, ctx),
            0,
            "the run signs"
        );
        let output = super::super::builtin::xmlSecTransformMemBufGetBuffer(sink);
        let value =
            std::slice::from_raw_parts(xmlSecBufferGetData(output), xmlSecBufferGetSize(output))
                .to_vec();
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(first);
        xmlSecKeyDestroy(second);
        value
    };
    assert_eq!(
        run(OPERATION_VERIFY, public_key(), &input, &value),
        Err(STATUS_OK)
    );
}

#[test]
fn a_key_set_while_verifying_leaves_the_run_its_key() {
    // A verifying run checks the value with the key it started with, as
    // libxmlsec1 binds it to its verification context: a key set between
    // two chunks, or after the last one, changes nothing the run accepts.
    let input = [0x41_u8; 16];
    let value = run(OPERATION_SIGN, private_key(), &input, &[]).expect("the message signs");
    let (first, other, late) = (
        public_key(),
        key(include_bytes!(
            "../../../../../../tests/fixtures/keys/rsa/rsa-4096-pubkey.pem"
        )),
        key(include_bytes!(
            "../../../../../../tests/fixtures/keys/rsa/rsa-4096-pubkey.pem"
        )),
    );
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_VERIFY;
        assert_eq!(xmlSecTransformSetKey(transform, first.cast()), 0);
        assert_eq!(
            xmlSecTransformPushBin(transform, input.as_ptr(), 8, 0, ctx),
            0
        );
        assert_eq!(xmlSecTransformSetKey(transform, other.cast()), 0);
        assert_eq!(
            xmlSecTransformPushBin(transform, input[8..].as_ptr(), 8, 1, ctx),
            0
        );
        assert_eq!(xmlSecTransformSetKey(transform, late.cast()), 0);
        assert_eq!(
            xmlSecTransformVerify(transform, value.as_ptr(), value.len(), ctx),
            0
        );
        assert_eq!((*transform).status, STATUS_OK, "the run's own key verifies");
        xmlSecTransformCtxDestroy(ctx);
        for key in [first, other, late] {
            xmlSecKeyDestroy(key);
        }
    }
}

#[test]
fn an_ecdsa_value_follows_the_signing_policy_encoding() {
    // The transform writes the representation the signing policy selects, as
    // document signing does: fixed-width r || s by default, an ASN.1 DER
    // SEQUENCE when the policy asks for it.
    own_process();
    let sign = || {
        let key = key(include_bytes!(
            "../../../../../../tests/fixtures/keys/ec/ec-prime256v1-key.pem"
        ));
        // SAFETY: every object is created and released here.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, super::ecdsa_sha256());
            (*transform).operation = OPERATION_SIGN;
            assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
            let input = [0x41_u8; 16];
            assert_eq!(
                xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()),
                0
            );
            let output = (*ctx).result;
            let value = std::slice::from_raw_parts(
                xmlSecBufferGetData(output),
                xmlSecBufferGetSize(output),
            )
            .to_vec();
            xmlSecTransformCtxDestroy(ctx);
            xmlSecKeyDestroy(key);
            value
        }
    };
    assert_eq!(sign().len(), 64, "r || s of P-256");
    policy::republish(
        |_| {},
        |signing| {
            signing.ecdsa_signature_value_encoding =
                xml_sec::policy::EcdsaSignatureValueEncoding::XmlSecAsn1Der;
        },
    )
    .expect("the library policy compiles");
    assert_eq!(sign().first(), Some(&0x30), "a DER SEQUENCE");
}

#[test]
fn the_empty_message_is_signed_only_when_the_context_allows_it() {
    // Signing or verifying nothing is refused by default; a context with
    // XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT signs the empty message and
    // its signature verifies.
    assert_eq!(run(OPERATION_SIGN, private_key(), &[], &[]), Err(-1));
    assert_eq!(run(OPERATION_VERIFY, public_key(), &[], &[0; 256]), Err(-1));
    let allow = crate::ffi::transforms::ctx::FLAGS_ALLOW_EMPTY_INPUT;
    let value = run_with_flags(allow, OPERATION_SIGN, private_key(), &[], &[])
        .expect("the empty message signs");
    assert_eq!(
        run_with_flags(allow, OPERATION_VERIFY, public_key(), &[], &value),
        Err(STATUS_OK)
    );
}

#[test]
fn a_policy_refusing_empty_digest_input_overrides_the_contexts_permission() {
    // The context flag allows the empty message only while the operation's
    // policy accepts empty digest input: a policy that refuses it refuses
    // signing and verifying nothing even in a context that allows it. The
    // signature verified under the refusing policy is valid, so its refusal
    // can only come from the policy.
    own_process();
    let allow = crate::ffi::transforms::ctx::FLAGS_ALLOW_EMPTY_INPUT;
    let value = run_with_flags(allow, OPERATION_SIGN, private_key(), &[], &[])
        .expect("the default policy signs the empty message");
    assert_eq!(
        run_with_flags(allow, OPERATION_VERIFY, public_key(), &[], &value),
        Err(STATUS_OK),
        "the signature is valid"
    );
    let refuse = xml_sec::policy::EmptyDigestInput::Refuse;
    policy::republish(
        |verification| verification.transforms.empty_digest_input = refuse,
        |signing| signing.transforms.empty_digest_input = refuse,
    )
    .expect("the library policy compiles");
    assert_eq!(
        run_with_flags(allow, OPERATION_SIGN, private_key(), &[], &[]),
        Err(-1)
    );
    assert_eq!(
        run_with_flags(allow, OPERATION_VERIFY, public_key(), &[], &value),
        Err(-1)
    );
    assert!(run(OPERATION_SIGN, private_key(), b"data", &[]).is_ok());
}

#[test]
fn buffered_input_consumed_before_the_last_chunk_is_not_empty() {
    // A caller that buffers its bytes, executes a non-final chunk that
    // consumes them and then finishes signed a non-empty message: the last
    // call does not refuse it as empty.
    let message = b"buffered, then streamed";
    let pushed = run(OPERATION_SIGN, private_key(), message, &[]).expect("pushed bytes sign");
    // SAFETY: every object is created and released here.
    let streamed = unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_SIGN;
        let key = private_key();
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(
            xmlSecBufferAppend(
                &raw mut (*transform).in_buf,
                message.as_ptr(),
                message.len()
            ),
            0
        );
        assert_eq!(xmlSecTransformExecute(transform, 0, ctx), 0);
        let executed = xmlSecTransformExecute(transform, 1, ctx);
        let output = &raw mut (*transform).out_buf;
        let signature = if executed == 0 {
            std::slice::from_raw_parts(xmlSecBufferGetData(output), xmlSecBufferGetSize(output))
                .to_vec()
        } else {
            Vec::new()
        };
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        assert_eq!(executed, 0, "consumed buffered input is not empty");
        signature
    };
    assert_eq!(streamed, pushed);
}

/// A klass getter of this module.
type Getter = extern "C" fn() -> *const super::super::XmlSecTransformKlass;

/// The `PEM` of a signing key fixture, `stem` naming its directory and file.
macro_rules! signing_keys {
    ($dir:literal, $stem:literal) => {
        (
            &include_bytes!(concat!(
                "../../../../../../tests/fixtures/xmldsig/keys/",
                $dir,
                "/",
                $stem,
                "-key.pem"
            ))[..],
            &include_bytes!(concat!(
                "../../../../../../tests/fixtures/xmldsig/keys/",
                $dir,
                "/",
                $stem,
                "-pubkey.pem"
            ))[..],
        )
    };
}

/// Runs the klass of `getter` in `operation` with `key` over `input`, after
/// reading the `SignatureMethod` element of `xml` when given, for the
/// operation `read_for`; the value when signing, the status when verifying
/// `value`, -1 for a failed run.
fn run_klass(
    getter: Getter,
    xml: Option<&str>,
    read_for: c_int,
    operation: c_int,
    key: *mut XmlSecKey,
    input: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, c_int> {
    run_klass_on(
        getter,
        xml.map_or(std::ptr::null_mut(), parse),
        (read_for, operation),
        key,
        input,
        value,
    )
}

/// The document `xml`, parsed under the library policy in force.
fn parse(xml: &str) -> *mut xml_sec_libxml2::ffi::tree::Doc {
    // SAFETY: the text outlives the call; the caller frees the document.
    let doc = unsafe {
        xml_sec_libxml2::ffi::tree::xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    assert!(!doc.is_null(), "the document parses");
    doc
}

/// [`run_klass`] over the parsed document `doc`, which it frees; a null
/// `doc` reads no method.
fn run_klass_on(
    getter: Getter,
    doc: *mut xml_sec_libxml2::ffi::tree::Doc,
    (read_for, operation): (c_int, c_int),
    key: *mut XmlSecKey,
    input: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, c_int> {
    use crate::ffi::strings::{xmlSecDSigNs, xmlSecNodeSignatureMethod};
    use crate::ffi::xmltree::xmlSecFindNode;
    use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc};
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, getter());
        let mut result = Err(-1);
        let read = doc.is_null() || {
            let root = xsDocGetRootElement(doc).cast();
            let method = xmlSecFindNode(
                root,
                xmlSecNodeSignatureMethod.as_ptr(),
                xmlSecDSigNs.as_ptr(),
            );
            (*transform).operation = read_for;
            (*transform).here_node = method;
            super::read_node(transform, method, ctx) == 0
        };
        (*transform).operation = operation;
        if read
            && xmlSecTransformSetKey(transform, key.cast()) == 0
            && xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()) == 0
        {
            result = if operation == OPERATION_SIGN {
                let output = (*ctx).result;
                Ok(std::slice::from_raw_parts(
                    xmlSecBufferGetData(output),
                    xmlSecBufferGetSize(output),
                )
                .to_vec())
            } else if xmlSecTransformVerify(transform, value.as_ptr(), value.len(), ctx) == 0 {
                Err((*transform).status)
            } else {
                Err(-1)
            };
        }
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        if !doc.is_null() {
            xsFreeDoc(doc);
        }
        result
    }
}

/// A `ds:Signature` whose method is `href`, with the context `in_method` as
/// its `SignatureContext` child and `in_object` in a `ds:Object`, both Base64.
fn signature_document(getter: Getter, in_method: Option<&str>, in_object: Option<&str>) -> String {
    let context = |text: &str| {
        format!(
            "<SignatureContext xmlns=\"http://www.w3.org/2026/08/xmldsig-more#\">{text}</SignatureContext>"
        )
    };
    // SAFETY: a klass of this module, whose href is NUL-terminated.
    let href = unsafe { std::ffi::CStr::from_ptr((*getter()).href.cast()) }
        .to_str()
        .expect("an ASCII URI");
    format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\
         <ds:SignatureMethod Algorithm=\"{href}\">{}</ds:SignatureMethod></ds:SignedInfo>\
         <ds:SignatureValue/>{}</ds:Signature>",
        in_method.map_or_else(String::new, context),
        in_object.map_or_else(String::new, |text| format!(
            "<ds:Object>{}</ds:Object>",
            context(text)
        )),
    )
}

/// The private and public key files of a method.
type KeyFiles = (&'static [u8], &'static [u8]);

#[test]
fn every_signature_family_signs_and_verifies_through_its_klass() {
    // Each EdDSA, ML-DSA and SLH-DSA klass signs with the private key of its
    // family's key data and verifies with the public key; a changed message
    // fails verification as a failed status, not an error. The ML-DSA and
    // SLH-DSA methods run under the library's default policy, which admits
    // them as libxmlsec1 builds them.
    let ed25519 = signing_keys!("eddsa", "eddsa-ed25519");
    let ed448 = signing_keys!("eddsa", "eddsa-ed448");
    let cases: [(Getter, KeyFiles); 10] = [
        (super::eddsa_ed25519, ed25519),
        (super::eddsa_ed25519ctx, ed25519),
        (super::eddsa_ed25519ph, ed25519),
        (super::eddsa_ed448, ed448),
        (super::eddsa_ed448ph, ed448),
        (super::mldsa44, signing_keys!("ml-dsa", "ml-dsa-44")),
        (super::mldsa65, signing_keys!("ml-dsa", "ml-dsa-65")),
        (super::mldsa87, signing_keys!("ml-dsa", "ml-dsa-87")),
        (
            super::slhdsa_sha2_128f,
            signing_keys!("slh-dsa", "slh-dsa-sha2-128f"),
        ),
        (
            super::slhdsa_sha2_192f,
            signing_keys!("slh-dsa", "slh-dsa-sha2-192f"),
        ),
    ];
    let message = b"the signed bytes";
    for (getter, (private, public)) in cases {
        // SAFETY: a klass of this module.
        let name = unsafe { crate::ffi::transforms::klass_text((*getter()).name) };
        let value = run_klass(
            getter,
            None,
            OPERATION_SIGN,
            OPERATION_SIGN,
            key(private),
            message,
            &[],
        )
        .unwrap_or_else(|status| panic!("{name} signs: {status}"));
        assert_eq!(
            run_klass(
                getter,
                None,
                OPERATION_VERIFY,
                OPERATION_VERIFY,
                key(public),
                message,
                &value
            ),
            Err(STATUS_OK),
            "{name} verifies its value"
        );
        assert_eq!(
            run_klass(
                getter,
                None,
                OPERATION_VERIFY,
                OPERATION_VERIFY,
                key(public),
                b"other bytes",
                &value
            ),
            Err(super::super::STATUS_FAIL),
            "{name} refuses another message"
        );
    }
}

#[test]
fn a_context_read_from_the_method_signs_and_verifies() {
    // The context a SignatureMethod holds is an input to the signature: a
    // value signed under it verifies under the same context and fails under
    // another or none. An Object's element of that name is no context
    // (draft-eastlake-rfc9231bis-xmlsec-uris-12 section 3.3.17).
    let (private, public) = signing_keys!("ml-dsa", "ml-dsa-44");
    let message = b"the signed bytes";
    let signed = signature_document(super::mldsa44, Some("Y3R4"), None);
    let value = run_klass(
        super::mldsa44,
        Some(&signed),
        OPERATION_SIGN,
        OPERATION_SIGN,
        key(private),
        message,
        &[],
    )
    .expect("the message signs under its context");
    let verify = |xml: Option<String>| {
        run_klass(
            super::mldsa44,
            xml.as_deref(),
            OPERATION_VERIFY,
            OPERATION_VERIFY,
            key(public),
            message,
            &value,
        )
    };
    assert_eq!(verify(Some(signed.clone())), Err(STATUS_OK));
    assert_eq!(
        verify(Some(signature_document(super::mldsa44, None, Some("Y3R4")))),
        Err(super::super::STATUS_FAIL),
        "the same bytes in an Object"
    );
    assert_eq!(
        verify(Some(signature_document(
            super::mldsa44,
            Some("b3RoZXI="),
            None
        ))),
        Err(super::super::STATUS_FAIL),
        "another context"
    );
    assert_eq!(verify(None), Err(super::super::STATUS_FAIL), "no context");
}

#[test]
fn a_context_read_before_the_operation_is_known_reaches_the_run() {
    // A method read while the operation is not yet set, as a document reader
    // reads it, is read again under the policy of the side the run serves:
    // the context still signs, and the value verifies under it.
    let (private, public) = signing_keys!("eddsa", "eddsa-ed25519");
    let message = b"the signed bytes";
    let xml = signature_document(super::eddsa_ed25519ctx, Some("Y3R4"), None);
    let value = run_klass(
        super::eddsa_ed25519ctx,
        Some(&xml),
        super::super::OPERATION_NONE,
        OPERATION_SIGN,
        key(private),
        message,
        &[],
    )
    .expect("the message signs");
    assert_eq!(
        run_klass(
            super::eddsa_ed25519ctx,
            Some(&xml),
            super::super::OPERATION_NONE,
            OPERATION_VERIFY,
            key(public),
            message,
            &value
        ),
        Err(STATUS_OK)
    );
    assert_eq!(
        run_klass(
            super::eddsa_ed25519ctx,
            None,
            OPERATION_VERIFY,
            OPERATION_VERIFY,
            key(public),
            message,
            &value
        ),
        Err(super::super::STATUS_FAIL),
        "the context took part in the signature"
    );
}

#[test]
fn a_read_before_the_operation_is_known_leaves_the_limits_to_the_run() {
    // Read with no operation set, a method cannot know whose limits apply: a
    // signature document over the verification limit but within the signing
    // one still signs, and the run that verifies refuses it under its own.
    own_process();
    let (private, public) = signing_keys!("eddsa", "eddsa-ed25519");
    // The context's whitespace counts against the side's document limit.
    let padded = format!("Y3R4{}", " ".repeat(4096));
    let xml = signature_document(super::eddsa_ed25519ctx, Some(&padded), None);
    // Parsed before the limit, which the reader would apply as well.
    let (to_sign, to_verify, to_read) = (parse(&xml), parse(&xml), parse(&xml));
    policy::republish(
        |verification| verification.resources.max_xml_document_bytes = 1024,
        |_| {},
    )
    .expect("the library policy compiles");
    // A read for a verification the caller already selected knows its side,
    // and refuses the context there rather than deferring it.
    // SAFETY: every object is created and released here.
    unsafe {
        use crate::ffi::strings::{xmlSecDSigNs, xmlSecNodeSignatureMethod};
        use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc};
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, super::eddsa_ed25519ctx());
        let method = crate::ffi::xmltree::xmlSecFindNode(
            xsDocGetRootElement(to_read).cast(),
            xmlSecNodeSignatureMethod.as_ptr(),
            xmlSecDSigNs.as_ptr(),
        );
        (*transform).operation = OPERATION_VERIFY;
        (*transform).here_node = method;
        assert_eq!(super::read_node(transform, method, ctx), -1);
        xmlSecTransformCtxDestroy(ctx);
        xsFreeDoc(to_read);
    }
    let message = b"the signed bytes";
    let value = run_klass_on(
        super::eddsa_ed25519ctx,
        to_sign,
        (super::super::OPERATION_NONE, OPERATION_SIGN),
        key(private),
        message,
        &[],
    )
    .expect("the message signs under the signing limits");
    assert_eq!(
        run_klass_on(
            super::eddsa_ed25519ctx,
            to_verify,
            (super::super::OPERATION_NONE, OPERATION_VERIFY),
            key(public),
            message,
            &value
        ),
        Err(-1),
        "the verifying run refuses the document under its limit"
    );
}

#[test]
fn a_context_read_under_another_revision_is_read_again_by_the_run() {
    // A method read under one policy revision and run under a stricter one,
    // after the standalone transform joins a context created since, is read
    // again under the run's revision rather than kept from the earlier read.
    use super::super::xmlSecTransformCreate;
    use crate::ffi::strings::{xmlSecDSigNs, xmlSecNodeSignatureMethod};
    use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc};
    own_process();
    let (_, public) = signing_keys!("eddsa", "eddsa-ed25519");
    let padded = format!("Y3R4{}", " ".repeat(4096));
    let xml = signature_document(super::eddsa_ed25519ctx, Some(&padded), None);
    let message = b"the signed bytes";
    let doc = parse(&xml);
    // SAFETY: every object is created and released here.
    unsafe {
        let reading = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCreate(super::eddsa_ed25519ctx());
        let method = crate::ffi::xmltree::xmlSecFindNode(
            xsDocGetRootElement(doc).cast(),
            xmlSecNodeSignatureMethod.as_ptr(),
            xmlSecDSigNs.as_ptr(),
        );
        (*transform).operation = OPERATION_VERIFY;
        (*transform).here_node = method;
        assert_eq!(super::read_node(transform, method, reading), 0);
        xmlSecTransformCtxDestroy(reading);
        policy::republish(
            |verification| verification.resources.max_xml_document_bytes = 1024,
            |_| {},
        )
        .expect("the library policy compiles");
        let running = xmlSecTransformCtxCreate();
        assert_eq!(
            super::super::ctx::xmlSecTransformCtxAppend(running, transform),
            0
        );
        let key = key(public);
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(running, message.as_ptr(), message.len()),
            -1,
            "the run's limit refuses the context"
        );
        xmlSecTransformCtxDestroy(running);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_method_with_contexts_it_cannot_take_fails_its_read() {
    // A context on pure Ed25519, which takes none (RFC 8032 section 5.1),
    // empty or not, and Ed25519ctx without the context it requires fail the
    // method's read rather than being signed as the empty context
    // (draft-eastlake-rfc9231bis-xmlsec-uris-12 section 3.3.17); the same
    // document with one context on a method taking it reads.
    let (private, _) = signing_keys!("eddsa", "eddsa-ed25519");
    let sign = |getter: Getter, xml: String| {
        run_klass(
            getter,
            Some(&xml),
            OPERATION_SIGN,
            OPERATION_SIGN,
            key(private),
            b"bytes",
            &[],
        )
    };
    assert!(
        sign(
            super::eddsa_ed25519ctx,
            signature_document(super::eddsa_ed25519ctx, Some("Y3R4"), None)
        )
        .is_ok()
    );
    assert_eq!(
        sign(
            super::eddsa_ed25519ctx,
            signature_document(super::eddsa_ed25519ctx, None, Some("Y3R4"))
        ),
        Err(-1),
        "Ed25519ctx with its context in an Object only"
    );
    for text in ["Y3R4", ""] {
        assert_eq!(
            sign(
                super::eddsa_ed25519,
                signature_document(super::eddsa_ed25519, Some(text), None)
            ),
            Err(-1),
            "a context {text:?} on a method without one"
        );
    }
}

#[test]
fn a_key_of_another_family_or_scheme_does_not_sign() {
    // The klass requires its family's key data: an RSA key is refused when
    // set. An EdDSA key of the other curve is key data of the family, and is
    // refused when the run admits it, before any input.
    let rsa = private_key();
    // SAFETY: every object is created and released here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, super::eddsa_ed25519());
        (*transform).operation = OPERATION_SIGN;
        assert_eq!(xmlSecTransformSetKey(transform, rsa.cast()), -1);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(rsa);
    }
    let (ed448, _) = signing_keys!("eddsa", "eddsa-ed448");
    assert_eq!(
        run_klass(
            super::eddsa_ed25519,
            None,
            OPERATION_SIGN,
            OPERATION_SIGN,
            key(ed448),
            b"bytes",
            &[]
        ),
        Err(-1)
    );
}

#[test]
fn input_a_caller_buffered_itself_is_not_empty() {
    // Bytes appended to the transform's input buffer and executed as the
    // last chunk are input like pushed bytes: they are signed, not refused
    // as empty, and give the signature pushing them gives.
    let message = b"buffered by the caller";
    let pushed = run(OPERATION_SIGN, private_key(), message, &[]).expect("pushed bytes sign");
    // SAFETY: every object is created and released here.
    let buffered = unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_sha256());
        (*transform).operation = OPERATION_SIGN;
        let key = private_key();
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(
            xmlSecBufferAppend(
                &raw mut (*transform).in_buf,
                message.as_ptr(),
                message.len()
            ),
            0
        );
        let executed = xmlSecTransformExecute(transform, 1, ctx);
        let output = &raw mut (*transform).out_buf;
        let signature = if executed == 0 {
            std::slice::from_raw_parts(xmlSecBufferGetData(output), xmlSecBufferGetSize(output))
                .to_vec()
        } else {
            Vec::new()
        };
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        assert_eq!(executed, 0, "buffered input is not empty");
        signature
    };
    assert_eq!(buffered, pushed);
}
