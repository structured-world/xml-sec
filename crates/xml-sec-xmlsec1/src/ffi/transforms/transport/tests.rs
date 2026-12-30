use super::super::super::app::key_load_memory;
use super::super::super::buffer::{xmlSecBufferAppend, xmlSecBufferIsSecure};
use super::super::super::keys::xmlSecKeyDestroy;
use super::super::ctx::{
    xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxCreate, xmlSecTransformCtxCreateAndAppend,
    xmlSecTransformCtxDestroy,
};
use super::super::{xmlSecTransformExecute, xmlSecTransformSetKey};
use super::*;

/// `xmlSecKeyDataFormatPem`.
const FORMAT_PEM: c_int = 2;

/// The RSA fixture key, private and public.
fn rsa_key() -> *mut XmlSecKey {
    let pem = include_bytes!("../../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem");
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

/// Fills the registries as a program does: an OAEP method resolves its
/// digests among the registered klasses.
fn start_up() {
    // SAFETY: the process's first calls; each test runs in its own.
    unsafe {
        assert_eq!(crate::ffi::library::xmlSecInit(), 0);
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoDLLoadLibrary(std::ptr::null()),
            0
        );
        assert_eq!(crate::ffi::crypto::xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(crate::ffi::crypto::xmlSecCryptoInit(), 0);
    }
}

/// Whether the RSA-OAEP `EncryptionMethod` holding `parameters` is read in a
/// context that enables `klasses`, or in one that names none when empty.
fn reads_oaep(parameters: &str, klasses: &[*const XmlSecTransformKlass]) -> bool {
    let method = format!(
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
         Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">{parameters}</EncryptionMethod>"
    );
    // SAFETY: a document, a context and its transform, created and released
    // here; the klasses are static.
    unsafe {
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            method.as_ptr().cast(),
            c_int::try_from(method.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        for klass in klasses {
            assert_eq!(
                crate::ffi::list::xmlSecPtrListAdd(
                    &raw mut (*ctx).enabled_transforms,
                    klass.cast_mut().cast(),
                ),
                0
            );
        }
        let node = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let read =
            super::super::ctx::xmlSecTransformCtxNodeRead(ctx, node, USAGE_ENCRYPTION_METHOD);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        !read.is_null()
    }
}

#[test]
fn oaep_over_a_disabled_digest_is_refused() {
    // The digest and the mask digest of RSA-OAEP are algorithms the document
    // uses too: libxmlsec1 refuses the method when either is disabled, the
    // SHA-1 defaults of XML Encryption 1.1 section 5.5.2 included.
    use super::super::digests::{sha1, sha256};
    const SHA256: &str = "<DigestMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>";
    const MGF_SHA256: &str = "<MGF xmlns=\"http://www.w3.org/2009/xmlenc11#\" \
         Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>";
    let both = format!("{SHA256}{MGF_SHA256}");
    start_up();
    assert!(reads_oaep(&both, &[]), "neither digest is SHA-1");
    assert!(!reads_oaep("", &[]), "both digests default to SHA-1");
    assert!(!reads_oaep(SHA256, &[]), "the mask digest defaults to it");
    assert!(!reads_oaep(MGF_SHA256, &[]), "the digest defaults to it");

    // A context's own list decides for the digests as for the method.
    let oaep = rsa_oaep_enc11();
    assert!(!reads_oaep(&both, &[oaep]));
    assert!(reads_oaep(&both, &[oaep, sha256()]));
    assert!(!reads_oaep(SHA256, &[oaep, sha256()]));
    assert!(reads_oaep(SHA256, &[oaep, sha256(), sha1()]));

    // SAFETY: a static klass.
    let registered = unsafe { super::super::xmlSecTransformIdsRegister(sha1()) };
    assert_eq!(registered, 0);
    assert!(reads_oaep("", &[]), "the process enables SHA-1");
}

#[test]
fn every_oaep_digest_resolves_to_its_registered_klass() {
    // Each digest the core reads, by every identifier it reads it from, names
    // a registered klass in both positions. SHA-384 has two identifiers and
    // its klass carries one of them, so a method naming the other, or the
    // mask digest `mgf1sha384`, must not be taken for an unknown algorithm.
    use super::super::digests;
    start_up();
    let oaep = rsa_oaep_enc11();
    let sha256 = digests::sha256();
    let mgf_sha256 = "<MGF xmlns=\"http://www.w3.org/2009/xmlenc11#\" \
         Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>";
    for (uri, klass) in [
        ("http://www.w3.org/2000/09/xmldsig#sha1", digests::sha1()),
        (
            "http://www.w3.org/2001/04/xmldsig-more#sha224",
            digests::sha224(),
        ),
        ("http://www.w3.org/2001/04/xmlenc#sha256", sha256),
        ("http://www.w3.org/2001/04/xmlenc#sha384", digests::sha384()),
        (
            "http://www.w3.org/2001/04/xmldsig-more#sha384",
            digests::sha384(),
        ),
        ("http://www.w3.org/2001/04/xmlenc#sha512", digests::sha512()),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-224",
            digests::sha3_224(),
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-256",
            digests::sha3_256(),
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-384",
            digests::sha3_384(),
        ),
        (
            "http://www.w3.org/2007/05/xmldsig-more#sha3-512",
            digests::sha3_512(),
        ),
    ] {
        let method = format!(
            "<DigestMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             Algorithm=\"{uri}\"/>{mgf_sha256}"
        );
        assert!(reads_oaep(&method, &[oaep, sha256, klass]), "{uri}");
    }
    for (mask, klass) in [
        ("sha1", digests::sha1()),
        ("sha224", digests::sha224()),
        ("sha256", sha256),
        ("sha384", digests::sha384()),
        ("sha512", digests::sha512()),
    ] {
        let method = format!(
            "<DigestMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
             <MGF xmlns=\"http://www.w3.org/2009/xmlenc11#\" \
             Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1{mask}\"/>"
        );
        assert!(reads_oaep(&method, &[oaep, sha256, klass]), "mgf1{mask}");
    }
}

#[test]
fn oaep_parameters_beyond_the_metadata_limit_are_refused() {
    start_up();
    // The operation's policy bounds encryption metadata at 64 octets: an
    // OAEP label longer than that is refused as the core's policy-aware
    // parser refuses it, not admitted up to the hard ceiling.
    let label = "A".repeat(128);
    let method = format!(
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\">\
         <OAEPparams>{label}</OAEPparams></EncryptionMethod>"
    );
    let mut pinned = super::super::super::policy::Pinned::current(here!("test"))
        .expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut pinned.decryption)
        .resources
        .max_encryption_metadata_bytes = 64;
    // SAFETY: a document, a context and its transform, created and released
    // here.
    unsafe {
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            method.as_ptr().cast(),
            c_int::try_from(method.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        super::super::ctx::pin_run(ctx, &pinned);
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
        let node = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        assert_eq!(read_node(transform, node, ctx), -1);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
    }
}

/// The Base64 text of `len` zero octets.
fn zeros_base64(len: usize) -> String {
    let mut text = "AAAA".repeat(len / 3);
    match len % 3 {
        1 => text.push_str("AA=="),
        2 => text.push_str("AAA="),
        _ => {}
    }
    text
}

/// `read_node` of an RSA-OAEP transform of `operation` on an
/// `EncryptionMethod` whose label decodes to `label_len` octets, under
/// `pinned`.
fn read_oaep_label(
    operation: c_int,
    label_len: usize,
    pinned: &super::super::super::policy::Pinned,
) -> c_int {
    let label = zeros_base64(label_len);
    let method = format!(
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\">\
         <OAEPparams>{label}</OAEPparams></EncryptionMethod>"
    );
    // SAFETY: a document, a context and its transform, created and released
    // here.
    unsafe {
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            method.as_ptr().cast(),
            c_int::try_from(method.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        super::super::ctx::pin_run(ctx, pinned);
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
        (*transform).operation = operation;
        let node = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let read = read_node(transform, node, ctx);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        read
    }
}

#[test]
fn encryption_reads_oaep_parameters_under_the_encryption_policy() {
    start_up();
    // The two policies bound encryption metadata separately, in decoded
    // octets: an encrypting transform reads its label under the encryption
    // policy, whichever way the decryption policy differs from it. A label of
    // the limit is read and one octet more is refused by the limited side
    // alone.
    let mut pinned = super::super::super::policy::Pinned::current(here!("test"))
        .expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut pinned.decryption)
        .resources
        .max_encryption_metadata_bytes = 64;
    assert_eq!(read_oaep_label(OPERATION_ENCRYPT, 65, &pinned), 0);
    assert_eq!(read_oaep_label(OPERATION_DECRYPT, 64, &pinned), 0);
    assert_eq!(read_oaep_label(OPERATION_DECRYPT, 65, &pinned), -1);

    let mut pinned = super::super::super::policy::Pinned::current(here!("test"))
        .expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut pinned.encryption)
        .resources
        .max_encryption_metadata_bytes = 64;
    assert_eq!(read_oaep_label(OPERATION_ENCRYPT, 64, &pinned), 0);
    assert_eq!(read_oaep_label(OPERATION_ENCRYPT, 65, &pinned), -1);
    assert_eq!(read_oaep_label(OPERATION_DECRYPT, 65, &pinned), 0);
}

#[test]
fn an_unknown_oaep_digest_is_refused_when_the_method_is_read() {
    start_up();
    // libxmlsec1's reader resolves an OAEP method's DigestMethod as it reads
    // it: an unknown identifier is refused there, before the caller sets the
    // transform up, rather than when it runs. A known one is read.
    let pinned = super::super::super::policy::Pinned::current(here!("test"))
        .expect("the library policy compiles");
    for (digest, read) in [
        ("http://www.w3.org/2001/04/xmlenc#sha256", 0),
        ("urn:example:unknown-digest", -1),
    ] {
        let method = format!(
            "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
             Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">\
             <DigestMethod xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
             Algorithm=\"{digest}\"/></EncryptionMethod>"
        );
        // SAFETY: a document, a context and its transform, created and
        // released here.
        unsafe {
            let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
                method.as_ptr().cast(),
                c_int::try_from(method.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecTransformCtxCreate();
            super::super::ctx::pin_run(ctx, &pinned);
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep_enc11());
            (*transform).operation = OPERATION_DECRYPT;
            let node = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
            assert_eq!(read_node(transform, node, ctx), read, "{digest}");
            xmlSecTransformCtxDestroy(ctx);
            xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        }
    }
}

#[test]
fn a_label_read_before_the_operation_is_known_is_bounded_when_encrypting() {
    start_up();
    // A standalone chain reads its method before its operation is set; an
    // encryption still refuses a label beyond the encryption policy's
    // metadata limit when it transports the key. The same flow under the
    // unchanged policy transports it, so the limit alone refuses.
    let label = "A".repeat(96);
    let method = format!(
        "<EncryptionMethod xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
         Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\">\
         <OAEPparams>{label}</OAEPparams></EncryptionMethod>"
    );
    let unchanged = super::super::super::policy::Pinned::current(here!("test"))
        .expect("the library policy compiles");
    let mut limited = unchanged.clone();
    std::sync::Arc::make_mut(&mut limited.encryption)
        .resources
        .max_encryption_metadata_bytes = 64;
    let key = rsa_key();
    for (pinned, expected) in [(&unchanged, 0), (&limited, -1)] {
        // SAFETY: a document, a context and its transform, created and
        // released here, and the key.
        unsafe {
            let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
                method.as_ptr().cast(),
                c_int::try_from(method.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            assert!(!doc.is_null());
            let ctx = xmlSecTransformCtxCreate();
            super::super::ctx::pin_run(ctx, pinned);
            let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
            let node = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
            assert_eq!(read_node(transform, node, ctx), 0);
            (*transform).operation = OPERATION_ENCRYPT;
            assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
            let content_key = [0x42_u8; 16];
            assert_eq!(
                xmlSecTransformCtxBinaryExecute(ctx, content_key.as_ptr(), content_key.len()),
                expected
            );
            xmlSecTransformCtxDestroy(ctx);
            xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        }
    }
    // SAFETY: the key created above.
    unsafe { xmlSecKeyDestroy(key) };
}

#[test]
fn input_after_a_finished_transport_is_refused() {
    // A transport that has produced its output takes no more input: bytes
    // left in its input buffer would be dropped while the chain succeeds.
    let key = rsa_key();
    // SAFETY: a context, its transform and the key, created and released
    // here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
        (*transform).operation = OPERATION_ENCRYPT;
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        let content_key = [0x42_u8; 16];
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, content_key.as_ptr(), content_key.len()),
            0
        );
        assert_eq!((*transform).status, STATUS_FINISHED);
        // An empty call still succeeds, so a pump can drain the output.
        assert_eq!(xmlSecTransformExecute(transform, 1, ctx), 0);
        assert_eq!(
            xmlSecBufferAppend(&raw mut (*transform).in_buf, [0_u8].as_ptr(), 1),
            0
        );
        assert_eq!(xmlSecTransformExecute(transform, 1, ctx), -1);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn a_recovered_key_is_written_to_a_secure_buffer() {
    // libxmlsec1 marks the output of a key transport decryption as holding
    // a secret; the encryption's output, a ciphertext, stays unmarked.
    let key = rsa_key();
    let content_key = [0x42_u8; 16];
    // SAFETY: two contexts, their transforms and the key, created and
    // released here; the result buffer belongs to the first context.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
        (*transform).operation = OPERATION_ENCRYPT;
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, content_key.as_ptr(), content_key.len()),
            0
        );
        assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).out_buf), 0);
        let result = (*ctx).result;
        assert!(!result.is_null(), "the encryption has a result");
        let ciphertext =
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec();
        xmlSecTransformCtxDestroy(ctx);

        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, rsa_oaep());
        (*transform).operation = OPERATION_DECRYPT;
        assert_eq!(xmlSecTransformSetKey(transform, key.cast()), 0);
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, ciphertext.as_ptr(), ciphertext.len()),
            0
        );
        let result = (*ctx).result;
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            content_key
        );
        assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).out_buf), 1);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
    }
}
