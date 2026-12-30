#![expect(
    clippy::expect_used,
    reason = "the encryption fixtures, keys and library policies these tests set up are valid; a failure is the test's failure"
)]

use super::*;

use xml_sec::xmlenc::DataEncryptionAlgorithm;
use xml_sec_libxml2::ffi::tree::{xsDocSetRootElement, xsFreeDoc, xsNewDoc};

use crate::ffi::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize};
use crate::ffi::crypto::{
    xmlSecCryptoAppInit, xmlSecCryptoAppShutdown, xmlSecCryptoDLLoadLibrary, xmlSecCryptoInit,
    xmlSecCryptoShutdown,
};
use crate::ffi::keyinfo::XmlSecKeyInfoCtx;
use crate::ffi::keys::xmlSecKeyCreate;
use crate::ffi::keysdata::xmlSecKeyDataBinRead;
use crate::ffi::keysmngr::{xmlSecKeysMngrCreate, xmlSecKeysMngrDestroy};
use crate::ffi::library::{xmlSecInit, xmlSecShutdown};
use crate::ffi::symkeys;
use crate::ffi::templates::{xmlSecTmplEncDataCreate, xmlSecTmplEncDataEnsureCipherValue};
use crate::ffi::tests::own_process;
use crate::ffi::transforms::ciphers::aes128_cbc;

/// An AES key of sixteen `0x5a` octets.
fn aes_key() -> *mut XmlSecKey {
    aes_key_of([0x5a; 16])
}

/// An AES key of `bytes`.
fn aes_key_of(bytes: [u8; 16]) -> *mut XmlSecKey {
    // SAFETY: a key and a read context created here; the AES klass reads
    // the key.
    unsafe {
        let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeyDataBinRead(
                symkeys::aes(),
                key.cast(),
                bytes.as_ptr(),
                bytes.len(),
                read.cast(),
            ),
            0
        );
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        key
    }
}

/// A key manager's lookup that republishes a policy admitting AES-256-GCM
/// content alone, refusing AES-128-CBC, while it answers, then hands back
/// the key.
unsafe extern "C" fn republishing_lookup(
    _node: *mut XmlNode,
    _ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    xml_sec_libxml2::policy::republish_encryption(
        |_| {},
        |decryption| {
            decryption.data_algorithms = Some(std::collections::BTreeSet::from([
                DataEncryptionAlgorithm::Aes256Gcm,
            ]));
        },
    )
    .expect("the library policy compiles");
    aes_key()
}

#[test]
fn one_decryption_runs_under_the_revision_its_key_was_read_under() {
    // A republish while the key is looked up takes effect for later
    // operations; this one keeps the revision that admitted its key.
    own_process();
    let plaintext = b"one revision";
    // SAFETY: the library, a document, contexts, keys and a manager set up
    // and released here, on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len()),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(republishing_lookup);
        let ctx = xmlSecEncCtxCreate(mngr);
        let result = xmlSecEncCtxDecryptToBuffer(ctx, tmpl);
        assert!(!result.is_null(), "decryption kept its revision");
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            plaintext
        );
        xmlSecEncCtxDestroy(ctx);
        // The next decryption runs under the republished revision.
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert!(
            xmlSecEncCtxDecryptToBuffer(ctx, tmpl).is_null(),
            "a later decryption sees the new policy"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

unsafe extern "C" fn served_matches(_uri: *const std::ffi::c_char) -> std::ffi::c_int {
    1
}

/// The reasons reported during [`reported`], in order.
static REASONS: std::sync::Mutex<Vec<std::ffi::c_int>> = std::sync::Mutex::new(Vec::new());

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
}

/// `run`'s result and the reasons reported while it ran.
fn reported<T>(run: impl FnOnce() -> T) -> (T, Vec<std::ffi::c_int>) {
    REASONS.lock().expect("one test thread").clear();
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

/// The resources [`by_uri_open`] serves, each under the URI it is asked for.
static RESOURCES: std::sync::Mutex<Vec<(&str, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());
/// Resources [`by_uri_open`] opened.
static OPENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Octets [`by_uri_read`] handed out.
static READ_OCTETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An open resource of [`RESOURCES`] and the octets already read.
struct Cursor {
    bytes: Vec<u8>,
    sent: usize,
}

unsafe extern "C" fn by_uri_open(uri: *const std::ffi::c_char) -> *mut std::ffi::c_void {
    OPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: the transform passes a NUL-terminated URI.
    let uri = unsafe { std::ffi::CStr::from_ptr(uri) }.to_string_lossy();
    RESOURCES
        .lock()
        .expect("one test thread")
        .iter()
        .find(|(name, _)| *name == uri)
        .map_or(std::ptr::null_mut(), |(_, bytes)| {
            Box::into_raw(Box::new(Cursor {
                bytes: bytes.clone(),
                sent: 0,
            }))
            .cast()
        })
}

unsafe extern "C" fn by_uri_read(
    context: *mut std::ffi::c_void,
    buffer: *mut std::ffi::c_char,
    len: std::ffi::c_int,
) -> std::ffi::c_int {
    // SAFETY: the cursor `by_uri_open` boxed.
    let cursor = unsafe { &mut *context.cast::<Cursor>() };
    let rest = &cursor.bytes[cursor.sent..];
    let count = rest
        .len()
        .min(usize::try_from(len).expect("a non-negative length"));
    // SAFETY: the transform passes `len` writable bytes.
    unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), buffer.cast(), count) };
    cursor.sent += count;
    READ_OCTETS.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    std::ffi::c_int::try_from(count).expect("at most `len` octets")
}

unsafe extern "C" fn by_uri_close(context: *mut std::ffi::c_void) -> std::ffi::c_int {
    // SAFETY: the cursor `by_uri_open` boxed, closed once.
    drop(unsafe { Box::from_raw(context.cast::<Cursor>()) });
    0
}

/// Registers the callbacks that serve [`RESOURCES`].
///
/// # Safety
/// The library is initialized.
unsafe fn serve_by_uri(resources: Vec<(&'static str, Vec<u8>)>) {
    *RESOURCES.lock().expect("one test thread") = resources;
    OPENS.store(0, std::sync::atomic::Ordering::Relaxed);
    READ_OCTETS.store(0, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: by the caller's contract.
    let registered = unsafe {
        crate::ffi::transforms::io::xmlSecIORegisterCallbacks(
            Some(served_matches),
            Some(by_uri_open),
            Some(by_uri_read),
            Some(by_uri_close),
        )
    };
    assert_eq!(registered, 0);
}

/// Initializes the library and its crypto for one test.
///
/// # Safety
/// Called once, on the test's thread, before [`shut_down`].
unsafe fn start_up() {
    // SAFETY: by the caller's contract.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
    }
}

/// Shuts down what [`start_up`] initialized.
///
/// # Safety
/// After [`start_up`], with every object of the test released.
unsafe fn shut_down() {
    // SAFETY: by the caller's contract.
    unsafe {
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// `plaintext` encrypted with [`aes_key`] by the method `klass`, as the
/// Base64 text of its `CipherValue` and as raw octets.
///
/// # Safety
/// The library is initialized; `klass` is a cipher, wrap or transport klass.
unsafe fn encrypted(
    klass: *const crate::ffi::transforms::XmlSecTransformKlass,
    plaintext: &[u8],
) -> (String, Vec<u8>) {
    // SAFETY: a document, a template and a context created and released
    // here.
    unsafe {
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            klass,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        let cipher_value = xmlSecTmplEncDataEnsureCipherValue(tmpl);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len()),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        let text = xml_sec_libxml2::ffi::tree::xsNodeGetContent(cipher_value.cast());
        let encoded = std::ffi::CStr::from_ptr(text.cast())
            .to_string_lossy()
            .into_owned();
        let mut size = 0;
        assert_eq!(
            crate::ffi::base64::xmlSecBase64DecodeInPlace(text, &raw mut size),
            0
        );
        let raw = std::slice::from_raw_parts(text, size).to_vec();
        crate::ffi::free(text.cast());
        xsFreeDoc(doc);
        (encoded, raw)
    }
}

/// `xml` parsed.
fn parsed(xml: &str) -> *mut crate::ffi::tree::XmlDoc {
    // SAFETY: the bytes and their length.
    let doc = unsafe {
        xml_sec_libxml2::ffi::tree::xsReadMemory(
            xml.as_ptr().cast(),
            std::ffi::c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    assert!(!doc.is_null(), "the document parses");
    doc.cast()
}

#[test]
fn an_encrypted_key_reads_its_cipher_reference_under_the_decryption_policy() {
    // An EncryptedKey is decrypted: its CipherReference is opened under the
    // decryption policy's URI classes, not verification's, so a decryption
    // policy refusing external references reads nothing.
    own_process();
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        serve_by_uri(vec![("test:wrapped", wrapped)]);
        crate::ffi::policy::republish(
            |verification| verification.uris.references = xml_sec::xmldsig::UriTypeSet::ALL,
            |_| {},
        )
        .expect("the library policy compiles");
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.uris.references = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT,
        )
        .expect("the library policy compiles");
        let doc = parsed(concat!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>"
        ));
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_ENCRYPTED_KEY;
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let result = xmlSecEncCtxDecryptToBuffer(
            ctx,
            xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
        );
        assert!(result.is_null(), "the decryption policy refuses the URI");
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "nothing was opened"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn uri_encryption_reads_its_resource_under_the_encryption_policy() {
    // The resource a caller names for encryption is read under the
    // encryption policy's limits: a verification policy refusing external
    // references and allowing one octet does not refuse it, and an
    // encryption limit below its size does.
    own_process();
    let plaintext = b"named by the caller";
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(vec![("test:plain", plaintext.to_vec())]);
        crate::ffi::policy::republish(
            |verification| {
                verification.uris.references = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT;
                // The AES key itself is read within these limits.
                verification.resources.max_external_resource_bytes = 16;
                verification.resources.max_external_resource_total_bytes = 16;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        let encrypt = || {
            let doc = xsNewDoc(c"1.0".as_ptr().cast());
            let tmpl = xmlSecTmplEncDataCreate(
                doc,
                aes128_cbc(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            xsDocSetRootElement(doc, tmpl);
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let encrypted = xmlSecEncCtxUriEncrypt(ctx, tmpl, c"test:plain".as_ptr().cast());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc);
            encrypted
        };
        assert_eq!(encrypt(), 0, "the encryption policy admits the resource");
        xml_sec_libxml2::policy::republish_encryption(
            |encryption| encryption.resources.max_external_resource_bytes = plaintext.len() - 1,
            |_| {},
        )
        .expect("the library policy compiles");
        let (encrypted, reasons) = reported(encrypt);
        assert_eq!(encrypted, -1, "the encryption limit refuses the resource");
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        shut_down();
    }
}

/// A key manager's lookup that hands back [`aes_key`] for an element without
/// a `KeyInfo` and reads the `KeyInfo` of any other.
unsafe extern "C" fn kek_or_read(node: *mut XmlNode, ctx: *mut XmlSecKeyInfoCtx) -> *mut XmlSecKey {
    if node.is_null() {
        return aes_key();
    }
    // SAFETY: the operation's node and read context.
    unsafe { crate::ffi::keysmngr::xmlSecKeysMngrGetKey(node, ctx) }
}

#[test]
fn an_encrypted_key_with_a_cipher_reference_carries_the_content_key() {
    // An EncryptedData whose KeyInfo carries EncryptedKeys with
    // CipherReferences decrypts as with libxmlsec1: the key's read reads the
    // first recipient's resource once and skips the others, the core
    // decrypts with the key it found without needing a skipped recipient's
    // resource, and the reads share the operation's aggregate limit.
    own_process();
    let plaintext = b"under one allowance";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        let total = wrapped.len() + cipher.len();
        serve_by_uri(vec![("test:wrapped", wrapped), ("test:cipher", cipher)]);
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:another-recipient\"/></CipherData>",
            "</EncryptedKey>",
            "</KeyInfo>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        for (limit, admitted) in [(total - 1, false), (total, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_external_resource_total_bytes = limit,
            )
            .expect("the library policy compiles");
            OPENS.store(0, std::sync::atomic::Ordering::Relaxed);
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            // The EncryptedKey's context takes the caller's URI settings.
            let read = &raw mut (*ctx).key_info_read_ctx;
            assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
            (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
                .transform_ctx
                .enabled_uris = 0xFFFF;
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            if admitted {
                assert!(!result.is_null(), "both reads fit in {limit}: {reasons:?}");
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result)
                    ),
                    plaintext
                );
                assert_eq!(
                    OPENS.load(std::sync::atomic::Ordering::Relaxed),
                    2,
                    "each resource was read once"
                );
            } else {
                assert!(result.is_null(), "the reads passed the limit {limit}");
                assert_eq!(
                    reasons.first(),
                    Some(&crate::ffi::errors::R_INVALID_SIZE),
                    "{reasons:?}"
                );
            }
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_keys_cipher_reference_is_listed_and_read_from_added_bytes() {
    // The KeyInfo context reads the EncryptedKey of a context with no key,
    // so its CipherReference is listed beside the content's; once both are
    // added, the decryption reads them without opening any callback, the
    // EncryptedKey's chain included.
    own_process();
    let plaintext = b"both parts added";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        serve_by_uri(Vec::new());
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>",
            "</KeyInfo>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let ctx = xmlSecEncCtxCreate(mngr);
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let read = &raw mut (*ctx).key_info_read_ctx;
        assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
        (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
            .transform_ctx
            .enabled_uris = 0xFFFF;
        let list = |ctx| {
            let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
            let listed = crate::ffi::resources::xsEncCtxListResources(
                ctx,
                root,
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            );
            assert_eq!(listed, 0, "the listing completes");
            entries
                .into_iter()
                .map(|(kind, _, through, uri, key)| (kind, through, uri, key))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            list(ctx),
            [
                (
                    2,
                    0,
                    Some("test:wrapped".to_owned()),
                    "test:wrapped".to_owned()
                ),
                (
                    2,
                    0,
                    Some("test:cipher".to_owned()),
                    "test:cipher".to_owned()
                ),
            ]
        );
        for (key, bytes) in [(c"test:wrapped", &wrapped), (c"test:cipher", &cipher)] {
            assert_eq!(
                crate::ffi::resources::xsEncCtxAddResource(
                    ctx,
                    key.as_ptr().cast(),
                    bytes.as_ptr(),
                    bytes.len(),
                ),
                0
            );
        }
        assert!(list(ctx).is_empty(), "added resources are not listed");
        let (result, reasons) = reported(|| xmlSecEncCtxDecryptToBuffer(ctx, root));
        assert!(!result.is_null(), "the added parts decrypt: {reasons:?}");
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            plaintext
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no callback was asked"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_decrypted_on_its_own_reads_added_bytes() {
    // A context in EncryptedKey mode decrypting an EncryptedKey whose
    // CipherReference bytes were added reads them, not the callbacks.
    own_process();
    // SAFETY: the library, a document, a key and a context set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let content_key = [0x5a; 16];
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &content_key);
        serve_by_uri(Vec::new());
        let doc = parsed(concat!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_ENCRYPTED_KEY;
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        assert_eq!(
            crate::ffi::resources::xsEncCtxAddResource(
                ctx,
                c"test:wrapped".as_ptr().cast(),
                wrapped.as_ptr(),
                wrapped.len(),
            ),
            0
        );
        let (result, reasons) = reported(|| xmlSecEncCtxDecryptToBuffer(ctx, root));
        assert!(!result.is_null(), "the added bytes decrypt: {reasons:?}");
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            content_key
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no callback was asked"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_decryption_listing_is_held_to_the_enabled_transforms() {
    // A context whose enabled transforms leave out Base64 refuses a
    // CipherReference transformed by it when it reads the element, so the
    // listing refuses too instead of asking for bytes no decryption reads.
    own_process();
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher\"><Transforms>",
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
            "Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
            "</Transforms></CipherReference></CipherData></EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
        let mut list = |ctx| {
            entries.clear();
            crate::ffi::resources::xsEncCtxListResources(
                ctx,
                root,
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            )
        };
        assert_eq!(list(ctx), 0, "every transform is enabled");
        assert_eq!(
            crate::ffi::list::xmlSecPtrListAdd(
                &raw mut (*ctx).transform_ctx.enabled_transforms,
                aes128_cbc().cast_mut().cast(),
            ),
            0
        );
        let (listed, reasons) = reported(|| list(ctx));
        assert_eq!(listed, -1, "Base64 is not enabled");
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_TRANSFORM_DISABLED),
            "{reasons:?}"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_veto_comes_before_its_resource_is_read() {
    // A pre-execute callback refusing an EncryptedKey's chain runs before
    // its CipherReference is read, as libxmlsec1 runs it before pumping the
    // resource: no octet reaches the operation.
    own_process();
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        serve_by_uri(vec![("test:wrapped", wrapped)]);
        let doc = parsed(concat!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>"
        ));
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_ENCRYPTED_KEY;
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        (*ctx).transform_ctx.pre_exec_callback = Some(veto);
        let result = xmlSecEncCtxDecryptToBuffer(
            ctx,
            xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
        );
        assert!(result.is_null(), "the veto refuses the chain");
        assert_eq!(
            VETOES.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the refusal is the veto's"
        );
        assert_eq!(
            READ_OCTETS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "nothing was read"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_recipient_past_the_plaintext_limit_ends_the_key_read() {
    // A recipient whose wrapped key passes `max_encryption_plaintext_bytes`
    // spends the operation's budget as an oversized resource does: the key
    // read ends there, the refusal naming that limit, instead of trying the
    // next recipient.
    own_process();
    let plaintext = b"one budget";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (oversized, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 64]);
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.resources.max_encryption_plaintext_bytes = 32,
        )
        .expect("the library policy compiles");
        let recipient = |value: &str| {
            format!(
                "{}{value}{}",
                concat!(
                    "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                    "<CipherData><CipherValue>",
                ),
                "</CipherValue></CipherData></EncryptedKey>"
            )
        };
        let doc = parsed(&format!(
            "{}{}{}{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            ),
            recipient(&oversized),
            recipient(&wrapped),
            "</KeyInfo><CipherData><CipherValue>",
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let ctx = xmlSecEncCtxCreate(mngr);
        let read = &raw mut (*ctx).key_info_read_ctx;
        assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
        let (result, reasons) = reported(|| {
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
        });
        assert!(result.is_null(), "the spent budget ends the operation");
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_recipient_past_the_resource_limit_ends_the_key_read() {
    // A recipient whose CipherReference passes a resource limit spends the
    // operation's budget: the key read ends there instead of trying the next
    // recipient under the same allowance, as the core ends an operation whose
    // budget is spent.
    own_process();
    let plaintext = b"one budget";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        let limit = wrapped.len();
        serve_by_uri(vec![
            ("test:oversized", vec![0; limit + 1]),
            ("test:wrapped", wrapped),
        ]);
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.resources.max_external_resource_bytes = limit,
        )
        .expect("the library policy compiles");
        let doc = parsed(&format!(
            "{}{}{}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherReference URI=\"test:oversized\"/></CipherData>",
                "</EncryptedKey>",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
                "</EncryptedKey>",
                "</KeyInfo>",
            ),
            "<CipherData><CipherValue>",
            cipher,
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let ctx = xmlSecEncCtxCreate(mngr);
        let read = &raw mut (*ctx).key_info_read_ctx;
        assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
        (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
            .transform_ctx
            .enabled_uris = 0xFFFF;
        let (result, reasons) = reported(|| {
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
        });
        assert!(result.is_null(), "the spent budget ends the operation");
        // The oversized resource is no valid wrap either: the limit, not the
        // unwrap, refused it.
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the next recipient was not tried"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_wrapped_key_is_recovered_on_the_signing_side() {
    // An EncryptedKey that already carries its ciphertext is a transported
    // key to recover, whatever operation reads it: a signer reusing the
    // session key a request carried gets that key, not the wrap of its
    // ciphertext text.
    own_process();
    let secret = [0x7e_u8; 32];
    // SAFETY: the library, a document, keys, a manager and a context set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &secret);
        let doc = parsed(&format!(
            "{}{wrapped}{}",
            concat!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey></KeyInfo>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(mngr);
        (*read).operation = crate::ffi::transforms::OPERATION_SIGN;
        (*read).key_req.key_id = symkeys::hmac();
        let key = xmlSecKeyCreate();
        let (status, reasons) = reported(|| {
            crate::ffi::keyinfo::xmlSecKeyInfoNodeRead(
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                key,
                read,
            )
        });
        assert_eq!(status, 0, "{reasons:?}");
        let value = crate::ffi::keys::xmlSecKeyGetValue(key);
        assert!(!value.is_null(), "a key was recovered: {reasons:?}");
        let buffer = crate::ffi::keysdata::xmlSecKeyDataBinaryValueGetBuffer(value);
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(buffer), xmlSecBufferGetSize(buffer)),
            secret,
            "the transported key, not the wrap of its ciphertext"
        );
        crate::ffi::keys::xmlSecKeyDestroy(key);
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_read_on_its_own_takes_the_operation_of_its_key_info() {
    // xmlSecEncCtxEncryptedKeyXmlRead called directly takes the operation
    // from the KeyInfo context: a fresh context decrypts, one left on
    // another operation by an earlier use does not wrap the ciphertext, and
    // a KeyInfo context without an operation is refused. A ciphertext is
    // recovered for a key that signs or encrypts too, as in a KeyInfo.
    own_process();
    let secret = [0x7e_u8; 16];
    // SAFETY: the library, a document, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &secret);
        let doc = parsed(&format!(
            "{}{wrapped}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey>"
        ));
        for (stale, operation, recovered) in [
            (0, crate::ffi::transforms::OPERATION_DECRYPT, true),
            (
                crate::ffi::transforms::OPERATION_ENCRYPT,
                crate::ffi::transforms::OPERATION_VERIFY,
                true,
            ),
            (0, crate::ffi::transforms::OPERATION_SIGN, true),
            (0, crate::ffi::transforms::OPERATION_ENCRYPT, true),
            (crate::ffi::transforms::OPERATION_DECRYPT, 0, false),
        ] {
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).operation = stale;
            (*ctx).enc_key = aes_key();
            let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*read).operation = operation;
            (*read).key_req.key_id = symkeys::aes();
            let key = xmlSecKeyCreate();
            let (status, reasons) = reported(|| {
                encrypted_key::xmlSecEncCtxEncryptedKeyXmlRead(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                    key,
                    read,
                )
            });
            let case = format!("{stale} then {operation}: {reasons:?}");
            let value = crate::ffi::keys::xmlSecKeyGetValue(key);
            if recovered {
                assert_eq!(status, 0, "{case}");
                assert!(!value.is_null(), "{case}");
                let buffer = crate::ffi::keysdata::xmlSecKeyDataBinaryValueGetBuffer(value);
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(buffer),
                        xmlSecBufferGetSize(buffer)
                    ),
                    secret,
                    "{case}"
                );
            } else {
                assert_eq!(status, -1, "{case}");
                assert!(value.is_null(), "{case}");
            }
            crate::ffi::keys::xmlSecKeyDestroy(key);
            crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
            xmlSecEncCtxDestroy(ctx);
        }
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_read_on_its_own_takes_the_key_width_of_its_key_info() {
    // An ML-KEM secret is 32 octets and the key it stands for is as wide as
    // the KeyInfo context requires: read directly, the key is cut to that
    // width as it is for an EncryptedKey in a KeyInfo. The requirements are
    // borrowed for the call: a context reading the next key with another
    // KeyInfo context does not keep them.
    own_process();
    // SAFETY: the library, a document, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let doc = parsed(include_str!(
            "../../../../../tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml"
        ));
        let node = crate::ffi::xmltree::xmlSecFindNode(
            xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()).cast(),
            c"EncryptedKey".as_ptr().cast(),
            c"http://www.w3.org/2001/04/xmlenc#".as_ptr().cast(),
        );
        assert!(!node.is_null());
        let pem =
            include_bytes!("../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-512-key.pem");
        for (bits, width) in [(128, 16), (0, 32)] {
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).enc_key = crate::ffi::app::key_load_memory(
                pem.as_ptr(),
                pem.len(),
                2, // xmlSecKeyDataFormatPem
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
            .cast();
            let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*read).operation = crate::ffi::transforms::OPERATION_DECRYPT;
            (*read).key_req.key_id = symkeys::aes();
            (*read).key_req.key_bits_size = bits;
            let key = xmlSecKeyCreate();
            assert_eq!(
                encrypted_key::xmlSecEncCtxEncryptedKeyXmlRead(ctx, node.cast(), key, read),
                0
            );
            let value = crate::ffi::keys::xmlSecKeyGetValue(key);
            assert!(!value.is_null(), "{bits}");
            let buffer = crate::ffi::keysdata::xmlSecKeyDataBinaryValueGetBuffer(value);
            assert_eq!(xmlSecBufferGetSize(buffer), width, "{bits}");
            assert!((*ctx).transform_ctx.parent_key_info_ctx.is_null());
            crate::ffi::keys::xmlSecKeyDestroy(key);
            crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
            xmlSecEncCtxDestroy(ctx);
        }
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

/// What decrypting `doc` with a context over `mngr` yields under the library
/// policy with `association` and the read `flags`, `None` when it fails.
///
/// # Safety
/// The library is initialized; `doc` and `mngr` are live.
unsafe fn decrypted_associating(
    doc: *mut crate::ffi::tree::XmlDoc,
    mngr: *mut crate::ffi::keysmngr::XmlSecKeysMngr,
    association: xml_sec::policy::ReferenceListAssociation,
    flags: std::ffi::c_uint,
) -> Option<Vec<u8>> {
    let mut pinned =
        crate::ffi::policy::Pinned::current(here!("test")).expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut pinned.decryption).reference_list_association = association;
    // SAFETY: by the caller's contract; a context created and released here.
    unsafe {
        let ctx = xmlSecEncCtxCreate(mngr);
        // An EncryptedKey may name the key that wraps it by another.
        (*ctx).key_info_read_ctx.max_encrypted_key_level = 2;
        (*ctx).key_info_read_ctx.flags |= flags;
        crate::ffi::transforms::ctx::pin_run(&raw mut (*ctx).transform_ctx, &pinned);
        let result = xmlSecEncCtxDecryptToBuffer(
            ctx,
            xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
        );
        let plaintext = (!result.is_null()).then(|| {
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec()
        });
        xmlSecEncCtxDestroy(ctx);
        plaintext
    }
}

#[test]
fn a_reference_list_binds_a_transported_key_only_under_a_policy_requiring_it() {
    // XML Encryption 1.1 section 3.6: the list names what is encrypted under
    // the key, data by DataReference and wrapped keys by KeyReference. A
    // policy that requires the association refuses the key for anything
    // else, at the content and at a wrapped key alike. libxmlsec1 skips the
    // list, whatever it names.
    use xml_sec::policy::ReferenceListAssociation::{Preferred, Required};
    own_process();
    let plaintext = b"listed";
    // SAFETY: the library, documents, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (content, _) = encrypted(crate::ffi::transforms::ciphers::aes128_gcm(), plaintext);
        // Every key is [`aes_key`], so each level wraps those octets.
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrInit(mngr.cast()),
            0
        );
        let stored = aes_key();
        assert_eq!(
            crate::ffi::keys::xmlSecKeySetName(stored, c"kek".as_ptr().cast()),
            0
        );
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr.cast(), stored.cast()),
            0
        );
        let key = |id: &str, key_info: &str, list: &str| {
            format!(
                "<EncryptedKey Id=\"{id}\"><EncryptionMethod \
                 Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>\
                 <ds:KeyInfo>{key_info}</ds:KeyInfo>\
                 <CipherData><CipherValue>{wrapped}</CipherValue></CipherData>{list}</EncryptedKey>"
            )
        };
        let list = |kind: &str, uri: &str| {
            format!("<ReferenceList><{kind} URI=\"{uri}\"/></ReferenceList>")
        };
        let named = "<ds:KeyName>kek</ds:KeyName>";
        let nested = |list: &str| key("outer", &key("inner", named, list), "");
        let stop = encrypted_key::FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION;
        let missing = "<ds:KeyName>missing</ds:KeyName>";
        for (key_info, allowed) in [
            // A withheld key is not tried, so one that no key unwraps does
            // not end a read that stops on the first failure.
            (
                key("a", missing, &list("DataReference", "#other"))
                    + &key("k", named, &list("DataReference", "#data")),
                true,
            ),
            (key("k", named, ""), true),
            (key("k", named, &list("DataReference", "#data")), true),
            (key("k", named, &list("DataReference", "#other")), false),
            (key("k", named, &list("KeyReference", "#data")), false),
            (nested(""), true),
            (nested(&list("KeyReference", "#outer")), true),
            (nested(&list("KeyReference", "#other")), false),
            (nested(&list("DataReference", "#data")), false),
            // The read passes over a key its list withholds and takes the
            // next one, as the core does.
            (
                key("a", named, &list("DataReference", "#other"))
                    + &key("k", named, &list("DataReference", "#data")),
                true,
            ),
            (
                key(
                    "outer",
                    &(key("a", named, &list("KeyReference", "#other"))
                        + &key("inner", named, &list("KeyReference", "#outer"))),
                    "",
                ),
                true,
            ),
        ] {
            let doc = parsed(&format!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
                 xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"data\">\
                 <EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/>\
                 <ds:KeyInfo>{key_info}</ds:KeyInfo>\
                 <CipherData><CipherValue>{content}</CipherValue></CipherData></EncryptedData>"
            ));
            assert_eq!(
                decrypted_associating(doc, mngr, Preferred, 0).as_deref(),
                Some(&plaintext[..]),
                "{key_info}"
            );
            for flags in [0, stop] {
                assert_eq!(
                    decrypted_associating(doc, mngr, Required, flags).as_deref(),
                    allowed.then_some(&plaintext[..]),
                    "{flags:#x}: {key_info}"
                );
            }
            // Under the other policy the failed first key does end that read.
            assert_eq!(
                decrypted_associating(doc, mngr, Preferred, stop).is_none(),
                key_info.contains(missing),
                "{key_info}"
            );
            xsFreeDoc(doc.cast());
        }
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

#[test]
fn a_preferring_read_keeps_the_key_of_the_first_child_whatever_a_later_list_names() {
    // The two children yield different keys. libxmlsec1 takes the first one,
    // so content under it decrypts and content under the listed second one
    // does not; a policy that requires the list takes the second. Taking the
    // listed child first in both cases would refuse the first document.
    use xml_sec::policy::ReferenceListAssociation::{Preferred, Required};
    own_process();
    let plaintext = b"first child";
    // SAFETY: the library, documents, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        // The content key is [`aes_key`]; the other key does not open it.
        let (content, _) = encrypted(crate::ffi::transforms::ciphers::aes128_gcm(), plaintext);
        let wrap = crate::ffi::transforms::ciphers::kw_aes128;
        let (right, _) = encrypted(wrap(), &[0x5a; 16]);
        let (wrong, _) = encrypted(wrap(), &[0x33; 16]);
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrInit(mngr.cast()),
            0
        );
        let stored = aes_key();
        assert_eq!(
            crate::ffi::keys::xmlSecKeySetName(stored, c"kek".as_ptr().cast()),
            0
        );
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr.cast(), stored.cast()),
            0
        );
        let key = |wrapped: &str, uri: &str| {
            format!(
                "<EncryptedKey><EncryptionMethod \
                 Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>\
                 <ds:KeyInfo><ds:KeyName>kek</ds:KeyName></ds:KeyInfo>\
                 <CipherData><CipherValue>{wrapped}</CipherValue></CipherData>\
                 <ReferenceList><DataReference URI=\"{uri}\"/></ReferenceList></EncryptedKey>"
            )
        };
        for (first, listed, association) in
            [(&right, &wrong, Preferred), (&wrong, &right, Required)]
        {
            let doc = parsed(&format!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
                 xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"data\">\
                 <EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/>\
                 <ds:KeyInfo>{}{}</ds:KeyInfo>\
                 <CipherData><CipherValue>{content}</CipherValue></CipherData></EncryptedData>",
                key(first, "#other"),
                key(listed, "#data"),
            ));
            for tried in [Preferred, Required] {
                assert_eq!(
                    decrypted_associating(doc, mngr, tried, 0).as_deref(),
                    (tried == association).then_some(&plaintext[..]),
                    "{tried:?} where {association:?} finds the key"
                );
            }
            xsFreeDoc(doc.cast());
        }
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

#[test]
fn a_key_whose_source_cannot_be_read_opens_nothing_when_its_list_is_required() {
    // The chain unwraps the outer key without projecting the document, so a
    // policy that refuses to project the inner EncryptedKey leaves its list
    // unread. Such a key is not one without a list: a policy that requires
    // the association refuses it, one that does not still uses it.
    use xml_sec::policy::ReferenceListAssociation::{Preferred, Required};
    own_process();
    // SAFETY: the library, a document, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrInit(mngr.cast()),
            0
        );
        let stored = aes_key();
        assert_eq!(
            crate::ffi::keys::xmlSecKeySetName(stored, c"kek".as_ptr().cast()),
            0
        );
        assert_eq!(
            crate::ffi::crypto::xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr.cast(), stored.cast()),
            0
        );
        let method = "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>";
        let data = format!("<CipherData><CipherValue>{wrapped}</CipherValue></CipherData>");
        let doc = parsed(&format!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\" \
             xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"outer\">{method}<ds:KeyInfo>\
             <EncryptedKey>{method}<ds:KeyInfo><ds:KeyName>kek</ds:KeyName></ds:KeyInfo>{data}\
             <ReferenceList><KeyReference URI=\"#other\"/></ReferenceList></EncryptedKey>\
             </ds:KeyInfo>{data}</EncryptedKey>"
        ));
        for (association, opened) in [(Preferred, true), (Required, false)] {
            let mut pinned = crate::ffi::policy::Pinned::current(here!("test"))
                .expect("the library policy compiles");
            let policy = std::sync::Arc::make_mut(&mut pinned.decryption);
            policy.reference_list_association = association;
            policy.resources.max_xml_nodes = 1;
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).key_info_read_ctx.max_encrypted_key_level = 2;
            crate::ffi::transforms::ctx::pin_run(&raw mut (*ctx).transform_ctx, &pinned);
            let result = xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            );
            assert_eq!(!result.is_null(), opened, "{association:?}");
            xmlSecEncCtxDestroy(ctx);
        }
        xsFreeDoc(doc.cast());
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

#[test]
fn a_key_without_octets_is_passed_over_without_a_report() {
    // Admission looks at the octets of every recovered key. An RSA or ML-KEM
    // key has none, which is no failure: the application's callback hears
    // nothing, and the key's own layout is not read as a buffer.
    own_process();
    // SAFETY: the library and keys set up and released here, on this thread.
    unsafe {
        start_up();
        for pem in [
            &include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem")[..],
            &include_bytes!("../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-512-key.pem")
                [..],
        ] {
            let key: *mut XmlSecKey = crate::ffi::app::key_load_memory(
                pem.as_ptr(),
                pem.len(),
                2, // xmlSecKeyDataFormatPem
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
            .cast();
            assert!(!key.is_null());
            let (found, reasons) = reported(|| key_source::octets(key).is_some());
            assert_eq!((found, reasons), (false, Vec::new()));
            crate::ffi::keys::xmlSecKeyDestroy(key);
        }
        let key = aes_key();
        assert_eq!(key_source::octets(key), Some(&[0x5a; 16][..]));
        crate::ffi::keys::xmlSecKeyDestroy(key);
        shut_down();
    }
}

#[test]
fn an_encrypted_key_that_yields_no_key_is_refused_or_passed_over() {
    // Several EncryptedKey elements may carry the key for different
    // recipients, so one that does not decrypt, or decrypts to nothing, is
    // passed over without a key unless the KeyInfo context asks to stop
    // there. A key that decrypts but cannot be read, because no key klass is
    // required or it is shorter than required, is refused either way.
    own_process();
    let stop = encrypted_key::FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION;
    let kw = "http://www.w3.org/2001/04/xmlenc#kw-aes128";
    let oaep = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
    // SAFETY: the library, documents, keys and contexts set up and released
    // here, on this thread alone.
    unsafe {
        // RSA-OAEP without a digest uses SHA-1.
        start_up_enabling(crate::ffi::transforms::digests::sha1());
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x7e; 16]);
        let empty = rsa_transported(crate::ffi::transforms::transport::rsa_oaep(), &[]);
        let mut tampered = wrapped.clone().into_bytes();
        tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("Base64 digits");
        let aes = symkeys::aes();
        let none = std::ptr::null();
        for (case, method, value, flags, key_id, bits, status, reason) in [
            ("tampered", kw, &tampered, 0, aes, 0, 0, None),
            (
                "tampered, stopping",
                kw,
                &tampered,
                stop,
                aes,
                0,
                -1,
                Some(crate::ffi::errors::R_XMLSEC_FAILED),
            ),
            ("empty", oaep, &empty, 0, aes, 0, 0, None),
            (
                "empty, stopping",
                oaep,
                &empty,
                stop,
                aes,
                0,
                -1,
                Some(crate::ffi::errors::R_INVALID_DATA),
            ),
            (
                "no key klass",
                kw,
                &wrapped,
                0,
                none,
                0,
                -1,
                Some(crate::ffi::errors::R_INVALID_KEY_DATA),
            ),
            (
                "too short a key",
                kw,
                &wrapped,
                0,
                aes,
                256,
                -1,
                Some(crate::ffi::errors::R_XMLSEC_FAILED),
            ),
        ] {
            let doc = parsed(&format!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">\
                 <EncryptionMethod Algorithm=\"{method}\"/>\
                 <CipherData><CipherValue>{value}</CipherValue></CipherData></EncryptedKey>"
            ));
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).enc_key = if method == oaep { rsa_key() } else { aes_key() };
            let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
            (*read).operation = crate::ffi::transforms::OPERATION_DECRYPT;
            (*read).flags |= flags;
            (*read).key_req.key_id = key_id;
            (*read).key_req.key_bits_size = bits;
            let key = xmlSecKeyCreate();
            let (result, reasons) = reported(|| {
                encrypted_key::xmlSecEncCtxEncryptedKeyXmlRead(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                    key,
                    read,
                )
            });
            assert_eq!(result, status, "{case}: {reasons:?}");
            // The read's own report comes last, above what caused it.
            if let Some(reason) = reason {
                assert_eq!(reasons.last(), Some(&reason), "{case}: {reasons:?}");
            }
            // Only the empty key's decryption leaves a result, without data.
            let result = (*ctx).result;
            assert_eq!(!result.is_null(), value != &tampered, "{case}: {reasons:?}");
            if value == &empty {
                assert!(xmlSecBufferGetData(result).is_null(), "{case}");
            }
            assert!(
                crate::ffi::keys::xmlSecKeyGetValue(key).is_null(),
                "{case}: no key is left behind"
            );
            crate::ffi::keys::xmlSecKeyDestroy(key);
            crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
        }
        shut_down();
    }
}

#[test]
fn a_key_info_that_cannot_be_written_leaves_the_result_unplaced() {
    // The KeyInfo is written before the cipher value, as libxmlsec1 master
    // orders them: when no key wraps the content key, the context does not
    // claim its result went into the document.
    own_process();
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherValue/></CipherData></EncryptedKey></KeyInfo>",
            "<CipherData><CipherValue/></CipherData></EncryptedData>"
        ));
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let (status, reasons) = reported(|| {
            xmlSecEncCtxBinaryEncrypt(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                b"content".as_ptr(),
                7,
            )
        });
        assert_eq!(status, -1, "{reasons:?}");
        assert!(!(*ctx).result.is_null(), "the content was encrypted");
        assert_eq!((*ctx).result_replaced, 0, "{reasons:?}");
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_nested_key_reference_takes_the_policy_of_the_operation_its_key_serves() {
    // The KeyInfo of an EncryptedKey is read to decrypt that key, but for the
    // operation the outermost read serves: under a verification its
    // RetrievalMethod is held to the verification policy's URI classes, not
    // to the decryption policy's wider ones.
    own_process();
    // SAFETY: the library, a document, contexts, keys and a manager set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x11; 16]);
        crate::ffi::policy::republish(
            |verification| {
                verification.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL,
        )
        .expect("the library policy compiles");
        let doc = parsed(&format!(
            "{}{wrapped}{}",
            concat!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<RetrievalMethod URI=\"http://example.com/kek\" ",
                "Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/></KeyInfo>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey></KeyInfo>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(crate::ffi::keysmngr::xmlSecKeysMngrGetKey);
        for (operation, refused) in [
            (crate::ffi::transforms::OPERATION_VERIFY, true),
            (crate::ffi::transforms::OPERATION_DECRYPT, false),
        ] {
            // The decryption control reaches the input callbacks; the
            // verification opens nothing.
            serve_by_uri(vec![("http://example.com/kek", b"<kek/>".to_vec())]);
            let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(mngr);
            (*read).operation = operation;
            (*read).key_req.key_id = symkeys::hmac();
            (*read).retrieval_method_ctx.enabled_uris = 0xFFFF;
            let key = xmlSecKeyCreate();
            let (_, reasons) = reported(|| {
                crate::ffi::keyinfo::xmlSecKeyInfoNodeRead(
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                    key,
                    read,
                )
            });
            assert_eq!(
                reasons.contains(&crate::ffi::errors::R_INVALID_URI_TYPE),
                refused,
                "operation {operation}: {reasons:?}"
            );
            assert_eq!(
                OPENS.load(std::sync::atomic::Ordering::Relaxed),
                usize::from(!refused),
                "operation {operation}: {reasons:?}"
            );
            crate::ffi::keys::xmlSecKeyDestroy(key);
            crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_read_on_its_own_takes_the_policy_of_the_operation_its_key_serves() {
    // As above for xmlSecEncCtxEncryptedKeyXmlRead called directly, whose
    // KeyInfo context no read has pinned: its operation, not the decryption
    // recovering the key, governs the EncryptedKey's own RetrievalMethod. An
    // earlier decryption refused on the same context leaves nothing behind
    // for a verification.
    own_process();
    // SAFETY: the library, documents, contexts, keys and a manager set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x11; 16]);
        crate::ffi::policy::republish(
            |verification| {
                verification.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT;
            },
            |_| {},
        )
        .expect("the library policy compiles");
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL,
        )
        .expect("the library policy compiles");
        let doc = parsed(&format!(
            "{}{wrapped}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<RetrievalMethod URI=\"http://example.com/kek\" ",
                "Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/></KeyInfo>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(crate::ffi::keysmngr::xmlSecKeysMngrGetKey);
        for (earlier, operation, refused) in [
            (None, crate::ffi::transforms::OPERATION_VERIFY, true),
            (
                Some(crate::ffi::transforms::OPERATION_DECRYPT),
                crate::ffi::transforms::OPERATION_VERIFY,
                true,
            ),
            (None, crate::ffi::transforms::OPERATION_DECRYPT, false),
        ] {
            serve_by_uri(vec![("http://example.com/kek", b"<kek/>".to_vec())]);
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).key_info_read_ctx.retrieval_method_ctx.enabled_uris = 0xFFFF;
            let read_as = |operation, node| {
                let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(mngr);
                (*read).operation = operation;
                (*read).key_req.key_id = symkeys::hmac();
                let key = xmlSecKeyCreate();
                let (_, reasons) = reported(|| {
                    encrypted_key::xmlSecEncCtxEncryptedKeyXmlRead(ctx, node, key, read)
                });
                assert!(crate::ffi::keys::xmlSecKeyGetValue(key).is_null());
                crate::ffi::keys::xmlSecKeyDestroy(key);
                crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
                reasons
            };
            if let Some(earlier) = earlier {
                // Refused for its missing node, before anything is read.
                assert_eq!(
                    read_as(earlier, std::ptr::null_mut()),
                    [crate::ffi::errors::R_ASSERTION]
                );
            }
            let reasons = read_as(operation, root);
            let case = format!("{earlier:?} then {operation}: {reasons:?}");
            assert_eq!(
                reasons.contains(&crate::ffi::errors::R_INVALID_URI_TYPE),
                refused,
                "{case}"
            );
            assert_eq!(
                OPENS.load(std::sync::atomic::Ordering::Relaxed),
                usize::from(!refused),
                "{case}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn no_resource_is_read_once_a_limit_refused_a_read_of_the_operation() {
    // A refusal by a resource limit spends the operation's budget wherever
    // it happened, a key lookup's nested read included: a later read of the
    // same operation is refused before it opens anything.
    own_process();
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(vec![("test:content", vec![0; 32])]);
        let pinned = crate::ffi::policy::Pinned::current(crate::ffi::errors::here!("test"))
            .expect("a revision is published");
        let doc = parsed("<root/>");
        // A Base64 limit refused work of the operation, not a read.
        let limit = crate::ffi::transforms::ctx::Limit {
            name: "max_base64_transform_output_bytes",
            max: 16,
        };
        let refused = crate::ffi::policy::Spent {
            refused_by: Some(limit),
            ..crate::ffi::policy::Spent::default()
        };
        let prefs = crate::ffi::transforms::ctx::xmlSecTransformCtxCreate();
        (*prefs).enabled_uris = 0xFFFF;
        let mut scope = crate::ffi::transforms::ctx::ResourceScope::new(
            &pinned,
            crate::ffi::policy::Side::Decrypt,
            refused,
        );
        let (read, _) = reported(|| {
            crate::ffi::transforms::ctx::read_resource(
                prefs,
                b"test:content",
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                doc.cast(),
                &mut scope,
            )
        });
        assert!(read.is_none());
        assert_eq!(
            scope.refused_by,
            Some(limit),
            "the refusal stays the operation's, naming the limit that refused"
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "nothing was opened"
        );
        crate::ffi::transforms::ctx::xmlSecTransformCtxDestroy(prefs);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_recovered_key_is_bounded_by_the_decryption_depth() {
    // A carried EncryptedKey is recovered under the decryption policy even
    // on the signing side, so that policy's key reference depth bounds it,
    // not the depth of the operation that reads it.
    own_process();
    let secret = [0x7e_u8; 32];
    // SAFETY: the library, a document, keys, a manager and contexts set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &secret);
        let doc = parsed(&format!(
            "{}{wrapped}{}",
            concat!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey></KeyInfo>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        // Depth 0 refuses the key with the depth diagnostic; depth 1, the
        // control, recovers it from the same document.
        for (depth, recovered) in [(0, false), (1, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_key_info_reference_depth = depth,
            )
            .expect("the library policy compiles");
            let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(mngr);
            (*read).operation = crate::ffi::transforms::OPERATION_SIGN;
            (*read).key_req.key_id = symkeys::hmac();
            let key = xmlSecKeyCreate();
            let (_, reasons) = reported(|| {
                crate::ffi::keyinfo::xmlSecKeyInfoNodeRead(
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                    key,
                    read,
                )
            });
            let value = crate::ffi::keys::xmlSecKeyGetValue(key);
            assert_eq!(!value.is_null(), recovered, "depth {depth}: {reasons:?}");
            if recovered {
                let buffer = crate::ffi::keysdata::xmlSecKeyDataBinaryValueGetBuffer(value);
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(buffer),
                        xmlSecBufferGetSize(buffer)
                    ),
                    secret
                );
            } else {
                assert!(
                    reasons.contains(&crate::ffi::errors::R_INVALID_SIZE),
                    "the depth limit refused the read: {reasons:?}"
                );
            }
            crate::ffi::keys::xmlSecKeyDestroy(key);
            crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_nested_recipient_past_the_resource_limit_ends_the_key_read() {
    // The EncryptedKey in a recipient's KeyInfo is a part of the same key
    // read: its CipherReference passing a resource limit spends the
    // operation's budget, so the read ends there rather than taking the
    // enclosing recipient for a miss and trying the next one.
    own_process();
    let plaintext = b"one budget, nested";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        let limit = wrapped.len();
        serve_by_uri(vec![
            ("test:oversized", vec![0; limit + 1]),
            ("test:wrapped", wrapped),
        ]);
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.resources.max_external_resource_bytes = limit,
        )
        .expect("the library policy compiles");
        let doc = parsed(&format!(
            "{}{}{}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherReference URI=\"test:oversized\"/></CipherData>",
                "</EncryptedKey>",
                "</KeyInfo>",
                "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
                "</EncryptedKey>",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
                "</EncryptedKey>",
                "</KeyInfo>",
            ),
            "<CipherData><CipherValue>",
            cipher,
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let ctx = xmlSecEncCtxCreate(mngr);
        let read = &raw mut (*ctx).key_info_read_ctx;
        // The recipient and the EncryptedKey in its KeyInfo are two levels.
        (*read).max_encrypted_key_level = 2;
        assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
        let recipient = (*read).enc_ctx.cast::<XmlSecEncCtx>();
        (*recipient).transform_ctx.enabled_uris = 0xFFFF;
        // The EncryptedKey in the recipient's KeyInfo takes the same URIs.
        let nested_read = &raw mut (*recipient).key_info_read_ctx;
        assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(nested_read), 0);
        (*(*nested_read).enc_ctx.cast::<XmlSecEncCtx>())
            .transform_ctx
            .enabled_uris = 0xFFFF;
        let (result, reasons) = reported(|| {
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
        });
        assert!(
            result.is_null(),
            "the spent budget ends the operation: {reasons:?}"
        );
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "neither the enclosing recipient's nor the next recipient's resource was opened"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn nested_encrypted_keys_share_the_base64_allowance() {
    // The Base64 output limit is cumulative per operation: the CipherValues
    // of an EncryptedKey and of the EncryptedKey in its KeyInfo decode
    // within one allowance, not one each.
    own_process();
    let content_key = [0x5a_u8; 16];
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (value, wrapped) =
            encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &content_key);
        let total = 2 * wrapped.len();
        let doc = parsed(&format!(
            "{}{value}{}{value}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey></KeyInfo><CipherData><CipherValue>",
            "</CipherValue></CipherData></EncryptedKey>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        for (limit, admitted) in [(total - 1, false), (total, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_base64_transform_output_bytes = limit,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            assert_eq!(
                !result.is_null(),
                admitted,
                "{total} octets decoded under {limit}: {reasons:?}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_key_read_past_the_operations_limit_fails_the_decryption() {
    // What the key read spent is checked against the decryption's own
    // aggregate limit even when the decryption reads nothing more: an
    // EncryptedData with a CipherValue cannot hide a key read past it.
    own_process();
    let plaintext = b"read inline";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        let doc = parsed(&format!(
            "{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(charging_lookup);
        for (limit, admitted) in [(KEY_READ_OCTETS - 1, false), (KEY_READ_OCTETS, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_external_resource_total_bytes = limit,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            assert_eq!(
                !result.is_null(),
                admitted,
                "a key read of {KEY_READ_OCTETS} under {limit}: {reasons:?}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

/// A key manager's lookup that republishes an encryption policy admitting
/// no key wrap while it answers, then hands back [`aes_key`].
unsafe extern "C" fn wrap_refusing_lookup(
    _node: *mut XmlNode,
    _ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    xml_sec_libxml2::policy::republish_encryption(
        |encryption| encryption.key_wrap_algorithms = Some(std::collections::BTreeSet::new()),
        |_| {},
    )
    .expect("the library policy compiles");
    aes_key()
}

#[test]
fn an_encrypted_key_is_written_under_the_operations_revision() {
    // The EncryptedKey an encryption writes into its KeyInfo is a part of
    // that encryption: a republish while its key is looked up takes effect
    // for later operations, not for the wrap this one writes. The first
    // encryption writes the wrapped key; the next one, under the revision
    // admitting no key wrap, refuses the same wrap.
    own_process();
    // SAFETY: the library, documents, contexts, keys and a manager set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(wrap_refusing_lookup);
        for (revision, wrapped) in [("the first", true), ("the next", false)] {
            let doc = xsNewDoc(c"1.0".as_ptr().cast());
            let tmpl = xmlSecTmplEncDataCreate(
                doc,
                aes128_cbc(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            xsDocSetRootElement(doc, tmpl);
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            let key_info =
                crate::ffi::templates::xmlSecTmplEncDataEnsureKeyInfo(tmpl, std::ptr::null());
            let encrypted_key = crate::ffi::templates::xmlSecTmplKeyInfoAddEncryptedKey(
                key_info,
                crate::ffi::transforms::ciphers::kw_aes128(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            let wrapped_value = xmlSecTmplEncDataEnsureCipherValue(encrypted_key);
            assert!(!wrapped_value.is_null());
            let ctx = xmlSecEncCtxCreate(mngr);
            let content = b"wrapped under its own revision";
            let (encrypted, reasons) =
                reported(|| xmlSecEncCtxBinaryEncrypt(ctx, tmpl, content.as_ptr(), content.len()));
            assert_eq!(
                encrypted == 0,
                wrapped,
                "{revision} encryption: {reasons:?}"
            );
            if wrapped {
                assert!(
                    crate::ffi::xmltree::trimmed_content(wrapped_value)
                        .is_some_and(|value| !value.is_empty()),
                    "the wrapped key was written"
                );
            }
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

/// A key manager's lookup that hands back [`aes_key`].
unsafe extern "C" fn aes_lookup(
    _node: *mut XmlNode,
    _ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    aes_key()
}

/// An `EncryptedData` template, the root of a new document, whose `KeyInfo`
/// holds `recipients` `EncryptedKey` templates wrapping with AES-128.
///
/// # Safety
/// The library is initialized.
unsafe fn template_with_recipients(
    recipients: usize,
) -> (*mut crate::ffi::tree::XmlDoc, *mut XmlNode) {
    // SAFETY: a document and its template created here.
    unsafe {
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        if recipients > 0 {
            let key_info =
                crate::ffi::templates::xmlSecTmplEncDataEnsureKeyInfo(tmpl, std::ptr::null());
            for _ in 0..recipients {
                let encrypted_key = crate::ffi::templates::xmlSecTmplKeyInfoAddEncryptedKey(
                    key_info,
                    crate::ffi::transforms::ciphers::kw_aes128(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                );
                assert!(!xmlSecTmplEncDataEnsureCipherValue(encrypted_key).is_null());
            }
        }
        (doc.cast(), tmpl)
    }
}

#[test]
fn an_encryption_writes_no_more_recipients_than_its_policy_allows() {
    // A KeyInfo holding more EncryptedKey templates than the encryption
    // policy's max_encryption_recipients is refused, as the core refuses
    // such an envelope; at the limit it is written.
    own_process();
    // SAFETY: the library, documents, contexts, keys and a manager set up
    // and released here, on this thread alone.
    unsafe {
        start_up();
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(aes_lookup);
        for (limit, encrypted) in [(1, -1), (2, 0)] {
            xml_sec_libxml2::policy::republish_encryption(
                |encryption| encryption.resources.max_encryption_recipients = limit,
                |_| {},
            )
            .expect("the library policy compiles");
            let (doc, tmpl) = template_with_recipients(2);
            let ctx = xmlSecEncCtxCreate(mngr);
            let content = b"for two recipients";
            assert_eq!(
                xmlSecEncCtxBinaryEncrypt(ctx, tmpl, content.as_ptr(), content.len()),
                encrypted,
                "two recipients under a limit of {limit}"
            );
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
        }
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

#[test]
fn an_encryption_writes_no_document_past_its_size_limit() {
    // The cipher value and its KeyInfo are part of the document the
    // encryption leaves: one byte short of that document's size refuses it,
    // as the core refuses an output past max_xml_document_bytes, and leaves
    // the caller's template as it was rather than filled past the limit.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let content = [0x61_u8; 64];
        let encrypt = || {
            let (doc, tmpl) = template_with_recipients(0);
            let before = crate::ffi::tree::nodes::dump(tmpl);
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let status = xmlSecEncCtxBinaryEncrypt(ctx, tmpl, content.as_ptr(), content.len());
            let size = crate::ffi::tree::nodes::dump(doc).map_or(0, |xml| xml.len());
            let unchanged = crate::ffi::tree::nodes::dump(tmpl) == before;
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
            (status, size, unchanged)
        };
        let (status, size, _) = encrypt();
        assert_eq!(status, 0);
        for (limit, expected) in [(size - 1, -1), (size, 0)] {
            xml_sec_libxml2::policy::republish_encryption(
                |encryption| encryption.resources.max_xml_document_bytes = limit,
                |_| {},
            )
            .expect("the library policy compiles");
            let (status, _, unchanged) = encrypt();
            assert_eq!(status, expected, "a {size}-byte document under {limit}");
            assert_eq!(unchanged, expected < 0, "the template under {limit}");
        }
        shut_down();
    }
}

#[test]
fn a_decryption_reads_key_references_under_the_decryption_policy() {
    // Verification admits external RetrievalMethods, decryption does not: a
    // key read for a decryption opens none, so no input callback sees the
    // URI an encrypted document names.
    own_process();
    crate::ffi::policy::republish(
        |verification| {
            verification.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
        },
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document, a context and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(vec![("test:key", vec![0x5a; 16])]);
        let (cipher, _) = encrypted(aes128_cbc(), b"under the decryption policy");
        let doc = parsed(&format!(
            "{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<RetrievalMethod URI=\"test:key\" ",
                "Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/>",
                "</KeyInfo><CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let ctx = xmlSecEncCtxCreate(mngr);
        (*ctx).key_info_read_ctx.retrieval_method_ctx.enabled_uris = 0xFFFF;
        let (result, reasons) = reported(|| {
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
        });
        assert!(result.is_null(), "no key was found: {reasons:?}");
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "the decryption policy refused the URI before any read"
        );
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_decryption_leaves_no_document_past_its_size_limit() {
    // An EncryptedData naming its ciphertext by CipherReference is short, its
    // plaintext long and non-ASCII, which a document declaring no encoding
    // writes as character references: the document the replacement leaves
    // is held to max_xml_document_bytes as it writes it. One byte short of
    // that size refuses the replacement before the tree changes, as the core
    // refuses it; exactly that size lets it through.
    own_process();
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let plaintext = format!("<data>{}</data>", "\u{e9}".repeat(200));
        let (_, cipher) = encrypted(aes128_cbc(), plaintext.as_bytes());
        serve_by_uri(vec![("test:cipher", cipher)]);
        let document = format!(
            "<root>{}{}</root>",
            "<pad/>".repeat(60),
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" ",
                "Type=\"http://www.w3.org/2001/04/xmlenc#Element\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
                "</EncryptedData>"
            )
        );
        // The decryption under `maximum`: its status, its reasons and the
        // size of the document it leaves.
        let decrypt = |maximum: usize| {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_xml_document_bytes = maximum,
            )
            .expect("the library policy compiles");
            let doc = parsed(&document);
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
            let encrypted_data = xml_sec_libxml2::ffi::tree::xsNodeGetLast(root);
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let (status, reasons) = reported(|| xmlSecEncCtxDecrypt(ctx, encrypted_data));
            let unchanged = xml_sec_libxml2::ffi::tree::xsNodeGetLast(root) == encrypted_data;
            let size =
                crate::ffi::tree::nodes::dump(doc.cast::<XmlNode>()).map_or(0, |xml| xml.len());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
            (status, reasons, unchanged, size)
        };
        let (status, reasons, _, size) = decrypt(1 << 20);
        assert_eq!(status, 0, "{reasons:?}");
        let (status, reasons, unchanged, _) = decrypt(size - 1);
        assert_eq!(status, -1, "a {size}-byte result under {}", size - 1);
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_INVALID_SIZE),
            "{reasons:?}"
        );
        assert!(unchanged, "the EncryptedData stays in place");
        let (status, reasons, ..) = decrypt(size);
        assert_eq!(status, 0, "a {size}-byte result under {size}: {reasons:?}");
        shut_down();
    }
}

#[test]
fn an_xml_encryption_holds_its_source_to_the_encryption_xml_policy() {
    // The document was parsed under a verification policy that admits its
    // internal DTD; the encryption policy does not, so the encryption
    // refuses the source before writing anything, as the core does.
    own_process();
    crate::ffi::policy::republish(
        |verification| verification.xml.allow_internal_dtd = true,
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: the library, a document and a context set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let target = parsed(concat!(
            "<!DOCTYPE root [<!ENTITY e \"declared\">]>",
            "<root><secret>&e;</secret></root>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
        let secret = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        let tmpl = xmlSecTmplEncDataCreate(
            target.cast(),
            aes128_cbc(),
            std::ptr::null(),
            c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let (status, reasons) = reported(|| xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret));
        assert_eq!(status, -1, "{reasons:?}");
        assert_eq!(
            xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root),
            secret,
            "the element stays in place"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(target.cast());
        shut_down();
    }
}

#[test]
fn an_xml_encryption_counts_a_template_linked_elsewhere_in_the_document() {
    // The template is linked in the document beside the element it
    // encrypts: the replacement moves it into the element's place, so the
    // document holds the filled template once. One byte short of the
    // result's size refuses the encryption; exactly that size lets it
    // through.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let encrypt = |maximum: usize| {
            xml_sec_libxml2::policy::republish_encryption(
                |encryption| encryption.resources.max_xml_document_bytes = maximum,
                |_| {},
            )
            .expect("the library policy compiles");
            let target = parsed(&format!(
                "<root>{}<secret>hidden</secret></root>",
                "<pad/>".repeat(100)
            ));
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
            let secret = xml_sec_libxml2::ffi::tree::xsNodeGetLast(root);
            let tmpl = xmlSecTmplEncDataCreate(
                target.cast(),
                aes128_cbc(),
                std::ptr::null(),
                c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
                std::ptr::null(),
                std::ptr::null(),
            );
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            assert!(!xml_sec_libxml2::ffi::tree::xsAddChild(root, tmpl).is_null());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let status = xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret);
            // Measured as the limit is enforced, as the document writes it.
            let size = crate::ffi::tree::nodes::dump_in_document(target.cast::<XmlNode>())
                .map_or(0, |xml| xml.len());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(target.cast());
            (status, size)
        };
        let (status, size) = encrypt(1 << 20);
        assert_eq!(status, 0);
        assert_eq!(
            encrypt(size - 1).0,
            -1,
            "a {size}-byte document under {}",
            size - 1
        );
        assert_eq!(encrypt(size).0, 0, "a {size}-byte document under {size}");
        shut_down();
    }
}

#[test]
fn an_xml_encryption_measures_the_document_it_replaces_into() {
    // An unlinked template replaces an element: the document the encryption
    // leaves is the element's, its octets gone and the template's in their
    // place, and one byte short of its size refuses the encryption. The
    // template's non-ASCII Id counts as the document writes it, a character
    // reference in a document declaring no encoding.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let encrypt = || {
            let target = parsed(&format!(
                "<root>{}<secret>hidden</secret></root>",
                "<pad/>".repeat(200)
            ));
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
            let secret = xml_sec_libxml2::ffi::tree::xsNodeGetLast(root);
            let tmpl = xmlSecTmplEncDataCreate(
                target.cast(),
                aes128_cbc(),
                c"\u{e9}t\u{e9}".as_ptr().cast(),
                c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
                std::ptr::null(),
                std::ptr::null(),
            );
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let status = xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret);
            // Measured as the limit is enforced, as the document writes it.
            let size = crate::ffi::tree::nodes::dump_in_document(target.cast::<XmlNode>())
                .map_or(0, |xml| xml.len());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(target.cast());
            (status, size)
        };
        let (status, size) = encrypt();
        assert_eq!(status, 0);
        for (limit, expected) in [(size - 1, -1), (size, 0)] {
            xml_sec_libxml2::policy::republish_encryption(
                |encryption| encryption.resources.max_xml_document_bytes = limit,
                |_| {},
            )
            .expect("the library policy compiles");
            assert_eq!(
                encrypt().0,
                expected,
                "a {size}-byte document under {limit}"
            );
        }
        shut_down();
    }
}

#[test]
fn an_xml_encryption_holds_the_document_it_leaves_to_node_and_depth_limits() {
    // The template takes the encrypted element's place with more nodes and
    // more levels than the element had: one node or one level short of the
    // document the replacement leaves refuses the encryption and leaves the
    // element in place, exactly its count and depth let it through.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let encrypt = |max_nodes: usize, max_depth: usize| {
            xml_sec_libxml2::policy::republish_encryption(
                |encryption| {
                    encryption.resources.max_xml_nodes = max_nodes;
                    encryption.resources.max_xml_depth = max_depth;
                },
                |_| {},
            )
            .expect("the library policy compiles");
            let target = parsed("<root><a><secret>hidden</secret></a></root>");
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
            let a = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
            let secret = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(a);
            let tmpl = xmlSecTmplEncDataCreate(
                target.cast(),
                aes128_cbc(),
                std::ptr::null(),
                c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
                std::ptr::null(),
                std::ptr::null(),
            );
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let (status, reasons) = reported(|| xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret));
            let in_place = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(a) == secret;
            let shape = super::process::subtree_shape(target.cast());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(target.cast());
            (status, reasons, in_place, shape)
        };
        let (status, reasons, _, (nodes, depth)) = encrypt(1000, 64);
        assert_eq!(status, 0, "{reasons:?}");
        for (max_nodes, max_depth) in [(nodes - 1, depth), (nodes, depth - 1)] {
            let (status, reasons, in_place, _) = encrypt(max_nodes, max_depth);
            assert_eq!(
                status, -1,
                "{nodes} nodes under {max_nodes}, depth {depth} under {max_depth}"
            );
            assert_eq!(
                reasons.first(),
                Some(&crate::ffi::errors::R_INVALID_SIZE),
                "{reasons:?}"
            );
            assert!(in_place, "the element stays in place");
        }
        let (status, reasons, ..) = encrypt(nodes, depth);
        assert_eq!(status, 0, "{reasons:?}");
        shut_down();
    }
}

#[test]
fn binary_and_uri_encryption_hold_the_document_they_write_to_node_and_depth_limits() {
    // Writing the cipher value adds a node to the template's document: one
    // node or one level short of the document an encryption writes refuses
    // it and leaves the template as it was, for bytes and for a resource
    // named by URI alike; exactly its count and depth let it through.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let plaintext = b"held to the node and depth limits";
        serve_by_uri(vec![("test:plain", plaintext.to_vec())]);
        for by_uri in [false, true] {
            let encrypt = |max_nodes: usize, max_depth: usize| {
                xml_sec_libxml2::policy::republish_encryption(
                    |encryption| {
                        encryption.resources.max_xml_nodes = max_nodes;
                        encryption.resources.max_xml_depth = max_depth;
                    },
                    |_| {},
                )
                .expect("the library policy compiles");
                let (doc, tmpl) = template_with_recipients(0);
                let before = crate::ffi::tree::nodes::dump(tmpl);
                let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
                (*ctx).enc_key = aes_key();
                let (status, reasons) = reported(|| {
                    if by_uri {
                        xmlSecEncCtxUriEncrypt(ctx, tmpl, c"test:plain".as_ptr().cast())
                    } else {
                        xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len())
                    }
                });
                let unchanged = crate::ffi::tree::nodes::dump(tmpl) == before;
                let shape = super::process::subtree_shape(doc.cast());
                xmlSecEncCtxDestroy(ctx);
                xsFreeDoc(doc.cast());
                (status, reasons, unchanged, shape)
            };
            let (status, reasons, _, (nodes, depth)) = encrypt(1000, 64);
            assert_eq!(status, 0, "by URI {by_uri}: {reasons:?}");
            for (max_nodes, max_depth) in [(nodes - 1, depth), (nodes, depth - 1)] {
                let (status, reasons, unchanged, _) = encrypt(max_nodes, max_depth);
                assert_eq!(
                    status, -1,
                    "by URI {by_uri}: {nodes} nodes under {max_nodes}, depth {depth} under {max_depth}"
                );
                assert_eq!(
                    reasons.first(),
                    Some(&crate::ffi::errors::R_INVALID_SIZE),
                    "by URI {by_uri}: {reasons:?}"
                );
                assert!(unchanged, "by URI {by_uri}: the template stays as it was");
            }
            let (status, reasons, ..) = encrypt(nodes, depth);
            assert_eq!(status, 0, "by URI {by_uri}: {reasons:?}");
        }
        shut_down();
    }
}

#[test]
fn a_refused_encryption_keeps_the_template_nodes_the_caller_holds() {
    // A caller keeps the CipherValue handle xmlSecTmplEncDataEnsureCipherValue
    // returned. An encryption refused before it writes (a template without a
    // Type) and one refused after it wrote the cipher value (a document past
    // max_xml_document_bytes) both leave that node in the template, live and
    // empty, rather than replaced by a copy.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let target = parsed("<root><secret>hidden</secret></root>");
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
        let secret = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        let (doc, tmpl) = template_with_recipients(0);
        let cipher_value = xmlSecTmplEncDataEnsureCipherValue(tmpl);
        let held = |stage: &str| {
            assert!(
                crate::ffi::tree::nodes::tree_node(cipher_value).is_some(),
                "{stage}: the held CipherValue lives"
            );
            assert_eq!(
                xmlSecTmplEncDataEnsureCipherValue(tmpl),
                cipher_value,
                "{stage}: the held CipherValue is the template's"
            );
            assert_eq!(
                crate::ffi::tree::nodes::first_child(cipher_value),
                std::ptr::null_mut(),
                "{stage}: the CipherValue is empty"
            );
        };
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let (status, reasons) = reported(|| xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret));
        assert_eq!(status, -1, "no Type: {reasons:?}");
        xmlSecEncCtxDestroy(ctx);
        held("refused before writing");
        xml_sec_libxml2::policy::republish_encryption(
            |encryption| encryption.resources.max_xml_document_bytes = 1,
            |_| {},
        )
        .expect("the library policy compiles");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        let content = b"refused after writing";
        let (status, reasons) =
            reported(|| xmlSecEncCtxBinaryEncrypt(ctx, tmpl, content.as_ptr(), content.len()));
        assert_eq!(status, -1, "past the size limit: {reasons:?}");
        xmlSecEncCtxDestroy(ctx);
        held("refused after writing");
        xsFreeDoc(doc.cast());
        xsFreeDoc(target.cast());
        shut_down();
    }
}

#[test]
fn a_refused_replacement_leaves_the_template_unwritten() {
    // A template linked inside the element it would replace, or whose
    // content it would replace, cannot take that place: libxmlsec1 refuses
    // the replacement, and so the encryption, which leaves the template as
    // it was rather than holding a cipher value in the caller's tree.
    own_process();
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        for kind in [
            c"http://www.w3.org/2001/04/xmlenc#Element",
            c"http://www.w3.org/2001/04/xmlenc#Content",
        ] {
            let target = parsed("<root><secret>hidden</secret></root>");
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(target.cast());
            let secret = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
            let tmpl = xmlSecTmplEncDataCreate(
                target.cast(),
                aes128_cbc(),
                std::ptr::null(),
                kind.as_ptr().cast(),
                std::ptr::null(),
                std::ptr::null(),
            );
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            assert!(!xml_sec_libxml2::ffi::tree::xsAddChild(secret, tmpl).is_null());
            let before = crate::ffi::tree::nodes::dump(target.cast::<XmlNode>());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let (status, reasons) = reported(|| xmlSecEncCtxXmlEncrypt(ctx, tmpl, secret));
            assert_eq!(status, -1, "{kind:?}: {reasons:?}");
            assert_eq!(
                crate::ffi::tree::nodes::dump(target.cast::<XmlNode>()),
                before,
                "{kind:?}: the document and its template stay as they were"
            );
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(target.cast());
        }
        shut_down();
    }
}

#[test]
fn an_element_is_encrypted_as_utf8() {
    // libxmlsec1 encrypts the element as xmlNodeDumpOutput writes it with no
    // encoding named, UTF-8, even in a document declaring none, whose own
    // dump writes the character as a reference.
    own_process();
    // SAFETY: the library, a document and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let doc = parsed("<root><item>\u{e9}</item></root>");
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let item = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(xmlSecEncCtxXmlEncrypt(ctx, tmpl, item.cast()), 0);
        xmlSecEncCtxDestroy(ctx);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let plaintext = xmlSecEncCtxDecryptToBuffer(ctx, tmpl);
        assert!(!plaintext.is_null());
        assert_eq!(
            std::slice::from_raw_parts(
                xmlSecBufferGetData(plaintext),
                xmlSecBufferGetSize(plaintext)
            ),
            "<item>\u{e9}</item>".as_bytes()
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn an_encrypted_key_method_is_admitted_as_a_key_wrap() {
    // An EncryptedKey's method carries a key, so the policy admits it as a
    // key transport or key wrap, as the core does: the libxmlsec1-compatible
    // library profile lists the CBC key wraps libxmlsec1 accepts, and a
    // policy listing none refuses the key whatever content it may decrypt.
    own_process();
    // SAFETY: the library, a document and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (value, _) = encrypted(aes128_cbc(), &[0x5a; 16]);
        let doc = parsed(&format!(
            "{}{value}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey>"
        ));
        let recovered = || {
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).enc_key = aes_key();
            let result = xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            );
            let recovered = !result.is_null()
                && std::slice::from_raw_parts(
                    xmlSecBufferGetData(result),
                    xmlSecBufferGetSize(result),
                ) == [0x5a; 16];
            xmlSecEncCtxDestroy(ctx);
            recovered
        };
        assert!(recovered(), "the compatible profile admits a CBC key wrap");
        // The CBC key wrap alone decides: content limited to AES-GCM does not
        // refuse the cipher that wraps the key.
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| {
                decryption.key_wrap_algorithms = Some(std::collections::BTreeSet::from([
                    xml_sec::xmlenc::KeyWrapAlgorithm::Cbc(DataEncryptionAlgorithm::Aes128Cbc),
                ]));
                decryption.data_algorithms = Some(std::collections::BTreeSet::from([
                    DataEncryptionAlgorithm::Aes128Gcm,
                ]));
            },
        )
        .expect("the library policy compiles");
        assert!(
            recovered(),
            "a CBC key wrap is admitted as a key wrap, not as content"
        );
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| {
                decryption.key_wrap_algorithms = Some(std::collections::BTreeSet::new());
                decryption.key_transport_algorithms = Some(std::collections::BTreeSet::new());
            },
        )
        .expect("the library policy compiles");
        assert!(
            !recovered(),
            "no key is recovered without a key-wrap permission"
        );
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn decrypted_xml_is_parsed_under_the_decryption_policy() {
    // The plaintext an Element EncryptedData is replaced with is parsed
    // under the decryption's own XML limits, not the verification policy's:
    // a decryption allowing less depth refuses a deeper plaintext and leaves
    // the document as it was.
    own_process();
    let plaintext = b"<a><b><c><d><e><f><g><h><i><j/></i></h></g></f></e></d></c></b></a>";
    // SAFETY: the library, a document and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len()),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.resources.max_xml_depth = 4,
        )
        .expect("the library policy compiles");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        assert_eq!(
            xmlSecEncCtxDecrypt(ctx, tmpl),
            -1,
            "the plaintext is too deep"
        );
        assert_eq!(
            xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc),
            tmpl,
            "the EncryptedData stays"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn an_element_using_a_declared_entity_survives_encryption() {
    // libxmlsec1 encrypts an element as xmlNodeDumpOutput writes it, so an
    // entity the document declares stays a reference in the plaintext; the
    // replacement is then parsed in the document's context, its internal
    // subset included, as xmlParseInNodeContext parses it.
    own_process();
    // SAFETY: the library, a document and contexts set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        // A deployment that admits internal DTDs for the documents it reads,
        // encrypts and the plaintexts it decrypts.
        crate::ffi::policy::republish(
            |verification| verification.xml.allow_internal_dtd = true,
            |_| {},
        )
        .expect("the library policy compiles");
        xml_sec_libxml2::policy::republish_encryption(
            |encryption| encryption.xml.allow_internal_dtd = true,
            |decryption| decryption.xml.allow_internal_dtd = true,
        )
        .expect("the library policy compiles");
        let doc = parsed(concat!(
            "<!DOCTYPE root [<!ENTITY label \"declared text\">]>",
            "<root><item>&label; and more</item></root>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let item = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(xmlSecEncCtxXmlEncrypt(ctx, tmpl, item.cast()), 0);
        xmlSecEncCtxDestroy(ctx);
        let encrypted = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        // The plaintext keeps the reference, not the text it expands to.
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let plaintext = xmlSecEncCtxDecryptToBuffer(ctx, encrypted.cast());
        assert!(!plaintext.is_null());
        assert_eq!(
            std::slice::from_raw_parts(
                xmlSecBufferGetData(plaintext),
                xmlSecBufferGetSize(plaintext)
            ),
            b"<item>&label; and more</item>"
        );
        xmlSecEncCtxDestroy(ctx);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(xmlSecEncCtxDecrypt(ctx, encrypted.cast()), 0);
        xmlSecEncCtxDestroy(ctx);
        let restored = xml_sec_libxml2::ffi::tree::xsNodeGetChildren(root);
        let content = xml_sec_libxml2::ffi::tree::xsNodeGetContent(restored);
        assert_eq!(
            std::ffi::CStr::from_ptr(content.cast()).to_str(),
            Ok("declared text and more")
        );
        crate::ffi::free(content.cast());
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn decrypted_xml_is_parsed_within_the_decryptions_parse_work() {
    // Parsing the plaintext is XML parse work of the decryption: a
    // decryption whose max_xml_parse_work_bytes is less than the plaintext
    // refuses it and leaves the document as it was.
    own_process();
    let plaintext = b"<plaintext><of>the decryption</of></plaintext>";
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        for (limit, replaced) in [(plaintext.len() - 1, false), (16 * plaintext.len(), true)] {
            let doc = xsNewDoc(c"1.0".as_ptr().cast());
            let tmpl = xmlSecTmplEncDataCreate(
                doc,
                aes128_cbc(),
                std::ptr::null(),
                c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
                std::ptr::null(),
                std::ptr::null(),
            );
            xsDocSetRootElement(doc, tmpl);
            assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            assert_eq!(
                xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len()),
                0
            );
            xmlSecEncCtxDestroy(ctx);
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_xml_parse_work_bytes = limit,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let (result, reasons) = reported(|| xmlSecEncCtxDecrypt(ctx, tmpl));
            assert_eq!(
                result == 0,
                replaced,
                "a plaintext of {} octets under {limit}: {reasons:?}",
                plaintext.len()
            );
            assert_eq!(
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc) == tmpl,
                !replaced,
                "the EncryptedData stays only when the plaintext is refused"
            );
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc);
        }
        shut_down();
    }
}

#[test]
fn the_plaintext_parse_counts_on_from_the_cores_parse_work() {
    // A CipherReference whose transforms parse an external document spends
    // parse work inside the core's decryption; replacing the element with
    // its plaintext parses more within the same max_xml_parse_work_bytes.
    // The smallest allowance a decryption to a buffer fits in leaves nothing
    // for the replacement.
    own_process();
    let plaintext = b"<plaintext><of>the decryption</of></plaintext>";
    // SAFETY: the library, documents and contexts set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        let resource = format!("<d><!--{}-->{cipher}</d>", "padding ".repeat(64));
        serve_by_uri(vec![("test:doc", resource.into_bytes())]);
        let document = concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\"",
            " Type=\"http://www.w3.org/2001/04/xmlenc#Element\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:doc\"><Transforms>",
            "<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"",
            " Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\">",
            "<ds:XPath>self::text()</ds:XPath></ds:Transform>",
            "<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"",
            " Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
            "</Transforms></CipherReference></CipherData></EncryptedData>"
        );
        // Whether the decryption under `limit` succeeds, replacing the
        // element when `replace`.
        let decrypts = |limit: usize, replace: bool| {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_xml_parse_work_bytes = limit,
            )
            .expect("the library policy compiles");
            let doc = parsed(document);
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
            let done = if replace {
                xmlSecEncCtxDecrypt(ctx, root) == 0
            } else {
                !xmlSecEncCtxDecryptToBuffer(ctx, root).is_null()
            };
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
            done
        };
        let (mut low, mut high) = (0, 1 << 20);
        assert!(
            decrypts(high, false),
            "the decryption fits a generous limit"
        );
        while low + 1 < high {
            let middle = low + (high - low) / 2;
            if decrypts(middle, false) {
                high = middle;
            } else {
                low = middle;
            }
        }
        assert!(
            !decrypts(high, true),
            "the plaintext parse is past the {high} octets the core's work fits in"
        );
        assert!(
            decrypts(high + 4 * plaintext.len() + 64, true),
            "with room for the plaintext the replacement succeeds"
        );
        shut_down();
    }
}

/// Wrapping keys [`inspecting_lookup`] handed out so far.
static INSPECTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A key manager's lookup that, for an `EncryptedKey` without a `KeyInfo`,
/// inspects one stored wrapping key as a key-store search does, charging the
/// read's candidate allowance: a wrong key first, [`aes_key`] after; any
/// other `KeyInfo` it reads.
unsafe extern "C" fn inspecting_lookup(
    node: *mut XmlNode,
    ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    if !node.is_null() {
        // SAFETY: the operation's node and read context.
        return unsafe { crate::ffi::keysmngr::xmlSecKeysMngrGetKey(node, ctx) };
    }
    // SAFETY: the read context the operation passes.
    let charged = unsafe {
        crate::ffi::keyinfo::charge_candidate(
            ctx,
            crate::ffi::errors::here!("inspecting_lookup"),
            std::ptr::null(),
        )
    };
    if !charged {
        return std::ptr::null_mut();
    }
    if INSPECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
        aes_key_of([0x11; 16])
    } else {
        aes_key()
    }
}

/// An `EncryptedData` whose `KeyInfo` holds two `EncryptedKey` recipients,
/// each its content key wrapped under [`aes_key`].
///
/// # Safety
/// The library is started.
unsafe fn two_recipients(plaintext: &[u8]) -> *mut crate::ffi::tree::XmlDoc {
    // SAFETY: by the caller's contract.
    unsafe {
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (cipher, _) = encrypted(aes128_cbc(), plaintext);
        let recipient = format!(
            "{}{wrapped}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedKey>"
        );
        parsed(&format!(
            "{}{recipient}{recipient}{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            ),
            "</KeyInfo><CipherData><CipherValue>",
            "</CipherValue></CipherData></EncryptedData>"
        ))
    }
}

#[test]
fn a_decryption_inspects_no_more_candidates_than_its_own_policy_allows() {
    // The KeyInfo read of a decryption is a part of it: with the read's own
    // limit at 64 and the decryption's at one, a wrong stored key followed by
    // the right one is past the decryption's allowance.
    own_process();
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        use crate::ffi::keys::xmlSecKeySetName;
        use crate::ffi::keysmngr::{
            xmlSecKeyStoreCreate, xmlSecKeysMngrAdoptKeysStore, xmlSecKeysMngrGetKey,
            xmlSecSimpleKeysStoreAdoptKey, xmlSecSimpleKeysStoreGetKlass,
        };
        start_up();
        // One recipient, named: the core sees one key, while the store search
        // that finds it inspects the wrong key stored first and then this one.
        let (cipher, _) = encrypted(aes128_cbc(), b"the decryption's own allowance");
        let doc = parsed(&format!(
            "{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>k</KeyName>",
                "</KeyInfo><CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
        assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
        for (name, key) in [(c"other", aes_key_of([0x11; 16])), (c"k", aes_key())] {
            assert_eq!(xmlSecKeySetName(key, name.as_ptr().cast()), 0);
            assert_eq!(xmlSecSimpleKeysStoreAdoptKey(store, key), 0);
        }
        (*mngr).get_key = Some(xmlSecKeysMngrGetKey);
        crate::ffi::policy::republish(
            |verification| verification.resources.max_key_candidates = 64,
            |_| {},
        )
        .expect("the library policy compiles");
        for (limit, admitted) in [(1, false), (2, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_key_candidates = limit,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            assert_eq!(
                !result.is_null(),
                admitted,
                "two inspected keys under a decryption limit of {limit}: {reasons:?}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_key_name_keeps_its_white_space_unless_the_policy_trims_it() {
    // XMLDSig 1.1 section 4.5.1: white space is significant in KeyName, so
    // the padded name finds the key stored under it and not the key named
    // without it. libxmlsec1 trims it first, which the decryption policy's
    // KeyNameSemantics::Libxmlsec1 selects.
    own_process();
    // SAFETY: the library, a document, contexts, keys and managers set up
    // and released here, on this thread alone.
    unsafe {
        use crate::ffi::keys::xmlSecKeySetName;
        use crate::ffi::keysmngr::{
            xmlSecKeyStoreCreate, xmlSecKeysMngrAdoptKeysStore, xmlSecKeysMngrGetKey,
            xmlSecSimpleKeysStoreAdoptKey, xmlSecSimpleKeysStoreGetKlass,
        };
        use xml_sec::policy::KeyNameSemantics;
        start_up();
        let (cipher, _) = encrypted(aes128_cbc(), b"named with padding");
        let doc = parsed(&format!(
            "{}{cipher}{}",
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName> k </KeyName>",
                "</KeyInfo><CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedData>"
        ));
        for (stored, semantics, decrypts) in [
            (c"k", KeyNameSemantics::Specification, false),
            (c" k ", KeyNameSemantics::Specification, true),
            (c"k", KeyNameSemantics::Libxmlsec1, true),
        ] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.xml.key_names = semantics,
            )
            .expect("the library policy compiles");
            let mngr = xmlSecKeysMngrCreate();
            let store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreGetKlass());
            assert_eq!(xmlSecKeysMngrAdoptKeysStore(mngr, store), 0);
            let key = aes_key();
            assert_eq!(xmlSecKeySetName(key, stored.as_ptr().cast()), 0);
            assert_eq!(xmlSecSimpleKeysStoreAdoptKey(store, key), 0);
            (*mngr).get_key = Some(xmlSecKeysMngrGetKey);
            let ctx = xmlSecEncCtxCreate(mngr);
            let result = xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            );
            assert_eq!(!result.is_null(), decrypts, "{stored:?} {semantics:?}");
            xmlSecEncCtxDestroy(ctx);
            xmlSecKeysMngrDestroy(mngr);
        }
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_carried_key_name_keeps_its_white_space_unless_the_policy_trims_it() {
    // XML Encryption 1.1 section 3.5.1: white space is significant in
    // CarriedKeyName as in KeyName; libxmlsec1 trims it, which the decryption
    // policy's KeyNameSemantics::Libxmlsec1 selects.
    own_process();
    // SAFETY: the library, a document and contexts set up and released
    // here, on this thread alone.
    unsafe {
        use xml_sec::policy::KeyNameSemantics;
        start_up();
        let (value, _) = encrypted(aes128_cbc(), &[0x5a; 16]);
        let doc = parsed(&format!(
            "{}{value}{}",
            concat!(
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData><CarriedKeyName> carried </CarriedKeyName></EncryptedKey>"
        ));
        for (semantics, expected) in [
            (KeyNameSemantics::Specification, c" carried "),
            (KeyNameSemantics::Libxmlsec1, c"carried"),
        ] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.xml.key_names = semantics,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).enc_key = aes_key();
            let result = xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            );
            assert!(!result.is_null(), "{semantics:?}");
            assert!(!(*ctx).carried_key_name.is_null(), "{semantics:?}");
            assert_eq!(
                std::ffi::CStr::from_ptr((*ctx).carried_key_name.cast()),
                expected
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn encrypted_key_recipients_share_the_candidate_allowance() {
    // The key candidates every recipient's lookup inspects belong to one
    // KeyInfo read: a recipient whose key fails does not hand the next one a
    // fresh allowance.
    own_process();
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let doc = two_recipients(b"one candidate allowance");
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(inspecting_lookup);
        for (limit, admitted) in [(1, false), (2, true)] {
            crate::ffi::policy::republish(
                |verification| verification.resources.max_key_candidates = limit,
                |_| {},
            )
            .expect("the library policy compiles");
            INSPECTED.store(0, std::sync::atomic::Ordering::Relaxed);
            let ctx = xmlSecEncCtxCreate(mngr);
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            assert_eq!(
                !result.is_null(),
                admitted,
                "two inspected keys under {limit}: {reasons:?}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_nested_encrypted_key_shares_the_operations_allowance() {
    // The EncryptedKey in the KeyInfo of another is a part of the decryption
    // that reads it: the octets its CipherReference reads count against the
    // aggregate limit the outer EncryptedKey's CipherReference is read within.
    own_process();
    let content_key = [0x5a_u8; 16];
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        // Both keys are the content key wrapped under itself.
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &content_key);
        let total = 2 * wrapped.len();
        serve_by_uri(vec![
            ("test:inner", wrapped.clone()),
            ("test:outer", wrapped),
        ]);
        let doc = parsed(concat!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:inner\"/></CipherData>",
            "</EncryptedKey>",
            "</KeyInfo>",
            "<CipherData><CipherReference URI=\"test:outer\"/></CipherData>",
            "</EncryptedKey>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        for (limit, admitted) in [(total - 1, false), (total, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_external_resource_total_bytes = limit,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).mode = MODE_ENCRYPTED_KEY;
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            // The inner EncryptedKey's context takes the caller's URI settings.
            let read = &raw mut (*ctx).key_info_read_ctx;
            assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
            (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
                .transform_ctx
                .enabled_uris = 0xFFFF;
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            if admitted {
                assert!(!result.is_null(), "both reads fit in {limit}: {reasons:?}");
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result)
                    ),
                    content_key
                );
            } else {
                assert!(result.is_null(), "the reads passed the limit {limit}");
                assert_eq!(
                    reasons.first(),
                    Some(&crate::ffi::errors::R_INVALID_SIZE),
                    "{reasons:?}"
                );
            }
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

/// An `EncryptedData` whose nested `EncryptedKey` and own ciphertext each come
/// from an added document through a stylesheet and a Base64 decode.
const NESTED_KEY_READS_ADDED_DOCUMENTS: &str = concat!(
    "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
    "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
    "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
    "<CipherData><CipherReference URI=\"\"><Transforms>",
    "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
    "Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
    "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" version=\"1.0\">",
    "<xsl:output method=\"text\"/>",
    "<xsl:template match=\"/\"><xsl:value-of select=\"document('test:key.xml')/r\"/>",
    "</xsl:template></xsl:stylesheet></Transform>",
    "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
    "Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
    "</Transforms></CipherReference></CipherData>",
    "</EncryptedKey>",
    "</KeyInfo>",
    "<CipherData><CipherReference URI=\"\"><Transforms>",
    "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
    "Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
    "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" version=\"1.0\">",
    "<xsl:output method=\"text\"/>",
    "<xsl:template match=\"/\"><xsl:value-of select=\"document('test:data.xml')/r\"/>",
    "</xsl:template></xsl:stylesheet></Transform>",
    "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
    "Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
    "</Transforms></CipherReference></CipherData>",
    "</EncryptedData>"
);

#[test]
fn a_nested_keys_stylesheet_releases_its_added_document_for_the_operation() {
    // The nested EncryptedKey's stylesheet reads the wrapped key from an added
    // document, and the EncryptedData's stylesheet its ciphertext from
    // another: once the first is read and charged it leaves the operation's
    // reservation, so the two documents fill the total exactly, and one octet
    // less refuses the second.
    own_process();
    let plaintext = b"released by the nested decryption";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(Vec::new());
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        let carried = |octets: &[u8]| {
            format!(
                "<r>{}</r>",
                structured_base64::STANDARD
                    .encode(octets)
                    .expect("test encoding")
            )
            .into_bytes()
        };
        let (key_doc, data_doc) = (carried(&wrapped), carried(&cipher));
        crate::ffi::tests::set_default_check(
            xml_sec_libxslt::security::SecurityOption::ReadFile,
            Some(xml_sec_libxslt::security::SecurityCheck::Allow),
        );
        let doc = parsed(NESTED_KEY_READS_ADDED_DOCUMENTS);
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let exact = key_doc.len() + data_doc.len();
        for (total, admitted) in [(exact - 1, false), (exact, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_external_resource_total_bytes = total,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            assert!(!ctx.is_null(), "the encryption context is created");
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let read = &raw mut (*ctx).key_info_read_ctx;
            assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
            (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
                .transform_ctx
                .enabled_uris = 0xFFFF;
            for (key, bytes) in [(c"test:key.xml", &key_doc), (c"test:data.xml", &data_doc)] {
                assert_eq!(
                    crate::ffi::resources::xsEncCtxAddResource(
                        ctx,
                        key.as_ptr().cast(),
                        bytes.as_ptr(),
                        bytes.len(),
                    ),
                    0
                );
            }
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            if admitted {
                assert!(!result.is_null(), "both reads fit in {total}: {reasons:?}");
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result)
                    ),
                    plaintext
                );
            } else {
                assert!(result.is_null(), "the reads passed the limit {total}");
            }
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_nested_key_read_releases_its_added_bytes_for_the_stylesheets() {
    // The nested EncryptedKey reads the wrapped key the caller added; once
    // charged, those bytes leave the operation's reservation, so the
    // stylesheet of the ciphertext's reference reads its added document
    // within what the total has left: the wrapped key and the document fill
    // it exactly, and one octet less refuses the document.
    own_process();
    let plaintext = b"released for the stylesheet";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(Vec::new());
        let (_, wrapped) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x5a; 16]);
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        // The document carries the ciphertext the stylesheet hands on.
        let side = format!(
            "<r>{}</r>",
            structured_base64::STANDARD
                .encode(&cipher)
                .expect("test encoding")
        );
        let side = side.as_bytes();
        // The stylesheet may read local resources.
        crate::ffi::tests::set_default_check(
            xml_sec_libxslt::security::SecurityOption::ReadFile,
            Some(xml_sec_libxslt::security::SecurityCheck::Allow),
        );
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
            "<CipherData><CipherReference URI=\"test:wrapped\"/></CipherData>",
            "</EncryptedKey>",
            "</KeyInfo>",
            "<CipherData><CipherReference URI=\"\"><Transforms>",
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
            "Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
            "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" version=\"1.0\">",
            "<xsl:output method=\"text\"/>",
            "<xsl:template match=\"/\"><xsl:value-of select=\"document('test:side.xml')/r\"/>",
            "</xsl:template></xsl:stylesheet></Transform>",
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
            "Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
            "</Transforms></CipherReference></CipherData>",
            "</EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(kek_or_read);
        let exact = wrapped.len() + side.len();
        for (total, admitted) in [(exact - 1, false), (exact, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_external_resource_total_bytes = total,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            assert!(!ctx.is_null(), "the encryption context is created");
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let read = &raw mut (*ctx).key_info_read_ctx;
            assert_eq!(encrypted_key::xmlSecKeyInfoCtxCreateEncCtx(read), 0);
            (*(*read).enc_ctx.cast::<XmlSecEncCtx>())
                .transform_ctx
                .enabled_uris = 0xFFFF;
            for (key, bytes) in [
                (c"test:wrapped", wrapped.as_slice()),
                (c"test:side.xml", side),
            ] {
                assert_eq!(
                    crate::ffi::resources::xsEncCtxAddResource(
                        ctx,
                        key.as_ptr().cast(),
                        bytes.as_ptr(),
                        bytes.len(),
                    ),
                    0
                );
            }
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            if admitted {
                assert!(!result.is_null(), "both reads fit in {total}: {reasons:?}");
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result)
                    ),
                    plaintext
                );
            } else {
                assert!(result.is_null(), "the reads passed the limit {total}");
            }
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_cipher_reference_is_found_under_the_uri_the_core_resolves() {
    // `test:dir/../cipher` resolves to `test:cipher` (RFC 3986 section
    // 5.2.2): the callback is asked for the URI as written, as libxmlsec1
    // asks, and the core finds the octets under the resolved one.
    own_process();
    let plaintext = b"referenced ciphertext";
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        // Served under the URI as written alone: a callback asked for the
        // resolved URI, or any other, opens nothing.
        serve_by_uri(vec![("test:dir/../cipher", cipher)]);
        let referenced = concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:dir/../cipher\"/></CipherData>",
            "</EncryptedData>"
        );
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            referenced.as_ptr().cast(),
            std::ffi::c_int::try_from(referenced.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let result =
            xmlSecEncCtxDecryptToBuffer(ctx, xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc));
        assert!(!result.is_null(), "the referenced ciphertext was found");
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            plaintext
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn a_decryption_lists_its_cipher_reference_and_decrypts_from_added_bytes() {
    // The CipherReference is listed under the key the core resolves it to,
    // attributed to its element; once its bytes are added it is listed no
    // more, and the decryption reads them without opening any callback.
    own_process();
    let plaintext = b"added ciphertext";
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        // The callbacks serve nothing and count what they are asked to open.
        serve_by_uri(Vec::new());
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" xml:base=\"test:dir/\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let reference = crate::ffi::xmltree::xmlSecFindNode(
            root,
            c"CipherReference".as_ptr().cast(),
            c"http://www.w3.org/2001/04/xmlenc#".as_ptr().cast(),
        );
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let list = |ctx| {
            let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
            let listed = crate::ffi::resources::xsEncCtxListResources(
                ctx,
                root,
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            );
            assert_eq!(listed, 0, "the listing completes");
            entries
        };
        assert_eq!(
            list(ctx),
            [(
                2,
                reference,
                0,
                Some("cipher".to_owned()),
                "test:dir/cipher".to_owned()
            )]
        );
        assert_eq!(
            crate::ffi::resources::xsEncCtxAddResource(
                ctx,
                c"test:dir/cipher".as_ptr().cast(),
                cipher.as_ptr(),
                cipher.len(),
            ),
            0
        );
        assert!(list(ctx).is_empty(), "an added resource is not listed");
        let xml_base_before =
            crate::ffi::transforms::ctx::run_spent(&raw mut (*ctx).transform_ctx).xml_base;
        let result = xmlSecEncCtxDecryptToBuffer(ctx, root);
        assert!(!result.is_null(), "the added ciphertext decrypts");
        assert_eq!(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result)),
            plaintext
        );
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no callback was asked"
        );
        // The core charged the added ciphertext it read; the operation the
        // decryption is part of counts on from it, as a later read of the
        // same operation (a nested key's parent included) must.
        let spent = crate::ffi::transforms::ctx::run_spent(&raw mut (*ctx).transform_ctx);
        assert_eq!(spent.external_resources, cipher.len());
        // Resolving the CipherReference against its xml:base is the core's
        // XML Base work, which the operation counts on from too.
        assert!(
            spent.xml_base > xml_base_before,
            "{} after {xml_base_before}",
            spent.xml_base
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn a_listing_runs_no_stylesheet_of_the_ciphertext_reference() {
    // The listing names the resources the operation reads, not what a
    // stylesheet of the ciphertext's transforms reads: it checks the
    // reference without running the chain whose output it would discard, so
    // a stylesheet module it has no source for fails nothing.
    own_process();
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        serve_by_uri(Vec::new());
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"\"><Transforms>",
            "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" ",
            "Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">",
            "<xsl:stylesheet xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" version=\"1.0\">",
            "<xsl:include href=\"test:module.xsl\"/>",
            "</xsl:stylesheet></Transform></Transforms></CipherReference></CipherData>",
            "</EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
        assert_eq!(
            crate::ffi::resources::xsEncCtxListResources(
                ctx,
                root,
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            ),
            0,
            "the listing completes"
        );
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(
            OPENS.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no callback was asked"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn a_ciphertext_reference_is_listed_under_the_decryption_policys_transform_limit() {
    // Decryption alone reads a CipherReference, so its transform limit
    // decides, whatever verification allows, narrower or wider.
    own_process();
    // SAFETY: the library, document and context set up and released here, on
    // this thread alone.
    unsafe {
        start_up();
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher\">",
            "<Transforms xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>",
            "</Transforms></CipherReference></CipherData></EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        for (verification, decryption, listed) in [(1, 2, 0), (2, 1, -1)] {
            crate::ffi::policy::republish(
                |policy| policy.resources.max_transforms_per_reference = verification,
                |_| {},
            )
            .expect("the library policy compiles");
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |policy| policy.resources.max_transforms_per_reference = decryption,
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            assert!(!ctx.is_null(), "the encryption context is created");
            (*ctx).enc_key = aes_key();
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
            assert_eq!(
                crate::ffi::resources::xsEncCtxListResources(
                    ctx,
                    root,
                    Some(crate::ffi::resources::tests::collect),
                    (&raw mut entries).cast(),
                ),
                listed,
                "verification {verification}, decryption {decryption}"
            );
            xmlSecEncCtxDestroy(ctx);
        }
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn added_bytes_are_held_to_the_enabled_uri_types() {
    // A context that enables no remote URI refuses the reference whether its
    // bytes come from the callbacks or were added, and so does its listing.
    own_process();
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), b"refused");
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        let mut entries: Vec<crate::ffi::resources::tests::Entry> = Vec::new();
        assert_eq!(
            crate::ffi::resources::xsEncCtxListResources(
                ctx,
                root,
                Some(crate::ffi::resources::tests::collect),
                (&raw mut entries).cast(),
            ),
            -1,
            "the listing refuses a URI type the context does not enable"
        );
        assert_eq!(
            crate::ffi::resources::xsEncCtxAddResource(
                ctx,
                c"test:cipher".as_ptr().cast(),
                cipher.as_ptr(),
                cipher.len(),
            ),
            0
        );
        assert!(
            xmlSecEncCtxDecryptToBuffer(ctx, root).is_null(),
            "added bytes do not pass the context's URI types"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn a_cipher_reference_without_a_uri_is_refused() {
    // XML Encryption 1.1 section 3.3.1: `URI` is required, so the core's
    // reading of the element refuses it, as libxmlsec1 does too.
    own_process();
    // SAFETY: the library, document and context set up and released here.
    unsafe {
        start_up();
        let referenced = concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference/></CipherData>",
            "</EncryptedData>"
        );
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            referenced.as_ptr().cast(),
            std::ffi::c_int::try_from(referenced.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        let result =
            xmlSecEncCtxDecryptToBuffer(ctx, xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc));
        assert!(result.is_null());
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

/// Octets a key lookup charges as read from an external key reference.
const KEY_READ_OCTETS: usize = 16;

/// A key manager's lookup that charges [`KEY_READ_OCTETS`] to the
/// operation's external-resource allowance, as a `KeyInfo` read dereferencing
/// an external key reference does, and hands back the AES key.
unsafe extern "C" fn charging_lookup(
    _node: *mut XmlNode,
    ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    // SAFETY: the read context the operation passes.
    if let Some(spent) = unsafe { crate::ffi::policy::spent((*ctx).reserved0) } {
        spent.set(crate::ffi::policy::Spent {
            external_resources: KEY_READ_OCTETS,
            ..crate::ffi::policy::Spent::default()
        });
    }
    aes_key()
}

#[test]
fn a_key_read_and_the_cipher_reference_share_one_allowance() {
    // The KeyInfo read and the CipherReference belong to one decryption:
    // what the key read spent counts against the CipherReference read, so
    // the two together cannot pass the aggregate limit.
    own_process();
    let plaintext = b"referenced ciphertext";
    // SAFETY: the library, documents, contexts, keys and a manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), plaintext);
        let size = cipher.len();
        serve_by_uri(vec![("test:cipher", cipher)]);
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(charging_lookup);
        // Below the key read alone, one octet short of both reads, and both.
        for (total, admitted) in [
            (KEY_READ_OCTETS - 1, false),
            (KEY_READ_OCTETS + size - 1, false),
            (KEY_READ_OCTETS + size, true),
        ] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| {
                    decryption.resources.max_external_resource_bytes = size;
                    decryption.resources.max_external_resource_total_bytes = total;
                },
            )
            .expect("the library policy compiles");
            let ctx = xmlSecEncCtxCreate(mngr);
            assert!(!ctx.is_null(), "the encryption context is created");
            (*ctx).transform_ctx.enabled_uris = 0xFFFF;
            let (result, reasons) = reported(|| {
                xmlSecEncCtxDecryptToBuffer(
                    ctx,
                    xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                )
            });
            if admitted {
                assert!(!result.is_null(), "both reads fit in {total}: {reasons:?}");
                assert_eq!(
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result)
                    ),
                    plaintext
                );
            } else {
                assert!(result.is_null(), "the reads passed the limit {total}");
                assert_eq!(
                    reasons.first(),
                    Some(&crate::ffi::errors::R_INVALID_SIZE),
                    "the aggregate limit refused the read: {reasons:?}"
                );
            }
            xmlSecEncCtxDestroy(ctx);
        }
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_refused_cipher_reference_fragment_keeps_the_read_charged() {
    // The callback transfers the resource before the core refuses the
    // fragment it names: the operation's budget keeps those octets, so a
    // retried decryption of the same context is offered no more than the
    // first one left.
    own_process();
    // SAFETY: the library, document, context and key set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), b"fragment refused");
        let size = cipher.len();
        serve_by_uri(vec![("test:cipher", cipher)]);
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher#part\"/></CipherData>",
            "</EncryptedData>"
        ));
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| {
                decryption.transforms.external_resource_fragments =
                    xml_sec::policy::ExternalResourceFragments::Refuse;
            },
        )
        .expect("the library policy compiles");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        assert!(
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
            .is_null(),
            "the core refuses the fragment"
        );
        assert_eq!(
            crate::ffi::transforms::ctx::run_spent(&raw mut (*ctx).transform_ctx)
                .external_resources,
            size,
            "the octets the callback transferred stay charged"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_key_read_before_the_cipher_reference_adds_to_its_prefetch() {
    // The callback transfers the CipherReference before the core runs; the
    // core then reads a key document a RetrievalMethod names and fails on it
    // before it dereferences the CipherReference. The two transfers are
    // disjoint, so the operation keeps both.
    own_process();
    // SAFETY: the library, document and context set up and released here,
    // on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), b"never dereferenced");
        let size = cipher.len();
        serve_by_uri(vec![("test:cipher", cipher)]);
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" ",
            "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<ds:KeyInfo><ds:RetrievalMethod URI=\"test:key\" ",
            "Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/></ds:KeyInfo>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let key_document = b"<NotAKey/>";
        xml_sec_libxml2::policy::republish_encryption(
            |_| {},
            |decryption| decryption.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL,
        )
        .expect("the library policy compiles");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null(), "the encryption context is created");
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        assert_eq!(
            crate::ffi::resources::xsEncCtxAddResource(
                ctx,
                c"test:key".as_ptr().cast(),
                key_document.as_ptr(),
                key_document.len(),
            ),
            0
        );
        assert!(
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
            .is_null(),
            "the key document is no EncryptedKey"
        );
        assert_eq!(
            crate::ffi::transforms::ctx::run_spent(&raw mut (*ctx).transform_ctx)
                .external_resources,
            size + key_document.len(),
            "the prefetched CipherReference and the key read both stay charged"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

#[test]
fn a_prefetch_is_settled_by_this_decryptions_own_reads() {
    // An earlier part of the operation read the CipherReference's URI (as a
    // stylesheet's read would), so the operation's reservation records it.
    // This decryption's core refuses the fragment before it reads the
    // prefetched octets: they are this call's to add, whatever the
    // operation recorded earlier.
    let xml = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><xenc:CipherData><xenc:CipherReference URI="urn:c#part"/></xenc:CipherData></xenc:EncryptedData>"#;
    let document = xml_sec::XmlDocument::parse(xml).expect("the fixture parses");
    let target = document.with_view(|view| {
        view.identity_of(view.document().root_element())
            .expect("a node of the view")
    });
    let resources = std::collections::BTreeMap::from([("urn:c".to_owned(), vec![0; 40])]);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.uris.references = xml_sec::xmldsig::UriTypeSet::ALL;
    policy.transforms.external_resource_fragments =
        xml_sec::policy::ExternalResourceFragments::Refuse;
    let resolver = xml_sec::xmlenc::SymmetricKeyDecryptor::new(vec![0x5a; 16]);
    let context = xml_sec::xmlenc::DecryptContext::new(&resolver)
        .shared_policy(std::sync::Arc::new(policy))
        .external_resources(&resources);
    let earlier =
        xml_sec::xmldsig::SuppliedReservation::reserving(&std::collections::BTreeMap::new());
    earlier.release("urn:c");
    let prefetched = ["urn:c".to_owned()];
    let (decrypted, spent, unread) = super::process::counted_decryption(
        context,
        (&document, target),
        (Some(&earlier), xml_sec::xmldsig::XsltUsage::default()),
        (&prefetched, 40),
        resources.keys().map(String::as_str),
    );
    assert!(decrypted.is_err(), "the core refuses the fragment");
    assert_eq!(spent.external_resource_bytes, 0, "the core read nothing");
    assert_eq!(unread, 40, "the prefetched octets stay this call's to add");
}

#[test]
fn a_cipher_reference_chunk_past_the_read_limit_stays_charged() {
    // The callback hands over a chunk that crosses the context's read limit:
    // the read is refused, and the octets it transferred stay in the run's
    // count, as a read the core refuses afterwards does.
    own_process();
    // SAFETY: the library, document, context and key set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (_, cipher) = encrypted(aes128_cbc(), b"read past the limit");
        serve_by_uri(vec![("test:cipher", cipher)]);
        let doc = parsed(concat!(
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
            "<CipherData><CipherReference URI=\"test:cipher\"/></CipherData>",
            "</EncryptedData>"
        ));
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.enabled_uris = 0xFFFF;
        (*ctx).transform_ctx.uri_read_bytes_limit = 4;
        assert!(
            xmlSecEncCtxDecryptToBuffer(
                ctx,
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
            )
            .is_null(),
            "the read limit refuses the read"
        );
        // The callback was asked for one octet past the limit and gave it.
        assert_eq!(
            crate::ffi::transforms::ctx::run_spent(&raw mut (*ctx).transform_ctx)
                .external_resources,
            5,
            "the chunk that crossed the limit stays charged"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc.cast());
        shut_down();
    }
}

/// Chains [`veto`] refused so far.
static VETOES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A pre-execute callback that refuses every chain, counting each.
unsafe extern "C" fn veto(
    _ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    VETOES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    -1
}

/// An `Element` `EncryptedData` of `plaintext` under [`aes_key`], the root
/// of a new document.
///
/// # Safety
/// The library is initialized.
unsafe fn encrypted_element(plaintext: &[u8]) -> (*mut crate::ffi::tree::XmlDoc, *mut XmlNode) {
    // SAFETY: by the caller's contract; a document and a context created here.
    unsafe {
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            aes128_cbc(),
            std::ptr::null(),
            c"http://www.w3.org/2001/04/xmlenc#Element".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, plaintext.as_ptr(), plaintext.len()),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        (doc, tmpl)
    }
}

#[test]
fn a_pre_execute_veto_stops_decryption_before_the_document_changes() {
    // libxmlsec1 runs the context's pre-execute callback when it prepares the
    // decryption chain: a negative return refuses the operation, so an
    // EncryptedData that would replace the root stays in the document.
    own_process();
    let plaintext = b"<Data>kept encrypted</Data>";
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (doc, tmpl) = encrypted_element(plaintext);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.pre_exec_callback = Some(veto);
        let vetoes = VETOES.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(xmlSecEncCtxDecrypt(ctx, tmpl), -1);
        assert_eq!(
            VETOES.load(std::sync::atomic::Ordering::Relaxed),
            vetoes + 1,
            "the veto refused it"
        );
        assert_eq!((*ctx).result_replaced, 0);
        assert_eq!(xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc), tmpl);
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        // Without the veto the same EncryptedData replaces the root.
        let (doc, tmpl) = encrypted_element(plaintext);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        assert_eq!(xmlSecEncCtxDecrypt(ctx, tmpl), 0);
        assert_eq!((*ctx).result_replaced, 1);
        assert_ne!(xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc), tmpl);
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn a_replacement_past_the_node_limit_leaves_the_document_unchanged() {
    // The document and the plaintext each fit the decryption policy's node
    // limit, the document with the plaintext in place of its EncryptedData
    // does not: the replacement is refused before the tree changes, naming
    // the node limit, as the core refuses it for a document it decrypts. A
    // limit that admits the result lets the same decryption through.
    own_process();
    // SAFETY: the library, documents, contexts and keys set up and released
    // here, on this thread alone.
    unsafe {
        start_up();
        let (cipher, _) = encrypted(aes128_cbc(), "<a/>".repeat(20).as_bytes());
        let document = format!(
            "<root>{}{}{cipher}{}</root>",
            "<p/>".repeat(30),
            concat!(
                "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\" ",
                "Type=\"http://www.w3.org/2001/04/xmlenc#Element\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                "<CipherData><CipherValue>",
            ),
            "</CipherValue></CipherData></EncryptedData>"
        );
        for (maximum, decrypts) in [(45, false), (60, true)] {
            xml_sec_libxml2::policy::republish_encryption(
                |_| {},
                |decryption| decryption.resources.max_xml_nodes = maximum,
            )
            .expect("the library policy compiles");
            let doc = parsed(&document);
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
            let encrypted_data = xml_sec_libxml2::ffi::tree::xsNodeGetLast(root);
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            (*ctx).enc_key = aes_key();
            let (status, reasons) = reported(|| xmlSecEncCtxDecrypt(ctx, encrypted_data));
            if decrypts {
                assert_eq!(status, 0, "{reasons:?}");
                assert_eq!((*ctx).result_replaced, 1);
            } else {
                assert_eq!(status, -1, "{reasons:?}");
                assert_eq!(
                    reasons.first(),
                    Some(&crate::ffi::errors::R_INVALID_SIZE),
                    "the node limit refused it: {reasons:?}"
                );
                assert_eq!((*ctx).result_replaced, 0);
                assert_eq!(
                    xml_sec_libxml2::ffi::tree::xsNodeGetLast(root),
                    encrypted_data,
                    "the EncryptedData stays in place"
                );
            }
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
        }
        shut_down();
    }
}

/// A pre-execute callback that hands the chain's AES-128-CBC transform
/// another AES key; a chain from a `CipherValue` starts with its Base64
/// decoder, which takes no key. Without that transform it fails, which the
/// caller's reasons show, rather than panicking across the C boundary.
unsafe extern "C" fn rekey(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    // SAFETY: the context's chain is live while its callback runs.
    unsafe {
        let mut cipher = (*ctx).first;
        while !cipher.is_null() && !std::ptr::eq((*cipher).id, aes128_cbc()) {
            cipher = (*cipher).next;
        }
        if cipher.is_null() {
            return -1;
        }
        let key = aes_key_of([0x11; 16]);
        let status = crate::ffi::transforms::xmlSecTransformSetKey(cipher, key.cast());
        crate::ffi::keys::xmlSecKeyDestroy(key);
        status
    }
}

#[test]
fn a_pre_execute_key_change_refuses_decryption() {
    // libxmlsec1 runs the chain its pre-execute callback edited, a key handed
    // to a transform included; the core decrypts from the document with the
    // context's key, so a callback that rekeys a transform is refused rather
    // than silently ignored.
    own_process();
    // SAFETY: the library, a document, a context and keys set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (doc, tmpl) = encrypted_element(b"<Data>rekeyed</Data>");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.pre_exec_callback = Some(rekey);
        let (status, reasons) = reported(|| xmlSecEncCtxDecrypt(ctx, tmpl));
        assert_eq!(status, -1, "{reasons:?}");
        assert_eq!(
            reasons.first(),
            Some(&crate::ffi::errors::R_NOT_IMPLEMENTED),
            "{reasons:?}"
        );
        assert_eq!(xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc), tmpl);
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

/// A pre-execute callback that replaces the key of the encryption context
/// its `user_data` points to, releasing the one the method was given.
unsafe extern "C" fn replace_context_key(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> std::ffi::c_int {
    // SAFETY: the test points `user_data` at the live context that owns the
    // chain and its key.
    unsafe {
        let key = &raw mut (*(*ctx).user_data.cast::<XmlSecEncCtx>()).enc_key;
        crate::ffi::keys::xmlSecKeyDestroy(key.read());
        key.write(aes_key_of([0x11; 16]));
    }
    0
}

#[test]
fn a_replaced_context_key_leaves_the_method_its_own() {
    // libxmlsec1 hands the context's key to the encryption method once, when
    // it reads the EncryptedData, and decrypts with the key the method holds:
    // a callback replacing the context's key afterwards changes nothing.
    own_process();
    // SAFETY: the library, a document, a context and keys set up and
    // released here, on this thread alone.
    unsafe {
        start_up();
        let (doc, tmpl) = encrypted_element(b"<Data>first key</Data>");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = aes_key();
        (*ctx).transform_ctx.user_data = ctx.cast();
        (*ctx).transform_ctx.pre_exec_callback = Some(replace_context_key);
        let (status, reasons) = reported(|| xmlSecEncCtxDecrypt(ctx, tmpl));
        assert_eq!(status, 0, "{reasons:?}");
        assert_eq!((*ctx).result_replaced, 1);
        assert_ne!(xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc), tmpl);
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        shut_down();
    }
}

#[test]
fn encryption_reads_its_oaep_label_under_the_encryption_policy() {
    // The context knows its operation before it reads the EncryptionMethod:
    // an encryption reads the label under the encryption policy, so a
    // stricter decryption limit does not refuse it.
    own_process();
    xml_sec_libxml2::policy::republish_encryption(
        |_| {},
        |decryption| decryption.resources.max_encryption_metadata_bytes = 64,
    )
    .expect("the library policy compiles");
    let label = [0x4c_u8; 72];
    let content_key = [0x42_u8; 16];
    let pem = include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem");
    // SAFETY: the library, a document, a context and a key set up and
    // released here, on this thread alone.
    unsafe {
        // RSA-OAEP without a digest uses SHA-1.
        start_up_enabling(crate::ffi::transforms::digests::sha1());
        let doc = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            doc,
            crate::ffi::transforms::transport::rsa_oaep(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(doc, tmpl);
        assert!(!xmlSecTmplEncDataEnsureCipherValue(tmpl).is_null());
        let method = crate::ffi::templates::xmlSecTmplEncDataGetEncMethodNode(tmpl);
        assert_eq!(
            crate::ffi::templates::xmlSecTmplTransformAddRsaOaepParam(
                method,
                label.as_ptr(),
                label.len(),
            ),
            0
        );
        let key = crate::ffi::app::key_load_memory(
            pem.as_ptr(),
            pem.len(),
            2,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert!(!key.is_null(), "the fixture loads");
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = key.cast();
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, content_key.as_ptr(), content_key.len()),
            0,
            "the encryption policy admits the label"
        );
        xmlSecEncCtxDestroy(ctx);
        xsFreeDoc(doc);
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// A key manager's lookup that hands back the RSA fixture key for an element
/// without a `KeyInfo` and reads the `KeyInfo` of any other.
#[cfg(feature = "legacy-algorithms")]
unsafe extern "C" fn rsa_or_read(node: *mut XmlNode, ctx: *mut XmlSecKeyInfoCtx) -> *mut XmlSecKey {
    if node.is_null() {
        return rsa_key();
    }
    // SAFETY: the operation's node and read context.
    unsafe { crate::ffi::keysmngr::xmlSecKeysMngrGetKey(node, ctx) }
}

/// The RSA fixture key, private; the caller owns it.
fn rsa_key() -> *mut XmlSecKey {
    let pem = include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem");
    // SAFETY: a PEM buffer of the given length.
    let key = unsafe {
        crate::ffi::app::key_load_memory(
            pem.as_ptr(),
            pem.len(),
            2,
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert!(!key.is_null(), "the fixture loads");
    key.cast()
}

/// The Base64 `CipherValue` of `secret` transported by `klass` to the RSA
/// fixture key.
///
/// # Safety
/// The library is started; `klass` is an RSA key transport klass.
unsafe fn rsa_transported(
    klass: *const crate::ffi::transforms::XmlSecTransformKlass,
    secret: &[u8],
) -> String {
    // SAFETY: by the caller's contract; a document, a context and a key
    // created and released here.
    unsafe {
        let key = rsa_key();
        let source = xsNewDoc(c"1.0".as_ptr().cast());
        let tmpl = xmlSecTmplEncDataCreate(
            source,
            klass,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        xsDocSetRootElement(source, tmpl);
        let cipher_value = xmlSecTmplEncDataEnsureCipherValue(tmpl);
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = key;
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(ctx, tmpl, secret.as_ptr(), secret.len()),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        let text = xml_sec_libxml2::ffi::tree::xsNodeGetContent(cipher_value.cast());
        let value = std::ffi::CStr::from_ptr(text.cast())
            .to_string_lossy()
            .into_owned();
        crate::ffi::free(text.cast());
        xsFreeDoc(source);
        value
    }
}

/// A `KeyInfo` holding one RSAES-PKCS1-v1_5 `EncryptedKey` with
/// `cipher_value`.
#[cfg(feature = "legacy-algorithms")]
fn rsa_1_5_recipient(cipher_value: &str) -> String {
    format!(
        "{}{cipher_value}{}",
        concat!(
            "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"/>",
            "<CipherData><CipherValue>",
        ),
        "</CipherValue></CipherData></EncryptedKey>"
    )
}

/// Starts the library with `klass`, which it registers disabled, enabled.
///
/// # Safety
/// As [`start_up`]; `klass` is a static klass.
unsafe fn start_up_enabling(klass: *const crate::ffi::transforms::XmlSecTransformKlass) {
    // SAFETY: by the caller's contract.
    unsafe {
        start_up();
        assert_eq!(crate::ffi::transforms::xmlSecTransformIdsRegister(klass), 0);
    }
}

/// The key a `KeyInfo` read of `doc` for `operation` yields with `mngr`, an
/// HMAC key of 128 bits, and the reasons it reported.
///
/// # Safety
/// The library is started; `doc` and `mngr` are live.
#[cfg(feature = "legacy-algorithms")]
unsafe fn read_hmac_key(
    doc: *mut crate::ffi::tree::XmlDoc,
    mngr: *mut XmlSecKeysMngr,
    operation: c_int,
) -> (Option<Vec<u8>>, Vec<c_int>) {
    // SAFETY: by the caller's contract; a context and a key created and
    // released here.
    unsafe {
        let read = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(mngr);
        (*read).operation = operation;
        (*read).key_req.key_id = symkeys::hmac();
        (*read).key_req.key_bits_size = 128;
        (*read).max_encrypted_key_level = 2;
        let key = xmlSecKeyCreate();
        let (status, reasons) = reported(|| {
            crate::ffi::keyinfo::xmlSecKeyInfoNodeRead(
                xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast()),
                key,
                read,
            )
        });
        assert_eq!(status, 0, "operation {operation}: {reasons:?}");
        let value = crate::ffi::keys::xmlSecKeyGetValue(key);
        let bytes = (!value.is_null()).then(|| {
            let buffer = crate::ffi::keysdata::xmlSecKeyDataBinaryValueGetBuffer(value);
            std::slice::from_raw_parts(xmlSecBufferGetData(buffer), xmlSecBufferGetSize(buffer))
                .to_vec()
        });
        crate::ffi::keys::xmlSecKeyDestroy(key);
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(read);
        (bytes, reasons)
    }
}

#[cfg(feature = "legacy-algorithms")]
#[test]
fn an_rsa_1_5_key_serves_every_operation_without_showing_its_padding() {
    // A rejected RSAES-PKCS1-v1_5 recovery yields a substitute derived from
    // the private key and the ciphertext, so a signature or an encryption
    // made with the key, or another key it unwraps, is the same on every
    // replay whether the padding was accepted or not, and libxmlsec1's uses
    // of such a key all work, a key it unwraps included.
    own_process();
    // SAFETY: the library, documents, contexts and a key set up and released
    // here, on this thread alone.
    unsafe {
        start_up_enabling(crate::ffi::transforms::transport::rsa_pkcs1());
        let value = rsa_transported(crate::ffi::transforms::transport::rsa_pkcs1(), &[0x5a; 16]);
        // One Base64 digit changed in the middle: a ciphertext below the
        // modulus whose padding the private key rejects.
        let mut tampered = value.clone().into_bytes();
        let at = tampered.len() / 2;
        tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("Base64 digits");
        let key_info = |recipient: String| {
            parsed(&format!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{recipient}</KeyInfo>"
            ))
        };
        let direct = key_info(rsa_1_5_recipient(&value));
        let rejected = key_info(rsa_1_5_recipient(&tampered));
        // The recovered key unwraps another EncryptedKey's key; the wrapped
        // key does not authenticate, so the recipient yields none, as it
        // would under a substitute.
        let nested = parsed(&format!(
            "{}{}{}",
            concat!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            ),
            rsa_1_5_recipient(&value),
            concat!(
                "</KeyInfo><CipherData><CipherValue>",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</CipherValue></CipherData>",
                "</EncryptedKey></KeyInfo>"
            )
        ));
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(rsa_or_read);
        let operations = [
            crate::ffi::transforms::OPERATION_DECRYPT,
            crate::ffi::transforms::OPERATION_SIGN,
            crate::ffi::transforms::OPERATION_ENCRYPT,
        ];
        let mut substitutes = Vec::new();
        for operation in operations {
            let (key, reasons) = read_hmac_key(direct, mngr, operation);
            assert_eq!(
                key.as_deref(),
                Some(&[0x5a_u8; 16][..]),
                "operation {operation}: {reasons:?}"
            );
            // The rejected padding yields a key of the same width, the same
            // one on every read.
            for _ in 0..2 {
                let (key, reasons) = read_hmac_key(rejected, mngr, operation);
                let key = key.unwrap_or_else(|| panic!("operation {operation}: {reasons:?}"));
                assert_eq!(key.len(), 16);
                assert_ne!(key, [0x5a_u8; 16]);
                substitutes.push(key);
            }
        }
        assert!(substitutes.windows(2).all(|pair| pair[0] == pair[1]));
        let (key, reasons) = read_hmac_key(nested, mngr, operations[0]);
        assert_eq!(key, None);
        assert!(
            !reasons.contains(&crate::ffi::errors::R_TRANSFORM_DISABLED),
            "{reasons:?}"
        );
        // The recovered key is the KEK of a wrap made under it: the wrapped
        // key comes out whole.
        let (wrapped, _) = encrypted(crate::ffi::transforms::ciphers::kw_aes128(), &[0x24; 16]);
        let unwrapped = parsed(&format!(
            "{}{}{}{wrapped}{}",
            concat!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                "<EncryptedKey xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/>",
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
            ),
            rsa_1_5_recipient(&value),
            "</KeyInfo><CipherData><CipherValue>",
            "</CipherValue></CipherData></EncryptedKey></KeyInfo>"
        ));
        for operation in operations {
            let (key, reasons) = read_hmac_key(unwrapped, mngr, operation);
            assert_eq!(
                key.as_deref(),
                Some(&[0x24_u8; 16][..]),
                "operation {operation}: {reasons:?}"
            );
        }
        xmlSecKeysMngrDestroy(mngr);
        for doc in [direct, rejected, nested, unwrapped] {
            xsFreeDoc(doc.cast());
        }
        shut_down();
    }
}

#[cfg(feature = "legacy-algorithms")]
#[test]
fn content_made_under_an_rsa_1_5_key_decrypts_alike_whatever_its_padding() {
    // Content encrypted under the key an RSAES-PKCS1-v1_5 EncryptedKey
    // recovers, then decrypted with the same EncryptedKey, must decrypt the
    // same way whether the padding was accepted or rejected: a rejected one
    // yields the same substitute both times, and an outcome that differed
    // would tell anyone who asks for both operations which paddings the
    // private key accepts (draft-irtf-cfrg-rsa-guidance-10 section 7.3).
    own_process();
    // SAFETY: the library, documents, contexts and a keys manager set up and
    // released here, on this thread alone.
    unsafe {
        start_up_enabling(crate::ffi::transforms::transport::rsa_pkcs1());
        let value = rsa_transported(crate::ffi::transforms::transport::rsa_pkcs1(), &[0x5a; 16]);
        let mut tampered = value.clone().into_bytes();
        let at = tampered.len() / 2;
        tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("Base64 digits");
        let mngr = xmlSecKeysMngrCreate();
        (*mngr).get_key = Some(rsa_or_read);
        let plaintext = b"chosen by whoever asks for the encryption";
        let mut outcomes = Vec::new();
        let encrypted_data = |recipient: &str, content: &str| {
            parsed(&format!(
                "{}{recipient}</KeyInfo><CipherData><CipherValue>{content}</CipherValue>\
                 </CipherData></EncryptedData>",
                concat!(
                    "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\">",
                    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>",
                    "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">",
                ),
            ))
        };
        for cipher_value in [&value, &tampered] {
            let recipient = rsa_1_5_recipient(cipher_value);
            let template = encrypted_data(&recipient, "");
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(template.cast());
            let ctx = xmlSecEncCtxCreate(mngr);
            let (status, reasons) = reported(|| {
                xmlSecEncCtxBinaryEncrypt(ctx, root, plaintext.as_ptr(), plaintext.len())
            });
            assert_eq!(status, 0, "{reasons:?}");
            // The content the encryption returned, presented again with the
            // EncryptedKey the requester chose, which the encryption may have
            // rewritten in its own output.
            let content =
                xml_sec_libxml2::ffi::tree::xsNodeGetContent((*ctx).cipher_value_node.cast());
            let content_text = std::ffi::CStr::from_ptr(content.cast())
                .to_string_lossy()
                .into_owned();
            crate::ffi::free(content.cast());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(template.cast());
            let doc = encrypted_data(&recipient, &content_text);
            let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc.cast());
            let ctx = xmlSecEncCtxCreate(mngr);
            let (result, reasons) = reported(|| xmlSecEncCtxDecryptToBuffer(ctx, root));
            outcomes.push((!result.is_null()).then(|| {
                std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                    .to_vec()
            }));
            assert!(!result.is_null(), "{reasons:?}");
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
        }
        assert_eq!(
            outcomes,
            [Some(plaintext.to_vec()), Some(plaintext.to_vec())]
        );
        xmlSecKeysMngrDestroy(mngr);
        shut_down();
    }
}

#[test]
fn failure_strings_are_libxmlsec1s() {
    assert_eq!(failure_string(FAILURE_KEY_NOT_FOUND), c"KEY-NOT-FOUND");
    assert_eq!(failure_string(FAILURE_UNKNOWN), c"UNKNOWN");
    assert_eq!(failure_string(7), c"UNKNOWN");
}

#[test]
fn a_dump_is_titled_by_the_operation_the_context_ran() {
    // A context that has run neither operation is no decryption context.
    use crate::ffi::transforms::{OPERATION_DECRYPT, OPERATION_ENCRYPT};
    // SAFETY: a context created and released here.
    unsafe {
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        for (mode, operation, expected) in [
            (
                MODE_ENCRYPTED_DATA,
                OPERATION_ENCRYPT,
                ("DATA ENCRYPTION CONTEXT", "DataEncryptionContext"),
            ),
            (
                MODE_ENCRYPTED_DATA,
                OPERATION_DECRYPT,
                ("DATA DECRYPTION CONTEXT", "DataDecryptionContext"),
            ),
            (
                MODE_ENCRYPTED_DATA,
                0,
                ("DATA UNKNOWN CONTEXT", "DataUnknownContext"),
            ),
            (
                MODE_ENCRYPTED_KEY,
                OPERATION_ENCRYPT,
                ("KEY ENCRYPTION CONTEXT", "KeyEncryptionContext"),
            ),
            (
                MODE_ENCRYPTED_KEY,
                OPERATION_DECRYPT,
                ("KEY DECRYPTION CONTEXT", "KeyDecryptionContext"),
            ),
            (
                MODE_ENCRYPTED_KEY,
                0,
                ("KEY UNKNOWN CONTEXT", "KeyUnknownContext"),
            ),
        ] {
            (*ctx).mode = mode;
            (*ctx).operation = operation;
            assert_eq!(super::titles(&*ctx), expected);
        }
        (*ctx).operation = 0;
        xmlSecEncCtxDestroy(ctx);
    }
}

#[test]
fn a_context_initializes_with_libxmlsec1s_defaults_and_finalizes_to_zero() {
    // SAFETY: contexts created, initialized and released here.
    unsafe {
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert!(!ctx.is_null());
        assert_eq!((*ctx).mode, MODE_ENCRYPTED_DATA);
        assert_eq!((*ctx).key_info_read_ctx.mode, MODE_READ);
        assert_eq!((*ctx).key_info_write_ctx.mode, MODE_WRITE);
        assert_eq!((*ctx).key_info_write_ctx.key_req.key_type, TYPE_PUBLIC);
        // A reset keeps the user settings and the defaults.
        (*ctx).flags = FLAGS_RETURN_REPLACED_NODE;
        (*ctx).mode = MODE_ENCRYPTED_KEY;
        xmlSecEncCtxReset(ctx);
        assert_eq!((*ctx).flags, FLAGS_RETURN_REPLACED_NODE);
        assert_eq!((*ctx).mode, MODE_ENCRYPTED_KEY);
        assert_eq!((*ctx).key_info_write_ctx.key_req.key_type, TYPE_PUBLIC);
        let copy = xmlSecEncCtxCreate(std::ptr::null_mut());
        assert_eq!(xmlSecEncCtxCopyUserPref(copy, ctx), 0);
        assert_eq!((*copy).flags, FLAGS_RETURN_REPLACED_NODE);
        assert_eq!((*copy).mode, MODE_ENCRYPTED_KEY);
        xmlSecEncCtxDestroy(copy);
        xmlSecEncCtxDestroy(ctx);

        let mut stack = std::mem::MaybeUninit::<XmlSecEncCtx>::uninit();
        assert_eq!(
            xmlSecEncCtxInitialize(stack.as_mut_ptr(), std::ptr::null_mut()),
            0
        );
        xmlSecEncCtxFinalize(stack.as_mut_ptr());
        let bytes =
            std::slice::from_raw_parts(stack.as_ptr().cast::<u8>(), size_of::<XmlSecEncCtx>());
        assert!(bytes.iter().all(|byte| *byte == 0));
    }
}
