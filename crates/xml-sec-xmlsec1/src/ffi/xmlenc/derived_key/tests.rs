use super::*;

use xml_sec::provider::{CryptoProvider, KdfContext, KdfParameters, RUST_CRYPTO_PROVIDER};
use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc, xsReadMemory};

use crate::ffi::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize};
use crate::ffi::crypto::{
    xmlSecCryptoAppDefaultKeysMngrAdoptKey, xmlSecCryptoAppDefaultKeysMngrInit,
    xmlSecCryptoAppInit, xmlSecCryptoAppShutdown, xmlSecCryptoDLLoadLibrary, xmlSecCryptoInit,
    xmlSecCryptoShutdown,
};
use crate::ffi::keys::xmlSecKeyReadMemory;
use crate::ffi::keysmngr::{XmlSecKeysMngr, xmlSecKeysMngrCreate, xmlSecKeysMngrDestroy};
use crate::ffi::library::{xmlSecInit, xmlSecShutdown};
use crate::ffi::symkeys;
use crate::ffi::tests::own_process;
use crate::ffi::xmlenc::{
    xmlSecEncCtxBinaryEncrypt, xmlSecEncCtxCreate, xmlSecEncCtxDecryptToBuffer, xmlSecEncCtxDestroy,
};

const MASTER: &[u8] = b"the master key";

/// An AES-256-GCM `EncryptedData` template whose key is derived by PBKDF2
/// from the master key `master`, with `extra` after the method; the element's
/// `Id` is `data`.
fn template(master: &str, extra: &str) -> String {
    format!(
        "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" \
         xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" \
         xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Id=\"data\">\
         <xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/>\
         <ds:KeyInfo><xenc11:DerivedKey>\
         <xenc11:KeyDerivationMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#pbkdf2\">\
         <xenc11:PBKDF2-params><xenc11:Salt><xenc11:Specified>c2FsdA==</xenc11:Specified>\
         </xenc11:Salt><xenc11:IterationCount>2</xenc11:IterationCount>\
         <xenc11:KeyLength>32</xenc11:KeyLength>\
         <xenc11:PRF Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\
         </xenc11:PBKDF2-params></xenc11:KeyDerivationMethod>{extra}\
         <xenc11:DerivedKeyName>session</xenc11:DerivedKeyName>\
         <xenc11:MasterKeyName>{master}</xenc11:MasterKeyName>\
         </xenc11:DerivedKey></ds:KeyInfo>\
         <xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"
    )
}

/// The key the template derives from [`MASTER`], computed by the provider
/// itself.
fn derived() -> Vec<u8> {
    RUST_CRYPTO_PROVIDER
        .derive_key(
            &KdfParameters {
                algorithm: "http://www.w3.org/2009/xmlenc11#pbkdf2",
                digest: Some("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"),
                salt: b"salt",
                info: KdfContext::Octets(&[]),
                iterations: 2,
                output_len: 32,
            },
            MASTER,
        )
        .expect("the provider derives")
}

/// A keys manager holding the PBKDF2 master key [`MASTER`] named `name`.
///
/// # Safety
/// The library and its crypto are initialized.
unsafe fn manager_with_master(name: &std::ffi::CStr) -> *mut XmlSecKeysMngr {
    // SAFETY: by the caller's contract; the key is adopted by the manager.
    unsafe {
        let mngr = xmlSecKeysMngrCreate();
        assert_eq!(xmlSecCryptoAppDefaultKeysMngrInit(mngr.cast()), 0);
        let key = xmlSecKeyReadMemory(symkeys::pbkdf2(), MASTER.as_ptr(), MASTER.len());
        assert!(!key.is_null());
        assert_eq!(xmlSecKeySetName(key, name.as_ptr().cast()), 0);
        assert_eq!(
            xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr.cast(), key.cast()),
            0
        );
        mngr
    }
}

/// The template filled by encrypting `plaintext` with the key the provider
/// derives, set on the context so no `KeyInfo` is read to find it.
///
/// # Safety
/// The library and its crypto are initialized.
unsafe fn encrypted_with_derived(
    plaintext: &[u8],
    template: &str,
) -> *mut crate::ffi::tree::XmlDoc {
    // SAFETY: by the caller's contract; a document and context created
    // here, the document handed to the caller.
    unsafe {
        let doc = xsReadMemory(
            template.as_ptr().cast(),
            c_int::try_from(template.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let key = derived();
        let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
        (*ctx).enc_key = xmlSecKeyReadMemory(symkeys::aes(), key.as_ptr(), key.len());
        assert_eq!(
            xmlSecEncCtxBinaryEncrypt(
                ctx,
                xsDocGetRootElement(doc),
                plaintext.as_ptr(),
                plaintext.len()
            ),
            0
        );
        xmlSecEncCtxDestroy(ctx);
        doc.cast()
    }
}

/// Initializes the library and its crypto, runs `test` and shuts both down.
fn with_library(test: impl FnOnce()) {
    own_process();
    // SAFETY: the library initialized and shut down on this thread alone.
    unsafe {
        assert_eq!(xmlSecInit(), 0);
        assert_eq!(xmlSecCryptoDLLoadLibrary(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoAppInit(std::ptr::null()), 0);
        assert_eq!(xmlSecCryptoInit(), 0);
    }
    test();
    // SAFETY: every object of the test is released.
    unsafe {
        assert_eq!(xmlSecCryptoShutdown(), 0);
        assert_eq!(xmlSecCryptoAppShutdown(), 0);
        assert_eq!(xmlSecShutdown(), 0);
    }
}

/// What decrypting `doc` with a context over `mngr` yields, `None` when it
/// fails.
///
/// # Safety
/// The library is initialized; `doc` and `mngr` are live.
unsafe fn decrypted(
    doc: *mut crate::ffi::tree::XmlDoc,
    mngr: *mut XmlSecKeysMngr,
    flags: std::ffi::c_uint,
) -> Option<Vec<u8>> {
    // SAFETY: by the caller's contract; a context created and released here.
    unsafe {
        let ctx = xmlSecEncCtxCreate(mngr);
        (*ctx).key_info_read_ctx.flags = flags;
        // A derived key may unwrap the key that decrypts.
        (*ctx).key_info_read_ctx.max_encrypted_key_level = 2;
        let result = xmlSecEncCtxDecryptToBuffer(ctx, xsDocGetRootElement(doc.cast()));
        let plaintext = (!result.is_null()).then(|| {
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec()
        });
        xmlSecEncCtxDestroy(ctx);
        plaintext
    }
}

#[test]
fn a_derived_key_decrypts_what_its_derivation_encrypted() {
    // The recipient derives from its master key, found by MasterKeyName,
    // the key the provider derives from the same parameters: the content
    // encrypted under that key decrypts. Writing the template's KeyInfo left
    // the DerivedKey as the template named it.
    with_library(|| {
        let plaintext = b"derived content";
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(plaintext, &template("master", ""));
            let mngr = manager_with_master(c"master");
            assert_eq!(decrypted(doc, mngr, 0).as_deref(), Some(&plaintext[..]));
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

#[test]
fn a_derived_key_needs_its_master_key() {
    // A master key named otherwise is not the one the DerivedKey names: the
    // derivation finds no key and the decryption fails, as libxmlsec1's
    // does, unless the context stops on that failure, which fails the read
    // itself.
    with_library(|| {
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(b"content", &template("master", ""));
            let mngr = manager_with_master(c"another");
            assert_eq!(decrypted(doc, mngr, 0), None);
            assert_eq!(
                decrypted(doc, mngr, FLAGS_ENCKEY_STOP_ON_FAILED_DECRYPTION),
                None
            );
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

/// What [`decrypted`] yields under a policy that holds a key to its
/// `ReferenceList`.
///
/// # Safety
/// The library is initialized; `doc` and `mngr` are live.
unsafe fn decrypted_requiring_lists(
    doc: *mut crate::ffi::tree::XmlDoc,
    mngr: *mut XmlSecKeysMngr,
) -> Option<Vec<u8>> {
    let mut pinned =
        crate::ffi::policy::Pinned::current(here!("test")).expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut pinned.decryption).reference_list_association =
        xml_sec::policy::ReferenceListAssociation::Required;
    // SAFETY: by the caller's contract; a context created and released here.
    unsafe {
        let ctx = xmlSecEncCtxCreate(mngr);
        (*ctx).key_info_read_ctx.max_encrypted_key_level = 2;
        crate::ffi::transforms::ctx::pin_run(&raw mut (*ctx).transform_ctx, &pinned);
        let result = xmlSecEncCtxDecryptToBuffer(ctx, xsDocGetRootElement(doc.cast()));
        let plaintext = (!result.is_null()).then(|| {
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec()
        });
        xmlSecEncCtxDestroy(ctx);
        plaintext
    }
}

#[test]
fn a_reference_list_binds_the_derived_key_only_under_a_policy_requiring_it() {
    // The ReferenceList lists the data encrypted under the derived key (XML
    // Encryption 1.1 section 3.5.2). libxmlsec1 reads past the list and
    // decrypts whatever it names, and so does the library's own policy; one
    // that requires the association passes over a key listed for other data
    // and takes the next one.
    with_library(|| {
        let plaintext = b"listed";
        let list = |uri: &str| {
            format!("<xenc:ReferenceList><xenc:DataReference URI=\"{uri}\"/></xenc:ReferenceList>")
        };
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let mngr = manager_with_master(c"master");
            let first = template("master", &list("#other"));
            let listed = template("master", &list("#data"));
            let (second, _) = listed
                .split_once("<ds:KeyInfo>")
                .and_then(|(_, rest)| rest.split_once("</ds:KeyInfo>"))
                .expect("a KeyInfo");
            let both = first.replace("</ds:KeyInfo>", &format!("{second}</ds:KeyInfo>"));
            for (uri, xml, required) in [
                ("#data", &listed, Some(&plaintext[..])),
                ("#other", &first, None),
                ("#other, then #data", &both, Some(&plaintext[..])),
            ] {
                let doc = encrypted_with_derived(plaintext, xml);
                assert_eq!(
                    decrypted(doc, mngr, 0).as_deref(),
                    Some(&plaintext[..]),
                    "{uri}"
                );
                assert_eq!(
                    decrypted_requiring_lists(doc, mngr).as_deref(),
                    required,
                    "{uri}"
                );
                xsFreeDoc(doc.cast());
            }
            xmlSecKeysMngrDestroy(mngr);
        }
    });
}

#[test]
fn a_reference_list_binds_a_derived_key_that_unwraps_another() {
    // A derived key that wraps the content key names the EncryptedKey by a
    // KeyReference (XML Encryption 1.1 sections 3.5.2 and 3.6): a policy
    // that requires the association unwraps nothing else with it.
    with_library(|| {
        let plaintext = b"wrapped";
        let content_key = [0x31_u8; 32];
        let wrapped = structured_base64::STANDARD
            .encode(
                &RUST_CRYPTO_PROVIDER
                    .wrap_key(
                        xml_sec::xmlenc::KeyWrapAlgorithm::AesKw256,
                        &derived(),
                        &content_key,
                    )
                    .expect("the provider wraps"),
            )
            .expect("a short key");
        let content = structured_base64::STANDARD
            .encode(
                &RUST_CRYPTO_PROVIDER
                    .encrypt_data(
                        xml_sec::xmlenc::DataEncryptionAlgorithm::Aes256Gcm,
                        &content_key,
                        plaintext,
                    )
                    .expect("the provider encrypts"),
            )
            .expect("a short content");
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let mngr = manager_with_master(c"master");
            for (reference, admitted) in [
                ("<xenc:KeyReference URI=\"#wrapped\"/>", true),
                ("<xenc:KeyReference URI=\"#other\"/>", false),
            ] {
                let list = format!("<xenc:ReferenceList>{reference}</xenc:ReferenceList>");
                let xml = template("master", &list)
                    .replace(
                        "<xenc:CipherValue/>",
                        &format!("<xenc:CipherValue>{content}</xenc:CipherValue>"),
                    )
                    .replace(
                        "<ds:KeyInfo>",
                        "<ds:KeyInfo><xenc:EncryptedKey Id=\"wrapped\"><xenc:EncryptionMethod \
                         Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes256\"/><ds:KeyInfo>",
                    )
                    .replace(
                        "</ds:KeyInfo>",
                        &format!(
                            "</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{wrapped}\
                             </xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
                        ),
                    );
                let doc: *mut crate::ffi::tree::XmlDoc = xsReadMemory(
                    xml.as_ptr().cast(),
                    c_int::try_from(xml.len()).expect("a short document"),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                )
                .cast();
                assert!(!doc.is_null());
                assert_eq!(
                    decrypted(doc, mngr, 0).as_deref(),
                    Some(&plaintext[..]),
                    "{reference}"
                );
                assert_eq!(
                    decrypted_requiring_lists(doc, mngr).as_deref(),
                    admitted.then_some(&plaintext[..]),
                    "{reference}"
                );
                xsFreeDoc(doc.cast());
            }
            xmlSecKeysMngrDestroy(mngr);
        }
    });
}

#[test]
fn the_key_read_first_never_stands_for_a_listed_derived_key() {
    // The read derives the key of the first DerivedKey, whose list names
    // other data; the second names this EncryptedData but its master key is
    // absent. The first key decrypts as libxmlsec1 decrypts with it, but is
    // never offered as the second one's: a policy that holds keys to their
    // lists finds no key.
    with_library(|| {
        let second = "<xenc11:DerivedKey>\
             <xenc11:KeyDerivationMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#pbkdf2\">\
             <xenc11:PBKDF2-params><xenc11:Salt><xenc11:Specified>c2FsdA==</xenc11:Specified>\
             </xenc11:Salt><xenc11:IterationCount>2</xenc11:IterationCount>\
             <xenc11:KeyLength>32</xenc11:KeyLength>\
             <xenc11:PRF Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\
             </xenc11:PBKDF2-params></xenc11:KeyDerivationMethod>\
             <xenc:ReferenceList><xenc:DataReference URI=\"#data\"/></xenc:ReferenceList>\
             <xenc11:MasterKeyName>absent</xenc11:MasterKeyName></xenc11:DerivedKey>";
        let xml = template(
            "master",
            "<xenc:ReferenceList><xenc:DataReference URI=\"#other\"/></xenc:ReferenceList>",
        )
        .replace("</ds:KeyInfo>", &format!("{second}</ds:KeyInfo>"));
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(b"listed elsewhere", &xml);
            let mngr = manager_with_master(c"master");
            assert_eq!(
                decrypted(doc, mngr, 0).as_deref(),
                Some(&b"listed elsewhere"[..])
            );
            assert_eq!(decrypted_requiring_lists(doc, mngr), None);
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

#[test]
fn a_key_not_derived_does_not_stand_for_a_derivation() {
    // A key the caller set on the context is no key a DerivedKey derived:
    // the KeyInfo is not read, so no derivation runs under the policy, and
    // the EncryptedData whose key is derived does not decrypt with it.
    with_library(|| {
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(b"content", &template("master", ""));
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            let key = derived();
            (*ctx).enc_key = xmlSecKeyReadMemory(symkeys::aes(), key.as_ptr(), key.len());
            assert!(xmlSecEncCtxDecryptToBuffer(ctx, xsDocGetRootElement(doc.cast())).is_null());
            xmlSecEncCtxDestroy(ctx);
            xsFreeDoc(doc.cast());
        }
    });
}

/// A keys manager's lookup that reads the `KeyInfo` and returns a longer key
/// than the 16 octets it found, which that key begins with.
///
/// # Safety
/// A lookup of a keys manager, called with its operation's node and context.
unsafe extern "C" fn another_key_of_the_same_prefix(
    node: *mut XmlNode,
    ctx: *mut XmlSecKeyInfoCtx,
) -> *mut XmlSecKey {
    // SAFETY: by the caller's contract; the found key is released here.
    unsafe {
        let found = crate::ffi::keysmngr::xmlSecKeysMngrGetKey(node, ctx);
        assert!(!found.is_null());
        crate::ffi::keys::xmlSecKeyDestroy(found);
        longer_key()
    }
}

/// A 32-octet key beginning with the 16 octets a 16-octet derivation yields.
fn longer_key() -> *mut XmlSecKey {
    let mut key = derived();
    key[16..].fill(0);
    // SAFETY: the AES klass copies the octets.
    unsafe { xmlSecKeyReadMemory(symkeys::aes(), key.as_ptr(), key.len()) }
}

/// A pre-execute callback that replaces the key of the encryption context
/// its `user_data` points to by [`longer_key`].
unsafe extern "C" fn lengthen_context_key(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> c_int {
    // SAFETY: the test points `user_data` at the live context that owns the
    // chain and its key.
    unsafe {
        let key = &raw mut (*(*ctx).user_data.cast::<XmlSecEncCtx>()).enc_key;
        crate::ffi::keys::xmlSecKeyDestroy(key.read());
        key.write(longer_key());
    }
    0
}

/// A pre-execute callback.
type Callback = unsafe extern "C" fn(*mut crate::ffi::transforms::XmlSecTransformCtx) -> c_int;

/// A pre-execute callback that replaces the key of the encryption context
/// its `user_data` points to by the 16 octets a derivation yields.
unsafe extern "C" fn restore_context_key(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> c_int {
    // SAFETY: the test points `user_data` at the live context that owns the
    // chain and its key.
    unsafe {
        let key = &raw mut (*(*ctx).user_data.cast::<XmlSecEncCtx>()).enc_key;
        crate::ffi::keys::xmlSecKeyDestroy(key.read());
        key.write(xmlSecKeyReadMemory(symkeys::aes(), derived().as_ptr(), 16));
    }
    0
}

/// A pre-execute callback that hands [`longer_key`] to the method of the
/// encryption context its `user_data` points to through the klass's own
/// `setKey`, which `xmlSecTransformSetKey` would call.
unsafe extern "C" fn rekey_method_by_its_klass(
    ctx: *mut crate::ffi::transforms::XmlSecTransformCtx,
) -> c_int {
    // SAFETY: the test points `user_data` at the live context that owns the
    // chain; the klass copies the key's octets.
    unsafe {
        let method = (*(*ctx).user_data.cast::<XmlSecEncCtx>()).enc_method;
        let Some(set_key) = (*(*method).id).set_key else {
            return -1;
        };
        let key = longer_key();
        let status = set_key(method, key.cast());
        crate::ffi::keys::xmlSecKeyDestroy(key);
        status
    }
}

#[test]
fn a_key_handed_to_the_method_does_not_stand_for_a_derivation() {
    // The method decrypts with the key it holds. One a callback handed it
    // after the KeyInfo was read is not the key the DerivedKey derived, even
    // beginning with it, though the context's key still is.
    with_library(|| {
        let xml = template("master", "")
            .replace("aes256-gcm", "aes128-gcm")
            .replace("<xenc11:KeyLength>32<", "<xenc11:KeyLength>16<");
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(b"derived content", &xml);
            let mngr = manager_with_master(c"master");
            let ctx = xmlSecEncCtxCreate(mngr);
            (*ctx).transform_ctx.user_data = ctx.cast();
            (*ctx).transform_ctx.pre_exec_callback = Some(rekey_method_by_its_klass);
            assert!(xmlSecEncCtxDecryptToBuffer(ctx, xsDocGetRootElement(doc.cast())).is_null());
            xmlSecEncCtxDestroy(ctx);
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

/// `setKeyReq` of an application's AES-128 klass: a key to decrypt with.
unsafe extern "C" fn require_aes128(
    _transform: *mut crate::ffi::transforms::XmlSecTransform,
    req: *mut crate::ffi::keys::XmlSecKeyReq,
) -> c_int {
    // SAFETY: the dispatcher passes the operation's key requirements.
    unsafe {
        (*req).key_id = symkeys::aes();
        (*req).key_type = crate::ffi::keys::TYPE_SYMMETRIC;
        // `xmlSecKeyUsageDecrypt`.
        (*req).key_usage = 0x0000_0008;
        (*req).key_bits_size = 128;
    }
    0
}

/// `setKey` of an application's klass, which keeps its key to itself.
unsafe extern "C" fn accept_key(
    _transform: *mut crate::ffi::transforms::XmlSecTransform,
    _key: *mut c_void,
) -> c_int {
    0
}

#[test]
fn an_application_klass_takes_a_derivation_only_with_the_key_it_yielded() {
    // An application's cipher klass keeps its key to itself, so the
    // context's key is used, as it is once the callbacks ran. One a callback
    // put there is not the key the DerivedKey derived, even beginning with
    // it; the derived key a callback put back in place of another is.
    with_library(|| {
        let plaintext = b"derived content";
        let xml = template("master", "")
            .replace("aes256-gcm", "aes128-gcm")
            .replace("<xenc11:KeyLength>32<", "<xenc11:KeyLength>16<");
        // SAFETY: the library is initialized; every object is released, the
        // klass after the contexts that use it.
        unsafe {
            let builtin = &*crate::ffi::transforms::ciphers::aes128_gcm();
            let klass = crate::ffi::transforms::XmlSecTransformKlass {
                obj_size: size_of::<crate::ffi::transforms::XmlSecTransform>(),
                initialize: None,
                finalize: None,
                set_key_req: Some(require_aes128),
                set_key: Some(accept_key),
                ..*builtin
            };
            let doc = encrypted_with_derived(plaintext, &xml);
            // Without an EncryptionMethod the context's default klass runs.
            let method = first_element(xsDocGetRootElement(doc.cast()).cast());
            xml_sec_libxml2::ffi::tree::xsUnlinkNode(method.cast());
            xml_sec_libxml2::ffi::tree::xsFreeNode(method.cast());
            let mngr = manager_with_master(c"master");
            let lookup = (*mngr).get_key;
            let cases: [(&str, _, Option<Callback>, _); 3] = [
                ("derived", lookup, None, Some(&plaintext[..])),
                ("replaced", lookup, Some(lengthen_context_key), None),
                (
                    "restored",
                    Some(another_key_of_the_same_prefix),
                    Some(restore_context_key),
                    Some(&plaintext[..]),
                ),
            ];
            for (case, get_key, callback, expected) in cases {
                (*mngr).get_key = get_key;
                let ctx = xmlSecEncCtxCreate(mngr);
                (*ctx).def_enc_method_id = &raw const klass;
                (*ctx).transform_ctx.user_data = ctx.cast();
                (*ctx).transform_ctx.pre_exec_callback = callback;
                let result = xmlSecEncCtxDecryptToBuffer(ctx, xsDocGetRootElement(doc.cast()));
                assert!(std::ptr::eq((*(*ctx).enc_method).id, &raw const klass));
                let found = (!result.is_null()).then(|| {
                    std::slice::from_raw_parts(
                        xmlSecBufferGetData(result),
                        xmlSecBufferGetSize(result),
                    )
                });
                assert_eq!(found, expected, "{case}");
                xmlSecEncCtxDestroy(ctx);
            }
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

#[test]
fn a_key_sharing_a_cipher_prefix_does_not_stand_for_a_derivation() {
    // AES-128 takes the leading 16 octets of a longer key. A lookup that
    // returns a longer key beginning with the derived octets returns a key
    // the DerivedKey did not derive, so it does not vouch for that key.
    with_library(|| {
        let plaintext = b"derived content";
        let xml = template("master", "")
            .replace("aes256-gcm", "aes128-gcm")
            .replace("<xenc11:KeyLength>32<", "<xenc11:KeyLength>16<");
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(plaintext, &xml);
            let mngr = manager_with_master(c"master");
            assert_eq!(decrypted(doc, mngr, 0).as_deref(), Some(&plaintext[..]));
            (*mngr).get_key = Some(another_key_of_the_same_prefix);
            assert_eq!(decrypted(doc, mngr, 0), None);
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

#[test]
fn a_generation_derives_under_the_policy_of_its_operation() {
    // A generation on a fresh context reads its method before the chain
    // holds it: the derivation still runs under the policy of the operation
    // the KeyInfo context names, a decryption admitting no derivation here.
    with_library(|| {
        let mut pinned = crate::ffi::policy::Pinned::current(here!("test"))
            .expect("the library policy compiles");
        std::sync::Arc::make_mut(&mut pinned.decryption)
            .key_establishment
            .derivation_algorithms = Some(std::collections::BTreeSet::new());
        let named = generated_name(&template("master", ""), c"master", |enc| {
            // SAFETY: the generating context's own transform context.
            unsafe { crate::ffi::transforms::ctx::pin_run(&raw mut (*enc).transform_ctx, &pinned) };
        });
        assert_eq!(named, Generated::Nothing);
    });
}

#[test]
fn a_derivation_reads_the_derived_key_element_strictly() {
    // libxmlsec1 requires the KeyDerivationMethod first and refuses any
    // child after MasterKeyName: such a DerivedKey derives no key.
    with_library(|| {
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let mngr = manager_with_master(c"master");
            for xml in [
                template("master", "").replace(
                    "<xenc11:MasterKeyName>master</xenc11:MasterKeyName>",
                    "<xenc11:MasterKeyName>master</xenc11:MasterKeyName><xenc11:Extra/>",
                ),
                template("master", "").replace("xenc11:KeyDerivationMethod", "xenc11:Method"),
            ] {
                let doc = encrypted_with_derived(b"content", &xml);
                assert_eq!(decrypted(doc, mngr, 0), None, "{xml}");
                xsFreeDoc(doc.cast());
            }
            xmlSecKeysMngrDestroy(mngr);
        }
    });
}

/// What a direct generation yields.
#[derive(Debug, PartialEq, Eq)]
enum Generated {
    /// No key.
    Nothing,
    /// A key without a name.
    Unnamed,
    /// A key with this name.
    Named(Vec<u8>),
}

/// What a direct generation derives from the `DerivedKey` of `xml` for a
/// decrypting `KeyInfo` context, with the master key stored under `master`;
/// `prepare` adjusts the fresh generating context first. Runs within
/// [`with_library`].
fn generated_name(
    xml: &str,
    master: &std::ffi::CStr,
    prepare: impl FnOnce(*mut XmlSecEncCtx),
) -> Generated {
    // SAFETY: a document, keys manager and contexts created and released
    // here.
    unsafe {
        let doc = xsReadMemory(
            xml.as_ptr().cast(),
            c_int::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let mngr = manager_with_master(master);
        let ctx = xmlSecEncCtxCreate(mngr);
        let key_info = &raw mut (*ctx).key_info_read_ctx;
        (*key_info).operation = crate::ffi::transforms::OPERATION_DECRYPT;
        (*key_info).key_req.key_id = symkeys::aes();
        (*key_info).key_req.key_bits_size = 256;
        assert_eq!(xmlSecKeyInfoCtxCreateEncCtx(key_info), 0);
        let enc = (*key_info).enc_ctx.cast::<XmlSecEncCtx>();
        prepare(enc);
        let node = crate::ffi::xmltree::xmlSecFindNode(
            xsDocGetRootElement(doc).cast(),
            strings::xmlSecNodeDerivedKey.as_ptr(),
            strings::xmlSecEnc11Ns.as_ptr(),
        );
        let key = xmlSecEncCtxDerivedKeyGenerate(enc, symkeys::aes(), node, key_info);
        let name = if key.is_null() {
            Generated::Nothing
        } else if (*key).name.is_null() {
            Generated::Unnamed
        } else {
            Generated::Named(
                std::ffi::CStr::from_ptr((*key).name.cast())
                    .to_bytes()
                    .to_vec(),
            )
        };
        if !key.is_null() {
            xmlSecKeyDestroy(key);
        }
        xmlSecEncCtxDestroy(ctx);
        xmlSecKeysMngrDestroy(mngr);
        xsFreeDoc(doc);
        name
    }
}

#[test]
fn a_key_an_earlier_element_gave_its_value_skips_derivation_and_agreement() {
    // An earlier KeyInfo child already set the key's value: a DerivedKey or
    // AgreementMethod after it is skipped, as an EncryptedKey is, rather
    // than run against the nesting limit or replace the value.
    with_library(|| {
        // SAFETY: a document, key and context created and released here.
        unsafe {
            let xml = template("master", "");
            let doc = xsReadMemory(
                xml.as_ptr().cast(),
                c_int::try_from(xml.len()).expect("a short document"),
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            let node = crate::ffi::xmltree::xmlSecFindNode(
                xsDocGetRootElement(doc).cast(),
                strings::xmlSecNodeDerivedKey.as_ptr(),
                strings::xmlSecEnc11Ns.as_ptr(),
            );
            let key = xmlSecKeyReadMemory(symkeys::aes(), [7_u8; 32].as_ptr(), 32);
            assert!(!key.is_null());
            let value = (*key).value;
            let ctx = xmlSecEncCtxCreate(std::ptr::null_mut());
            let key_info = &raw mut (*ctx).key_info_read_ctx;
            (*key_info).cur_encrypted_key_level = (*key_info).max_encrypted_key_level;
            for klass in [
                crate::ffi::keysdata::xmlSecKeyDataDerivedKeyGetKlass(),
                crate::ffi::keysdata::xmlSecKeyDataAgreementMethodGetKlass(),
            ] {
                let read = (*klass).xml_read.expect("a reading klass");
                assert_eq!(read(klass, key.cast(), node.cast(), key_info.cast()), 0);
                assert_eq!((*key).value, value);
            }
            xmlSecEncCtxDestroy(ctx);
            xmlSecKeyDestroy(key);
            xsFreeDoc(doc);
        }
    });
}

#[test]
fn the_derived_key_is_named_by_its_derived_key_name() {
    // The derived key carries the DerivedKeyName, as libxmlsec1 names it.
    with_library(|| {
        assert_eq!(
            generated_name(&template("master", ""), c"master", |_| {}),
            Generated::Named(b"session".to_vec())
        );
    });
}

#[test]
fn derived_key_names_keep_their_white_space_unless_the_policy_trims_it() {
    // XML Encryption 1.1 section 3.5.2: white space is significant in
    // DerivedKeyName, and MasterKeyName is read the same way, so padded names
    // find the master key stored under them and name the derived key as
    // written. libxmlsec1 trims both, which KeyNameSemantics::Libxmlsec1
    // selects.
    with_library(|| {
        let xml = template(" master ", "").replace(
            "<xenc11:DerivedKeyName>session</xenc11:DerivedKeyName>",
            "<xenc11:DerivedKeyName> session </xenc11:DerivedKeyName>",
        );
        assert_eq!(generated_name(&xml, c"master", |_| {}), Generated::Nothing);
        assert_eq!(
            generated_name(&xml, c" master ", |_| {}),
            Generated::Named(b" session ".to_vec())
        );
        let mut pinned = crate::ffi::policy::Pinned::current(here!("test"))
            .expect("the library policy compiles");
        std::sync::Arc::make_mut(&mut pinned.decryption)
            .xml
            .key_names = xml_sec::policy::KeyNameSemantics::Libxmlsec1;
        let trimmed = generated_name(&xml, c"master", |enc| {
            // SAFETY: the generating context's own transform context.
            unsafe { crate::ffi::transforms::ctx::pin_run(&raw mut (*enc).transform_ctx, &pinned) };
        });
        assert_eq!(trimmed, Generated::Named(b"session".to_vec()));
        // The decryption takes the key derived for the padded names: the core
        // reads the DerivedKey with the same names.
        let plaintext = b"padded names";
        // SAFETY: the library is initialized; every object is released.
        unsafe {
            let doc = encrypted_with_derived(plaintext, &xml);
            let mngr = manager_with_master(c" master ");
            assert_eq!(decrypted(doc, mngr, 0).as_deref(), Some(&plaintext[..]));
            xmlSecKeysMngrDestroy(mngr);
            xsFreeDoc(doc.cast());
        }
    });
}

#[test]
fn a_generation_checks_libxmlsec1s_preconditions() {
    // A context that has read a method already, or a missing argument, is
    // refused before anything is read.
    // SAFETY: null arguments only.
    unsafe {
        assert!(
            xmlSecEncCtxDerivedKeyGenerate(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            )
            .is_null()
        );
    }
}
