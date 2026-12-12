//! Key loading keeps the failure of a protected private key: the public-key
//! reading it falls back to is tried only for a container that holds no
//! private key.

use xml_sec::key_manager::KeyStoreError;
use xml_sec::policy::ResourcePolicy;

use super::{FORMAT_PEM, FORMAT_PKCS8_PEM, Loaded, Password, material};
use crate::ffi::asymkeys::Material;

/// The RSA, DSA or EC key `loaded` holds.
fn asymmetric(loaded: Loaded) -> Material {
    match loaded {
        Loaded::Asymmetric(material) => material,
        Loaded::Xdh(_) => panic!("an XDH key, not an asymmetric one"),
        Loaded::MlKem(_) => panic!("an ML-KEM key, not an asymmetric one"),
        Loaded::Signing(_) => panic!("a signing key, not an asymmetric one"),
    }
}

#[test]
fn a_public_ml_kem_key_is_no_private_key() {
    // Departure: libxmlsec1 reports every OpenSSL 3 key as private and
    // public (its issue 588), so a public key file passes a private key
    // requirement and fails only when used. Here the type says what the key
    // holds: public for the public file, both for the private one.
    use crate::ffi::keys::{TYPE_PRIVATE, TYPE_PUBLIC, xmlSecKeyDestroy, xmlSecKeyGetValue};
    use crate::ffi::keysdata::xmlSecKeyDataGetType;
    for (bytes, expected) in [
        (
            &include_bytes!(
                "../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-512-pubkey.pem"
            )[..],
            TYPE_PUBLIC,
        ),
        (
            &include_bytes!("../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-512-key.pem")
                [..],
            TYPE_PUBLIC | TYPE_PRIVATE,
        ),
    ] {
        // SAFETY: the fixture's bytes; the key is released here.
        unsafe {
            let key = super::key_load_memory(
                bytes.as_ptr(),
                bytes.len(),
                FORMAT_PEM,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
            .cast::<crate::ffi::keys::XmlSecKey>();
            assert!(!key.is_null(), "the key loads");
            assert_eq!(xmlSecKeyDataGetType(xmlSecKeyGetValue(key)), expected);
            xmlSecKeyDestroy(key);
        }
    }
}

#[test]
fn ml_kem_keys_load_as_ml_kem_key_data() {
    // ML-KEM key files of every parameter set load as ML-KEM keys: the
    // private key in PEM, DER and password-protected PKCS#8 with its PKCS#8
    // and the public key of the matching public file, the public file alone
    // with no private key; the parameter set is the key's own.
    use xml_sec::provider::KeyEncapsulationAlgorithm as A;
    let resources = ResourcePolicy::default();
    let load = |bytes: &[u8], format| match material(
        bytes,
        format,
        &password(Some(c"secret123")),
        &resources,
    )
    .expect("the key reads")
    .expect("a format it reads")
    {
        Loaded::MlKem(key) => key,
        Loaded::Asymmetric(_) | Loaded::Xdh(_) | Loaded::Signing(_) => {
            panic!("not an ML-KEM key")
        }
    };
    macro_rules! key_files {
        ($size:literal) => {
            (
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-",
                    $size,
                    "-key.pem"
                ))[..],
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-",
                    $size,
                    "-key.der"
                ))[..],
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-",
                    $size,
                    "-key.p8-der"
                ))[..],
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/ml-kem/ml-kem-",
                    $size,
                    "-pubkey.pem"
                ))[..],
            )
        };
    }
    for (algorithm, (pem, der, pkcs8, public)) in [
        (A::MlKem512, key_files!("512")),
        (A::MlKem768, key_files!("768")),
        (A::MlKem1024, key_files!("1024")),
    ] {
        let public = load(public, FORMAT_PEM);
        assert_eq!(public.algorithm, algorithm);
        assert!(public.private.is_none());
        for (bytes, format) in [
            (pem, FORMAT_PEM),
            (der, super::FORMAT_DER),
            (pkcs8, super::FORMAT_PKCS8_DER),
        ] {
            let private = load(bytes, format);
            assert_eq!(private.algorithm, algorithm, "{algorithm:?} {format}");
            assert!(private.private.is_some());
            assert_eq!(private.spki, public.spki, "{algorithm:?} {format}");
        }
    }
}

const RSA_ENCRYPTED: &[u8] =
    include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key-traditional-encrypted.pem");
const RSA_PUBLIC: &[u8] =
    include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem");

/// A password source holding `explicit`, or none.
fn password(explicit: Option<&std::ffi::CStr>) -> Password {
    Password {
        explicit: explicit.map_or(std::ptr::null(), std::ffi::CStr::as_ptr),
        callback: std::ptr::null_mut(),
        context: std::ptr::null_mut(),
    }
}

#[test]
fn a_protected_key_without_its_password_stays_a_protected_failure() {
    // A missing or wrong password is the failure the caller can recover
    // from; it is not replaced by the public-key reader's.
    let resources = ResourcePolicy::default();
    for given in [None, Some(c"wrong")] {
        let loaded = material(RSA_ENCRYPTED, FORMAT_PEM, &password(given), &resources);
        assert!(
            matches!(loaded, Err(KeyStoreError::ProtectedContainer)),
            "{given:?}: {:?}",
            loaded.as_ref().err()
        );
    }
    let public = material(RSA_PUBLIC, FORMAT_PEM, &password(None), &resources)
        .expect("a public key reads")
        .expect("a format it reads");
    assert!(asymmetric(public).private.is_none());
}

#[test]
fn an_xdh_pkcs12_bundle_loads_as_xdh_key_data() {
    // A PKCS#12 bundle of an X25519 key loads as XDH key data holding the
    // private key, as libxmlsec1 loads it; a wrong password loads nothing.
    use crate::ffi::keys::{xmlSecKeyDestroy, xmlSecKeyGetValue};
    use crate::ffi::xdhkeys::key_of;
    const BUNDLE: &[u8] =
        include_bytes!("../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-key.p12");
    let load = |pwd: &std::ffi::CStr| {
        // SAFETY: the fixture's bytes and a NUL-terminated password.
        unsafe {
            super::pkcs12_load_memory(
                BUNDLE.as_ptr(),
                BUNDLE.len(),
                pwd.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        }
        .cast::<crate::ffi::keys::XmlSecKey>()
    };
    let key = load(c"secret123");
    assert!(!key.is_null(), "the bundle loads");
    // SAFETY: the key loaded above, released here.
    unsafe {
        let xdh = key_of(xmlSecKeyGetValue(key)).expect("XDH key data");
        assert!(xdh.private.is_some());
        assert_eq!(xdh.public().map(|(_, public)| public.len()), Some(32));
        xmlSecKeyDestroy(key);
    }
    assert!(load(c"wrong").is_null());
}

#[test]
fn the_pkcs12_format_loads_a_bundle_through_the_key_loader() {
    // libxmlsec1's key loader reads xmlSecKeyDataFormatPkcs12 as a PKCS#12
    // bundle (src/openssl/app.c, xmlSecOpenSSLAppKeyLoadBIO), as the PKCS#12
    // loader does; it is not an invalid format.
    use crate::ffi::keys::{xmlSecKeyDestroy, xmlSecKeyGetValue};
    use crate::ffi::xdhkeys::key_of;
    const BUNDLE: &[u8] =
        include_bytes!("../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-key.p12");
    // SAFETY: the fixture's bytes and a NUL-terminated password.
    let key = unsafe {
        super::key_load_memory(
            BUNDLE.as_ptr(),
            BUNDLE.len(),
            super::FORMAT_PKCS12,
            c"secret123".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    }
    .cast::<crate::ffi::keys::XmlSecKey>();
    assert!(!key.is_null(), "the bundle loads");
    // SAFETY: the key loaded above, released here.
    unsafe {
        let xdh = key_of(xmlSecKeyGetValue(key)).expect("XDH key data");
        assert!(xdh.private.is_some());
        xmlSecKeyDestroy(key);
    }
}

#[test]
fn xdh_keys_load_as_xdh_key_data() {
    // X25519 and X448 key files, the private key also in password-protected
    // PKCS#8, load as XDH keys: the private key with its PKCS#8 and the
    // public key the matching public file holds, the public file alone with
    // no private key.
    let resources = ResourcePolicy::default();
    let xdh = |bytes: &[u8], format, pwd: Option<&std::ffi::CStr>| match material(
        bytes,
        format,
        &password(pwd),
        &resources,
    )
    .expect("the key reads")
    .expect("a format it reads")
    {
        Loaded::Xdh(key) => key,
        Loaded::Asymmetric(_) | Loaded::MlKem(_) | Loaded::Signing(_) => {
            panic!("not an XDH key")
        }
    };
    for (private, encrypted, public, width) in [
        (
            &include_bytes!(
                "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-key.pem"
            )[..],
            &include_bytes!(
                "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-key.p8-pem"
            )[..],
            &include_bytes!(
                "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x25519-first-pubkey.pem"
            )[..],
            32,
        ),
        (
            &include_bytes!("../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x448-first-key.pem")
                [..],
            &include_bytes!(
                "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x448-first-key.p8-pem"
            )[..],
            &include_bytes!(
                "../../../../../tests/fixtures/xmlenc/keys/xdh/xdh-x448-first-pubkey.pem"
            )[..],
            56,
        ),
    ] {
        let from_private = xdh(private, FORMAT_PEM, None);
        let from_encrypted = xdh(encrypted, FORMAT_PKCS8_PEM, Some(c"secret123"));
        let from_public = xdh(public, FORMAT_PEM, None);
        assert!(from_private.private.is_some() && from_encrypted.private.is_some());
        assert!(from_public.private.is_none());
        assert_eq!(from_private.spki, from_public.spki);
        assert_eq!(from_encrypted.spki, from_public.spki);
        assert_eq!(from_public.public().map(|(_, key)| key.len()), Some(width));
    }
}

#[test]
fn signature_keys_load_as_their_family_key_data() {
    // EdDSA, ML-DSA and SLH-DSA key files load as the key data libxmlsec1
    // names `eddsa`, `ml-dsa` and `slh-dsa`, sized as OpenSSL's
    // EVP_PKEY_get_bits (eight bits per public key byte). The private file
    // holds both halves, the public file only the public key.
    use crate::ffi::keys::{TYPE_PRIVATE, TYPE_PUBLIC, xmlSecKeyDestroy, xmlSecKeyGetValue};
    use crate::ffi::keysdata::{xmlSecKeyDataGetSize, xmlSecKeyDataGetType};
    use crate::ffi::transforms::klass_text;
    macro_rules! pair {
        ($dir:literal, $stem:literal) => {
            (
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/",
                    $dir,
                    "/",
                    $stem,
                    "-key.pem"
                ))[..],
                &include_bytes!(concat!(
                    "../../../../../tests/fixtures/xmldsig/keys/",
                    $dir,
                    "/",
                    $stem,
                    "-pubkey.pem"
                ))[..],
            )
        };
    }
    for ((private, public), name, size) in [
        (pair!("eddsa", "eddsa-ed25519"), "eddsa", 256),
        (pair!("eddsa", "eddsa-ed448"), "eddsa", 456),
        (pair!("ml-dsa", "ml-dsa-44"), "ml-dsa", 10_496),
        (pair!("ml-dsa", "ml-dsa-65"), "ml-dsa", 15_616),
        (pair!("ml-dsa", "ml-dsa-87"), "ml-dsa", 20_736),
        (pair!("slh-dsa", "slh-dsa-sha2-128f"), "slh-dsa", 256),
        (pair!("slh-dsa", "slh-dsa-sha2-192s"), "slh-dsa", 384),
        (pair!("slh-dsa", "slh-dsa-sha2-256f"), "slh-dsa", 512),
    ] {
        for (bytes, key_type) in [(private, TYPE_PUBLIC | TYPE_PRIVATE), (public, TYPE_PUBLIC)] {
            // SAFETY: the fixture's bytes; the key is released here.
            unsafe {
                let key = super::key_load_memory(
                    bytes.as_ptr(),
                    bytes.len(),
                    FORMAT_PEM,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
                .cast::<crate::ffi::keys::XmlSecKey>();
                assert!(!key.is_null(), "{name} {size}: the key loads");
                let value = xmlSecKeyGetValue(key);
                assert_eq!(klass_text((*(*value).id).name), name);
                assert_eq!(xmlSecKeyDataGetSize(value), size, "{name}");
                assert_eq!(xmlSecKeyDataGetType(value), key_type, "{name} {size}");
                xmlSecKeyDestroy(key);
            }
        }
    }
}

#[test]
fn a_signing_key_certificate_is_the_key_certificate_of_its_key() {
    // A certificate of an EdDSA or ML-DSA key loads as the key data of its
    // family; added to the private key of the same file set, it becomes that
    // key's certificate, while a certificate of another key is only added.
    use crate::ffi::keys::{xmlSecKeyDestroy, xmlSecKeyGetData, xmlSecKeyGetValue};
    use crate::ffi::transforms::klass_text;
    use crate::ffi::x509::FORMAT_CERT_PEM;
    use crate::ffi::x509::data::{state_of, x509_data};
    use crate::ffi::x509::load::key_cert_load_memory;
    let load = |bytes: &[u8], format| {
        // SAFETY: the fixture's bytes.
        let key = unsafe {
            super::key_load_memory(
                bytes.as_ptr(),
                bytes.len(),
                format,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert!(!key.is_null(), "the key loads");
        key.cast::<crate::ffi::keys::XmlSecKey>()
    };
    let ed25519_cert =
        include_bytes!("../../../../../tests/fixtures/xmldsig/keys/eddsa/eddsa-ed25519-cert.pem");
    let ml_dsa_cert =
        include_bytes!("../../../../../tests/fixtures/xmldsig/keys/ml-dsa/ml-dsa-44-cert.pem");
    for (cert, name) in [(&ed25519_cert[..], "eddsa"), (&ml_dsa_cert[..], "ml-dsa")] {
        let key = load(cert, FORMAT_CERT_PEM);
        // SAFETY: the key loaded above, released here.
        unsafe {
            assert_eq!(klass_text((*(*xmlSecKeyGetValue(key)).id).name), name);
            xmlSecKeyDestroy(key);
        }
    }
    let private = load(
        include_bytes!("../../../../../tests/fixtures/xmldsig/keys/eddsa/eddsa-ed25519-key.pem"),
        FORMAT_PEM,
    );
    // SAFETY: the key loaded above, released here.
    unsafe {
        let add = |cert: &[u8]| {
            assert_eq!(
                key_cert_load_memory(private.cast(), cert.as_ptr(), cert.len(), FORMAT_PEM),
                0
            );
            let state = state_of(xmlSecKeyGetData(private, x509_data())).expect("X.509 data");
            (state.certs.len(), state.key_cert)
        };
        assert_eq!(add(ml_dsa_cert), (1, None), "another key's certificate");
        // The key's certificate leads the key's certificates.
        assert_eq!(add(ed25519_cert), (2, Some(0)), "the key's own certificate");
        xmlSecKeyDestroy(private);
    }
}

/// The element children of `node` as `{namespace}name`, in order.
fn child_names(node: *mut crate::ffi::tree::XmlNode) -> Vec<String> {
    use crate::ffi::tree::nodes;
    let mut names = Vec::new();
    let mut child = nodes::first_child(node);
    while !child.is_null() {
        if nodes::is_element(child) {
            names.push(format!(
                "{{{}}}{}",
                nodes::namespace(child).unwrap_or_default(),
                nodes::name(child).unwrap_or_default()
            ));
        }
        child = nodes::next(child);
    }
    names
}

#[test]
fn rsa_and_dsa_keys_write_and_read_back_their_private_components() {
    // A private-key request writes libxmlsec1's PrivateExponent after an RSA
    // key's Exponent and X between a DSA key's G and Y; a KeyInfo read
    // outside any operation, as a key file's, reads the private key back,
    // the same component and public key. A public-key request writes the
    // public components only, and a read inside an operation (a verified
    // document's KeyInfo) refuses the private component instead of taking a
    // private key from the document.
    use crate::ffi::asymkeys;
    use crate::ffi::keys::{TYPE_PRIVATE, TYPE_PUBLIC};
    use crate::ffi::transforms::{OPERATION_NONE, OPERATION_SIGN, OPERATION_VERIFY};
    use xml_sec::key_manager::{KeyValueOwner, key_value_private_component};
    const RSA_PRIVATE: &[u8] =
        include_bytes!("../../../../../tests/fixtures/keys/rsa/rsa-2048-key.pem");
    const DSA_PRIVATE: &[u8] = include_bytes!(
        "../../../../../tests/fixtures/keys/dsa/dsa-2048-key-traditional-encrypted.pem"
    );
    const DSIG: &str = "{http://www.w3.org/2000/09/xmldsig#}";
    const XMLSEC: &str = "{http://www.aleksey.com/xmlsec/2002}";
    let key_file_private_component = |pkcs8: &[u8], resources: &ResourcePolicy| {
        key_value_private_component(pkcs8, resources, KeyValueOwner::KeyFile)
    };
    let cases = [
        (
            RSA_PRIVATE,
            None,
            asymkeys::rsa(),
            "RSAKeyValue",
            vec!["Modulus", "Exponent", "PrivateExponent"],
        ),
        (
            DSA_PRIVATE,
            Some(c"legacy-dsa-password"),
            asymkeys::dsa(),
            "DSAKeyValue",
            vec!["P", "Q", "G", "X", "Y"],
        ),
    ];
    for (pem, secret, klass, element, private_children) in cases {
        let loaded = asymmetric(
            material(
                pem,
                FORMAT_PEM,
                &password(secret),
                &ResourcePolicy::default(),
            )
            .expect("a private key reads")
            .expect("a format it reads"),
        );
        let resources = ResourcePolicy::default();
        let component =
            key_file_private_component(loaded.private.as_ref().expect("private"), &resources)
                .expect("a PKCS#8 key")
                .expect("RSA and DSA have a private component");
        let expected = |public: bool| {
            private_children
                .iter()
                .filter(|name| !public || !matches!(**name, "PrivateExponent" | "X"))
                .map(|name| {
                    let ns = if matches!(*name, "PrivateExponent" | "X") {
                        XMLSEC
                    } else {
                        DSIG
                    };
                    format!("{ns}{name}")
                })
                .collect::<Vec<_>>()
        };
        let public = write_key_value(klass, &loaded, element, TYPE_PUBLIC, OPERATION_NONE);
        assert_eq!(public.0, expected(true), "{element} public write");
        let private = write_key_value(klass, &loaded, element, TYPE_PRIVATE, OPERATION_NONE);
        assert_eq!(private.0, expected(false), "{element} private write");
        // A signature's KeyInfo stays public whatever its write context asks.
        let signed = write_key_value(
            klass,
            &loaded,
            element,
            TYPE_PUBLIC | TYPE_PRIVATE,
            OPERATION_SIGN,
        );
        assert_eq!(
            signed.0,
            expected(true),
            "{element} write inside a signature"
        );

        let (result, read) = read_key_value(klass, &private.1, OPERATION_NONE);
        assert_eq!(result, 0, "{element} read from a key file");
        let read = read.expect("the key file's key");
        assert_eq!(read.value, loaded.value, "{element} public key");
        let read_component = key_file_private_component(
            read.private.as_ref().expect("the key file's private key"),
            &resources,
        )
        .expect("a PKCS#8 key")
        .expect("a private component");
        assert_eq!(
            read_component.as_bytes(),
            component.as_bytes(),
            "{element} private component"
        );

        let (result, read) = read_key_value(klass, &private.1, OPERATION_VERIFY);
        assert_eq!(result, -1, "{element} read inside an operation");
        assert!(read.is_none(), "{element} took no key from the document");
    }
}

/// A document whose root element is `xml`, which the caller frees.
fn parse_tree(xml: &str) -> *mut crate::ffi::tree::XmlDoc {
    // SAFETY: the bytes outlive the call; the caller frees the document.
    unsafe {
        xml_sec_libxml2::ffi::tree::xsReadMemory(
            xml.as_ptr().cast(),
            i32::try_from(xml.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
        .cast()
    }
}

/// Writes `material` with klass `klass` into an empty `element` under the
/// request `key_type` in a context of `operation`: the children written, as
/// [`child_names`] gives them, and the written element.
fn write_key_value(
    klass: *const crate::ffi::keysdata::XmlSecKeyDataKlass,
    material: &Material,
    element: &str,
    key_type: std::ffi::c_uint,
    operation: std::ffi::c_int,
) -> (Vec<String>, String) {
    use crate::ffi::keyinfo::{MODE_WRITE, xmlSecKeyInfoCtxCreate, xmlSecKeyInfoCtxDestroy};
    use crate::ffi::keys::{xmlSecKeyCreate, xmlSecKeyDestroy, xmlSecKeySetValue};
    use crate::ffi::keysdata::xmlSecKeyDataXmlWrite;
    use crate::ffi::tree::nodes;
    use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc};
    let doc = parse_tree(&format!(
        "<{element} xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/>"
    ));
    // SAFETY: objects created and destroyed here.
    unsafe {
        let key = xmlSecKeyCreate();
        assert_eq!(
            xmlSecKeySetValue(key, crate::ffi::asymkeys::adopt(material.clone())),
            0
        );
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_WRITE;
        (*ctx).operation = operation;
        (*ctx).key_req.key_type = key_type;
        let node = xsDocGetRootElement(doc.cast());
        assert_eq!(
            xmlSecKeyDataXmlWrite(klass, key.cast(), node.cast(), ctx.cast()),
            0,
            "{element} write of key type {key_type}"
        );
        let written = (
            child_names(node),
            nodes::dump(node).expect("the written element"),
        );
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc.cast());
        written
    }
}

/// Reads the key value element `xml` with klass `klass` in a context of
/// `operation`: the read's result and the key it set.
fn read_key_value(
    klass: *const crate::ffi::keysdata::XmlSecKeyDataKlass,
    xml: &str,
    operation: std::ffi::c_int,
) -> (std::ffi::c_int, Option<Material>) {
    use crate::ffi::keyinfo::{MODE_READ, xmlSecKeyInfoCtxCreate, xmlSecKeyInfoCtxDestroy};
    use crate::ffi::keys::{xmlSecKeyCreate, xmlSecKeyDestroy, xmlSecKeyGetValue};
    use crate::ffi::keysdata::xmlSecKeyDataXmlRead;
    use xml_sec_libxml2::ffi::tree::{xsDocGetRootElement, xsFreeDoc};
    let doc = parse_tree(xml);
    // SAFETY: objects created and destroyed here.
    unsafe {
        let key = xmlSecKeyCreate();
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        (*ctx).mode = MODE_READ;
        (*ctx).operation = operation;
        let result = xmlSecKeyDataXmlRead(
            klass,
            key.cast(),
            xsDocGetRootElement(doc.cast()).cast(),
            ctx.cast(),
        );
        let read = crate::ffi::asymkeys::material_of(xmlSecKeyGetValue(key)).cloned();
        xmlSecKeyInfoCtxDestroy(ctx);
        xmlSecKeyDestroy(key);
        xsFreeDoc(doc.cast());
        (result, read)
    }
}
