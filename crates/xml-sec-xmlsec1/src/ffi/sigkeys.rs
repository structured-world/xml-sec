//! The built-in provider's `EdDSA`, ML-DSA and SLH-DSA key-data klasses
//! (RFC 8410, RFC 9881 and RFC 9909 keys), members of the built-in crypto
//! table.
//!
//! As libxmlsec1's, the klasses have no `KeyValue` element: their keys come
//! from key files and certificates, read by the core's key importer, and
//! serve signatures only. An object holds the public key as its
//! `SubjectPublicKeyInfo`, the pure method its algorithm identifier names
//! and, for a private key, the PKCS#8 the importer normalized it to.

use std::ffi::{c_int, c_uint, c_void};

use xml_sec::xmldsig::{PqAlgorithm, SignatureAlgorithm};
use zeroize::Zeroizing;

use super::errors::{self, here};
use super::keys::{TYPE_PRIVATE, TYPE_PUBLIC, TYPE_UNKNOWN};
use super::keysdata::{
    USAGE_READ_FROM_FILE, USAGE_RETRIEVAL_METHOD_NODE_XML, XmlSecKeyData, XmlSecKeyDataKlass,
    data_valid, xmlSecKeyDataCreate, xmlSecKeyDataGetSize,
};
use super::strings::{xmlSecNameEdDSAKeyValue, xmlSecNameMLDSAKeyValue, xmlSecNameSLHDSAKeyValue};
use super::transforms::klass_text;
use super::{contain, write_stream};

/// A key whose algorithm identifier names the scheme it signs with: its
/// pure method, public key and, when held, private key.
#[derive(Clone)]
pub(crate) struct SigningKey {
    /// The pure method the key's algorithm identifier names: Ed25519, Ed448
    /// or an ML-DSA or SLH-DSA parameter set.
    pub(crate) method: SignatureAlgorithm,
    /// The DER `SubjectPublicKeyInfo` of the public key.
    pub(crate) spki: Vec<u8>,
    /// The PKCS#8 DER of the private key, when the key holds one.
    pub(crate) private: Option<Zeroizing<Vec<u8>>>,
}

impl SigningKey {
    /// The klass of key data holding this key.
    fn klass(&self) -> *const XmlSecKeyDataKlass {
        match self.method {
            SignatureAlgorithm::PostQuantum(
                PqAlgorithm::MlDsa44 | PqAlgorithm::MlDsa65 | PqAlgorithm::MlDsa87,
            ) => &raw const MLDSA,
            SignatureAlgorithm::PostQuantum(_) => &raw const SLHDSA,
            _ => &raw const EDDSA,
        }
    }

    /// The width of the public key in bits, as OpenSSL's `EVP_PKEY_get_bits`
    /// reports it for these keys: eight per public key byte (RFC 8032
    /// section 5.1.5 and 5.2.5 for the Edwards keys).
    fn bits(&self) -> usize {
        let bytes = match self.method {
            SignatureAlgorithm::Ed448 | SignatureAlgorithm::Ed448Ph => 57,
            SignatureAlgorithm::PostQuantum(parameter) => parameter.public_key_len(),
            _ => 32,
        };
        8 * bytes
    }
}

/// A key-data object of these klasses: the key data and its key, null
/// until one is set.
#[repr(C)]
struct SigningData {
    data: XmlSecKeyData,
    key: *mut SigningKey,
}

/// The klass of `name`; every family shares the methods, as libxmlsec1's
/// EVP klasses do.
const fn klass(name: *const u8) -> XmlSecKeyDataKlass {
    XmlSecKeyDataKlass {
        klass_size: size_of::<XmlSecKeyDataKlass>(),
        obj_size: size_of::<SigningData>(),
        name,
        usage: USAGE_READ_FROM_FILE | USAGE_RETRIEVAL_METHOD_NODE_XML,
        // libxmlsec1 names no href for these klasses.
        href: std::ptr::null(),
        data_node_name: std::ptr::null(),
        data_node_ns: std::ptr::null(),
        initialize: Some(initialize),
        duplicate: Some(duplicate),
        finalize: Some(finalize),
        // Key generation is not a capability of the built-in table.
        generate: None,
        get_type: Some(get_type),
        get_size: Some(get_size),
        deprecated0: std::ptr::null_mut(),
        xml_read: None,
        xml_write: None,
        bin_read: None,
        bin_write: None,
        debug_dump: Some(debug_dump),
        debug_xml_dump: Some(debug_xml_dump),
        reserved0: std::ptr::null_mut(),
        reserved1: std::ptr::null_mut(),
    }
}

static EDDSA: XmlSecKeyDataKlass = klass(xmlSecNameEdDSAKeyValue.as_ptr());
static MLDSA: XmlSecKeyDataKlass = klass(xmlSecNameMLDSAKeyValue.as_ptr());
static SLHDSA: XmlSecKeyDataKlass = klass(xmlSecNameSLHDSAKeyValue.as_ptr());

/// The built-in table's `EdDSA` klass.
pub(crate) extern "C" fn eddsa() -> *const XmlSecKeyDataKlass {
    &raw const EDDSA
}

/// The built-in table's ML-DSA klass.
pub(crate) extern "C" fn mldsa() -> *const XmlSecKeyDataKlass {
    &raw const MLDSA
}

/// The built-in table's SLH-DSA klass.
pub(crate) extern "C" fn slhdsa() -> *const XmlSecKeyDataKlass {
    &raw const SLHDSA
}

/// Whether `data` is valid key data of one of these klasses.
///
/// # Safety
/// `data` is null or a key-data object.
unsafe fn ours(data: *const XmlSecKeyData) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        data_valid(data.cast_mut()) && {
            let id = (*data).id;
            std::ptr::eq(id, &raw const EDDSA)
                || std::ptr::eq(id, &raw const MLDSA)
                || std::ptr::eq(id, &raw const SLHDSA)
        }
    }
}

/// The object of valid key data of these klasses.
///
/// # Safety
/// `data` is null or a key-data object.
unsafe fn object<'a>(data: *mut XmlSecKeyData) -> Option<&'a mut SigningData> {
    // SAFETY: by the caller's contract; a valid object of these klasses has
    // their layout.
    unsafe { ours(data).then(|| &mut *data.cast::<SigningData>()) }
}

/// The object of valid key data of these klasses, for reading only.
///
/// # Safety
/// As for [`object`]; no exclusive reference to the object is live while
/// the shared one is.
unsafe fn object_ref<'a>(data: *const XmlSecKeyData) -> Option<&'a SigningData> {
    // SAFETY: by the caller's contract; a valid object of these klasses has
    // their layout, and only the initialize, duplicate and finalize paths
    // take it exclusively, never while a query reads it.
    unsafe { ours(data).then(|| &*data.cast::<SigningData>()) }
}

/// The key `data` holds, if it is key data of these klasses holding one.
///
/// # Safety
/// As for [`object_ref`].
pub(crate) unsafe fn key_of<'a>(data: *mut XmlSecKeyData) -> Option<&'a SigningKey> {
    // SAFETY: by the caller's contract; a non-null key is the object's.
    unsafe { object_ref(data).and_then(|object| object.key.as_ref()) }
}

/// New key data of the key's family holding `key`; null when it cannot be
/// created.
pub(crate) fn adopt(key: SigningKey) -> *mut XmlSecKeyData {
    // SAFETY: a klass of this module.
    unsafe {
        let data = xmlSecKeyDataCreate(key.klass());
        if let Some(object) = object(data) {
            replace(object, key);
        }
        data
    }
}

/// Makes `key` the key of `object`, releasing the previous one.
fn replace(object: &mut SigningData, key: SigningKey) {
    release(object);
    object.key = Box::into_raw(Box::new(key));
}

/// Releases the key of `object`; a private key is zeroized.
fn release(object: &mut SigningData) {
    if !object.key.is_null() {
        // SAFETY: a non-null key was boxed by `replace` and is owned here.
        drop(unsafe { Box::from_raw(object.key) });
        object.key = std::ptr::null_mut();
    }
}

unsafe extern "C" fn initialize(data: *mut XmlSecKeyData) -> c_int {
    contain(-1, || {
        // SAFETY: the registry passes key data of these klasses.
        let Some(object) = (unsafe { object(data) }) else {
            errors::assertion(
                here!("xmlSecKeyDataInitialize"),
                c"xmlSecKeyDataIsValid(data)",
            );
            return -1;
        };
        object.key = std::ptr::null_mut();
        0
    })
}

unsafe extern "C" fn duplicate(dst: *mut XmlSecKeyData, src: *mut XmlSecKeyData) -> c_int {
    contain(-1, || {
        // SAFETY: the registry passes key data of one klass.
        let (Some(target), Some(source)) = (unsafe { object(dst) }, unsafe { object(src) }) else {
            errors::assertion(
                here!("xmlSecKeyDataDuplicate"),
                c"xmlSecKeyDataIsValid(dst) && xmlSecKeyDataIsValid(src)",
            );
            return -1;
        };
        // SAFETY: a non-null key is the source's own.
        if let Some(key) = unsafe { source.key.as_ref() } {
            replace(target, key.clone());
        }
        0
    })
}

unsafe extern "C" fn finalize(data: *mut XmlSecKeyData) {
    contain((), || {
        // SAFETY: the registry passes key data of these klasses.
        if let Some(object) = unsafe { object(data) } {
            release(object);
        }
    });
}

/// `getType`: a public key, with its private key when the object holds one.
unsafe extern "C" fn get_type(data: *mut XmlSecKeyData) -> c_uint {
    contain(TYPE_UNKNOWN, || {
        // SAFETY: the registry passes key data of these klasses.
        match unsafe { key_of(data) } {
            Some(SigningKey {
                private: Some(_), ..
            }) => TYPE_PUBLIC | TYPE_PRIVATE,
            Some(_) => TYPE_PUBLIC,
            None => TYPE_UNKNOWN,
        }
    })
}

/// `getSize`: the public key width in bits.
unsafe extern "C" fn get_size(data: *mut XmlSecKeyData) -> usize {
    contain(0, || {
        // SAFETY: the registry passes key data of these klasses.
        unsafe { key_of(data) }.map_or(0, SigningKey::bits)
    })
}

/// `debugDump`: the klass name and key size; the key itself is not printed.
unsafe extern "C" fn debug_dump(data: *mut XmlSecKeyData, output: *mut c_void) {
    contain((), || {
        // SAFETY: the dispatcher passes valid key data and a C stream.
        unsafe {
            let name = klass_text((*(*data).id).name);
            let size = xmlSecKeyDataGetSize(data);
            write_stream(output, &format!("=== {name} key: size = {size}\n"));
        }
    });
}

/// `debugXmlDump`: the klass name and key size as an XML element.
unsafe extern "C" fn debug_xml_dump(data: *mut XmlSecKeyData, output: *mut c_void) {
    contain((), || {
        // SAFETY: the dispatcher passes valid key data and a C stream.
        unsafe {
            let name = klass_text((*(*data).id).name);
            let size = xmlSecKeyDataGetSize(data);
            write_stream(output, &format!("<{name} size=\"{size}\"/>\n"));
        }
    });
}
