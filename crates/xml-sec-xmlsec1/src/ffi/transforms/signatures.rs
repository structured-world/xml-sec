//! The built-in provider's RSA, RSA-PSS, ECDSA, DSA, `EdDSA`, ML-DSA and
//! SLH-DSA signature transform klasses.
//!
//! A transform collects its binary input, the signed bytes. Verifying, it
//! checks a signature value over them with the key's public key through the
//! core's policy-checked signature verification; signing, it signs them with
//! the key's private key through the core's policy-checked signing key and
//! outputs the value. Both run under the library policy, with the key of the
//! klass the method requires. The `EdDSA`, ML-DSA and SLH-DSA klasses read
//! their `SignatureMethod` element as the core reads it, for the
//! `SignatureContext` the method signs and verifies with.

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::sync::Arc;

use xml_sec::key_manager::{KeyInventory, KeyUsages};
use xml_sec::policy::{PolicyViolation, RsaPkcs1DigestInfo, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::sign::sign_signature_value;
use xml_sec::xmldsig::verify::verify_signature_value;
use xml_sec::xmldsig::{
    ParseError, PqAlgorithm, SignatureAlgorithm, SignatureContext, SigningKey, VerificationKey,
    parse_signature_method,
};
use zeroize::Zeroizing;

use super::super::app::public_spki;
use super::super::asymkeys::{self, material_of};
use super::super::buffer::{
    xmlSecBufferAppend, xmlSecBufferGetData, xmlSecBufferGetSize, xmlSecBufferRemoveHead,
};
use super::super::errors::{self, Here, here};
use super::super::keys::{
    TYPE_PRIVATE, TYPE_PUBLIC, XmlSecKey, xmlSecKeyGetSize, xmlSecKeyGetValue,
};
use super::super::keysdata::{XmlSecKeyData, XmlSecKeyDataKlass, check_id};
use super::super::policy::{OperationPolicy, Side, with_document_policy};
use super::super::sigkeys;
use super::super::strings;
use super::super::tree::{XmlNode, nodes};
use super::super::xmldsig::TRANSFORMCTX_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
use super::super::xmltree::{has_name, next_element};
use super::super::{contain, policy};
use super::builtin::klass;
use super::ctx::{operation_side, read_scope, run_policy};
use super::{
    OPERATION_SIGN, OPERATION_VERIFY, STATUS_FAIL, STATUS_FINISHED, STATUS_NONE, STATUS_OK,
    STATUS_WORKING, USAGE_SIGNATURE_METHOD, WithContext, XmlSecKeyReq, XmlSecTransform,
    XmlSecTransformCtx, XmlSecTransformKlass, valid, xmlSecTransformDefaultPopBin,
    xmlSecTransformDefaultPushBin,
};

/// `xmlSecKeyUsageSign`.
const KEY_USAGE_SIGN: c_uint = 0x0000_0001;
/// `xmlSecKeyUsageVerify`.
const KEY_USAGE_VERIFY: c_uint = 0x0000_0002;

/// The key family a method requires.
#[derive(Clone, Copy)]
enum Family {
    Rsa,
    Dsa,
    Ec,
    EdDsa,
    MlDsa,
    SlhDsa,
}

impl Family {
    fn klass(self) -> *const XmlSecKeyDataKlass {
        match self {
            Self::Rsa => asymkeys::rsa(),
            Self::Dsa => asymkeys::dsa(),
            Self::Ec => asymkeys::ec(),
            Self::EdDsa => sigkeys::eddsa(),
            Self::MlDsa => sigkeys::mldsa(),
            Self::SlhDsa => sigkeys::slhdsa(),
        }
    }

    /// Whether the family's methods read their `SignatureMethod` element:
    /// the families whose keys name their scheme, whose methods may take a
    /// `SignatureContext` (RFC 8032 section 5, FIPS 204 section 5.2,
    /// FIPS 205 section 10.2).
    const fn reads_method(self) -> bool {
        matches!(self, Self::EdDsa | Self::MlDsa | Self::SlhDsa)
    }
}

/// The PKCS#8 DER of the private key the asymmetric or signing key data
/// `value` holds, if any.
///
/// # Safety
/// `value` is null or a key-data object that outlives the result.
pub(crate) unsafe fn private_pkcs8<'a>(
    value: *mut XmlSecKeyData,
) -> Option<&'a Zeroizing<Vec<u8>>> {
    // SAFETY: by the caller's contract.
    unsafe {
        match material_of(value) {
            Some(material) => material.private.as_ref(),
            None => sigkeys::key_of(value).and_then(|key| key.private.as_ref()),
        }
    }
}

/// How `readNode` read the `SignatureContext` of a signature transform.
enum ContextRead {
    /// No element was read: the method takes the empty context.
    Unread,
    /// Read under the policy of `side` in `revision`, which this holds, so a
    /// run under another revision is told apart and reads it again.
    Under {
        side: Side,
        revision: policy::Pinned,
    },
    /// Read before the operation was known and refused only by the limits of
    /// the side guessed for it: the run reads it under its own side.
    Deferred,
}

/// The state of a signature transform.
struct Signature {
    /// The verifying key, from `setKey`.
    key: Option<VerificationKey>,
    /// The PKCS#8 DER of the signing key, from `setKey` when signing.
    private: Option<Zeroizing<Vec<u8>>>,
    /// The `SignatureContext` the method signs and verifies with: the one
    /// `readNode` read, empty for a method that reads no element.
    context: SignatureContext,
    /// How `readNode` read `context`.
    context_read: ContextRead,
    /// The signing key admitted under the run's policy before its first
    /// chunk, which signs the collected bytes.
    signer: Option<Box<dyn SigningKey + Send + Sync>>,
    /// The signed bytes collected so far.
    data: Vec<u8>,
    /// The library policy the run started under: taken at the first
    /// `execute` and kept, so a republish mid-run never splits the bound on
    /// the collected bytes from the rules the value is signed or verified by.
    policy: Option<RunPolicy>,
}

/// The policy snapshot of one signing or verifying run.
enum RunPolicy {
    Signing(Arc<SigningPolicy>),
    Verification(Arc<VerificationPolicy>),
}

impl RunPolicy {
    /// The snapshot of `pinned` for `operation`, once it is in force and
    /// admits `algorithm`: a refused run takes no input at all. The transform
    /// context's `flags` select what a request may: a verifying run takes
    /// `XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS`, as
    /// libxmlsec1's signature klasses read it from the context they run in.
    fn admit(
        pinned: policy::Pinned,
        operation: c_int,
        algorithm: SignatureAlgorithm,
        flags: c_uint,
    ) -> Result<Self, PolicyViolation> {
        if operation == OPERATION_SIGN {
            pinned.signing.validate()?;
            pinned.signing.check_signature_algorithm(algorithm)?;
            Ok(Self::Signing(pinned.signing))
        } else {
            let mut verification = pinned.verification;
            if flags & TRANSFORMCTX_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS != 0 {
                Arc::make_mut(&mut verification)
                    .select_rsa_pkcs1_digest_info(RsaPkcs1DigestInfo::AbsentParametersAccepted)?;
            }
            verification.validate()?;
            verification.check_signature_algorithm(algorithm)?;
            Ok(Self::Verification(verification))
        }
    }

    /// The snapshot as the side of the operation it governs.
    fn operation(&self) -> (OperationPolicy<'_>, Side) {
        match self {
            Self::Signing(policy) => (OperationPolicy::Sign(policy), Side::Sign),
            Self::Verification(policy) => (OperationPolicy::Verify(policy), Side::Verify),
        }
    }

    fn max_canonicalized_bytes(&self) -> usize {
        match self {
            Self::Signing(policy) => policy.resources.max_canonicalized_bytes,
            Self::Verification(policy) => policy.resources.max_canonicalized_bytes,
        }
    }
}

/// A signature klass of `name` and `href` for keys of `family`.
const fn signature_klass(
    name: &'static [u8],
    href: &'static [u8],
    family: Family,
) -> XmlSecTransformKlass {
    XmlSecTransformKlass {
        read_node: if family.reads_method() {
            Some(read_node)
        } else {
            None
        },
        initialize: Some(initialize),
        finalize: Some(finalize),
        set_key_req: Some(set_key_req),
        set_key: Some(set_key),
        verify: Some(verify),
        push_bin: Some(xmlSecTransformDefaultPushBin),
        pop_bin: Some(xmlSecTransformDefaultPopBin),
        execute: Some(execute),
        ..klass(
            size_of::<WithContext<Signature>>(),
            name.as_ptr(),
            href.as_ptr(),
            USAGE_SIGNATURE_METHOD,
        )
    }
}

macro_rules! signatures {
    ($($(#[$meta:meta])* $klass:ident, $getter:ident, $name:ident, $href:ident, $algorithm:ident $(($parameter:ident))?, $family:ident;)*) => {
        $(
            $(#[$meta])*
            static $klass: XmlSecTransformKlass =
                signature_klass(&strings::$name, &strings::$href, Family::$family);

            $(#[$meta])*
            #[doc = concat!("The built-in table's `", stringify!($klass), "` klass.")]
            pub(crate) extern "C" fn $getter() -> *const XmlSecTransformKlass {
                &raw const $klass
            }
        )*

        /// The method and key family of klass `id`, `None` for any other.
        fn method(id: *const XmlSecTransformKlass) -> Option<(SignatureAlgorithm, Family)> {
            $(
                $(#[$meta])*
                if std::ptr::eq(id, &raw const $klass) {
                    return Some((
                        SignatureAlgorithm::$algorithm $((PqAlgorithm::$parameter))?,
                        Family::$family,
                    ));
                }
            )*
            None
        }
    };
}

signatures! {
    #[cfg(feature = "legacy-algorithms")]
    RSA_MD5, rsa_md5, xmlSecNameRsaMd5, xmlSecHrefRsaMd5, RsaMd5, Rsa;
    #[cfg(feature = "legacy-algorithms")]
    RSA_RIPEMD160, rsa_ripemd160, xmlSecNameRsaRipemd160, xmlSecHrefRsaRipemd160, RsaRipemd160, Rsa;
    RSA_SHA1, rsa_sha1, xmlSecNameRsaSha1, xmlSecHrefRsaSha1, RsaSha1, Rsa;
    RSA_SHA224, rsa_sha224, xmlSecNameRsaSha224, xmlSecHrefRsaSha224, RsaSha224, Rsa;
    RSA_SHA256, rsa_sha256, xmlSecNameRsaSha256, xmlSecHrefRsaSha256, RsaSha256, Rsa;
    RSA_SHA384, rsa_sha384, xmlSecNameRsaSha384, xmlSecHrefRsaSha384, RsaSha384, Rsa;
    RSA_SHA512, rsa_sha512, xmlSecNameRsaSha512, xmlSecHrefRsaSha512, RsaSha512, Rsa;
    RSA_PSS_SHA1, rsa_pss_sha1, xmlSecNameRsaPssSha1, xmlSecHrefRsaPssSha1, RsaPssSha1, Rsa;
    RSA_PSS_SHA224, rsa_pss_sha224, xmlSecNameRsaPssSha224, xmlSecHrefRsaPssSha224, RsaPssSha224, Rsa;
    RSA_PSS_SHA256, rsa_pss_sha256, xmlSecNameRsaPssSha256, xmlSecHrefRsaPssSha256, RsaPssSha256, Rsa;
    RSA_PSS_SHA384, rsa_pss_sha384, xmlSecNameRsaPssSha384, xmlSecHrefRsaPssSha384, RsaPssSha384, Rsa;
    RSA_PSS_SHA512, rsa_pss_sha512, xmlSecNameRsaPssSha512, xmlSecHrefRsaPssSha512, RsaPssSha512, Rsa;
    RSA_PSS_SHA3_224, rsa_pss_sha3_224, xmlSecNameRsaPssSha3_224, xmlSecHrefRsaPssSha3_224, RsaPssSha3_224, Rsa;
    RSA_PSS_SHA3_256, rsa_pss_sha3_256, xmlSecNameRsaPssSha3_256, xmlSecHrefRsaPssSha3_256, RsaPssSha3_256, Rsa;
    RSA_PSS_SHA3_384, rsa_pss_sha3_384, xmlSecNameRsaPssSha3_384, xmlSecHrefRsaPssSha3_384, RsaPssSha3_384, Rsa;
    RSA_PSS_SHA3_512, rsa_pss_sha3_512, xmlSecNameRsaPssSha3_512, xmlSecHrefRsaPssSha3_512, RsaPssSha3_512, Rsa;
    DSA_SHA1, dsa_sha1, xmlSecNameDsaSha1, xmlSecHrefDsaSha1, DsaSha1, Dsa;
    DSA_SHA256, dsa_sha256, xmlSecNameDsaSha256, xmlSecHrefDsaSha256, DsaSha256, Dsa;
    #[cfg(feature = "legacy-algorithms")]
    ECDSA_RIPEMD160, ecdsa_ripemd160, xmlSecNameEcdsaRipemd160, xmlSecHrefEcdsaRipemd160, EcdsaRipemd160, Ec;
    ECDSA_SHA1, ecdsa_sha1, xmlSecNameEcdsaSha1, xmlSecHrefEcdsaSha1, EcdsaSha1, Ec;
    ECDSA_SHA224, ecdsa_sha224, xmlSecNameEcdsaSha224, xmlSecHrefEcdsaSha224, EcdsaSha224, Ec;
    ECDSA_SHA256, ecdsa_sha256, xmlSecNameEcdsaSha256, xmlSecHrefEcdsaSha256, EcdsaSha256, Ec;
    ECDSA_SHA384, ecdsa_sha384, xmlSecNameEcdsaSha384, xmlSecHrefEcdsaSha384, EcdsaSha384, Ec;
    ECDSA_SHA512, ecdsa_sha512, xmlSecNameEcdsaSha512, xmlSecHrefEcdsaSha512, EcdsaSha512, Ec;
    ECDSA_SHA3_224, ecdsa_sha3_224, xmlSecNameEcdsaSha3_224, xmlSecHrefEcdsaSha3_224, EcdsaSha3_224, Ec;
    ECDSA_SHA3_256, ecdsa_sha3_256, xmlSecNameEcdsaSha3_256, xmlSecHrefEcdsaSha3_256, EcdsaSha3_256, Ec;
    ECDSA_SHA3_384, ecdsa_sha3_384, xmlSecNameEcdsaSha3_384, xmlSecHrefEcdsaSha3_384, EcdsaSha3_384, Ec;
    ECDSA_SHA3_512, ecdsa_sha3_512, xmlSecNameEcdsaSha3_512, xmlSecHrefEcdsaSha3_512, EcdsaSha3_512, Ec;
    EDDSA_ED25519, eddsa_ed25519, xmlSecNameEdDSAEd25519, xmlSecHrefEdDSAEd25519, Ed25519, EdDsa;
    EDDSA_ED25519CTX, eddsa_ed25519ctx, xmlSecNameEdDSAEd25519ctx, xmlSecHrefEdDSAEd25519ctx, Ed25519Ctx, EdDsa;
    EDDSA_ED25519PH, eddsa_ed25519ph, xmlSecNameEdDSAEd25519ph, xmlSecHrefEdDSAEd25519ph, Ed25519Ph, EdDsa;
    EDDSA_ED448, eddsa_ed448, xmlSecNameEdDSAEd448, xmlSecHrefEdDSAEd448, Ed448, EdDsa;
    EDDSA_ED448PH, eddsa_ed448ph, xmlSecNameEdDSAEd448ph, xmlSecHrefEdDSAEd448ph, Ed448Ph, EdDsa;
    MLDSA44, mldsa44, xmlSecNameMLDSA44, xmlSecHrefMLDSA44, PostQuantum(MlDsa44), MlDsa;
    MLDSA65, mldsa65, xmlSecNameMLDSA65, xmlSecHrefMLDSA65, PostQuantum(MlDsa65), MlDsa;
    MLDSA87, mldsa87, xmlSecNameMLDSA87, xmlSecHrefMLDSA87, PostQuantum(MlDsa87), MlDsa;
    SLHDSA_SHA2_128F, slhdsa_sha2_128f, xmlSecNameSLHDSA_SHA2_128f, xmlSecHrefSLHDSA_SHA2_128f, PostQuantum(SlhDsaSha2_128f), SlhDsa;
    SLHDSA_SHA2_128S, slhdsa_sha2_128s, xmlSecNameSLHDSA_SHA2_128s, xmlSecHrefSLHDSA_SHA2_128s, PostQuantum(SlhDsaSha2_128s), SlhDsa;
    SLHDSA_SHA2_192F, slhdsa_sha2_192f, xmlSecNameSLHDSA_SHA2_192f, xmlSecHrefSLHDSA_SHA2_192f, PostQuantum(SlhDsaSha2_192f), SlhDsa;
    SLHDSA_SHA2_192S, slhdsa_sha2_192s, xmlSecNameSLHDSA_SHA2_192s, xmlSecHrefSLHDSA_SHA2_192s, PostQuantum(SlhDsaSha2_192s), SlhDsa;
    SLHDSA_SHA2_256F, slhdsa_sha2_256f, xmlSecNameSLHDSA_SHA2_256f, xmlSecHrefSLHDSA_SHA2_256f, PostQuantum(SlhDsaSha2_256f), SlhDsa;
    SLHDSA_SHA2_256S, slhdsa_sha2_256s, xmlSecNameSLHDSA_SHA2_256s, xmlSecHrefSLHDSA_SHA2_256s, PostQuantum(SlhDsaSha2_256s), SlhDsa;
}

/// The signature object of a valid transform of these klasses, after
/// libxmlsec1's assertion at `here`.
///
/// # Safety
/// `transform` is null or a transform; a transform of these klasses was
/// initialized.
unsafe fn object<'a>(
    transform: *mut XmlSecTransform,
    here: Here,
) -> Option<(
    &'a mut XmlSecTransform,
    SignatureAlgorithm,
    Family,
    &'a mut Signature,
)> {
    // SAFETY: by the caller's contract; a valid object of these klasses has
    // the signature layout.
    unsafe {
        let found = valid(transform).and_then(|(object, klass)| {
            let found = method(object.id)?;
            (klass.obj_size >= size_of::<WithContext<Signature>>()).then_some(found)
        });
        let Some((algorithm, family)) = found else {
            errors::assertion(here, c"xmlSecOpenSSLEvpSignatureCheckId(transform)");
            return None;
        };
        let with = &mut *transform.cast::<WithContext<Signature>>();
        Some((&mut with.transform, algorithm, family, &mut with.context))
    }
}

/// The transform's name for a report.
fn name_of(transform: &XmlSecTransform) -> *const c_char {
    // SAFETY: a valid transform's klass outlives it.
    unsafe { (*transform.id).name.cast() }
}

/// Whether `transform` signs or verifies, after libxmlsec1's assertion.
fn signs_or_verifies(transform: &XmlSecTransform, here: Here) -> bool {
    let holds = transform.operation == OPERATION_SIGN || transform.operation == OPERATION_VERIFY;
    if !holds {
        errors::assertion(
            here,
            c"(transform->operation == xmlSecTransformOperationSign) || (transform->operation == xmlSecTransformOperationVerify)",
        );
    }
    holds
}

unsafe extern "C" fn initialize(transform: *mut XmlSecTransform) -> c_int {
    contain(-1, || {
        // SAFETY: the dispatcher passes a transform of these klasses, whose
        // zeroed tail is written here.
        unsafe {
            if valid(transform)
                .and_then(|(object, _)| method(object.id))
                .is_none()
            {
                errors::assertion(
                    here!("xmlSecOpenSSLEvpSignatureInitialize"),
                    c"xmlSecOpenSSLEvpSignatureCheckId(transform)",
                );
                return -1;
            }
            (&raw mut (*transform.cast::<WithContext<Signature>>()).context).write(Signature {
                key: None,
                private: None,
                context: SignatureContext::default(),
                context_read: ContextRead::Unread,
                signer: None,
                data: Vec::new(),
                policy: None,
            });
        }
        0
    })
}

unsafe extern "C" fn finalize(transform: *mut XmlSecTransform) {
    contain((), || {
        // SAFETY: an initialized transform of these klasses; its state is
        // dropped once.
        unsafe {
            if valid(transform)
                .and_then(|(object, _)| method(object.id))
                .is_some()
            {
                std::ptr::drop_in_place(
                    &raw mut (*transform.cast::<WithContext<Signature>>()).context,
                );
            }
        }
    });
}

/// The position of the element `node` among the element children of its
/// parent.
fn element_index(node: *mut XmlNode) -> usize {
    let mut index = 0;
    let mut sibling = next_element(nodes::first_child(nodes::parent(node)));
    while !sibling.is_null() && !std::ptr::eq(sibling, node) {
        index += 1;
        sibling = next_element(nodes::next(sibling));
    }
    index
}

/// The element the core reads the `SignatureMethod` element `node` within
/// and the path of element positions from it down to `node`: its
/// `ds:Signature` when the method sits in that signature's `SignedInfo` and
/// the signature has a `ds:Object`, where a context may also be
/// (draft-eastlake-rfc9231bis-xmlsec-uris section 3.3.15); the method alone
/// otherwise, so a signature's other content is not copied.
///
/// # Safety
/// `node` is a live element.
unsafe fn method_scope(node: *mut XmlNode) -> (*mut XmlNode, Option<[usize; 2]>) {
    let ds = strings::xmlSecDSigNs.as_ptr();
    let info = nodes::parent(node);
    let signature = nodes::parent(info);
    // SAFETY: by the caller's contract, its ancestors are live.
    unsafe {
        if !nodes::is_element(info)
            || !nodes::is_element(signature)
            || !has_name(info, strings::xmlSecNodeSignedInfo.as_ptr(), ds)
            || !has_name(signature, strings::xmlSecNodeSignature.as_ptr(), ds)
        {
            return (node, None);
        }
        let mut child = next_element(nodes::first_child(signature));
        while !child.is_null() {
            if has_name(child, strings::xmlSecNodeObject.as_ptr(), ds) {
                return (signature, Some([element_index(info), element_index(node)]));
            }
            child = next_element(nodes::next(child));
        }
    }
    (node, None)
}

/// The `SignatureContext` of the `SignatureMethod` element `node`, as the
/// core reads it under `operation`'s policy: in the method or in a
/// `ds:Object` of its signature, at most one, nonempty only for a method
/// taking one; otherwise libxmlsec1's reason for the core's error, and its
/// message.
///
/// # Safety
/// `node` is a live element.
unsafe fn context_of(
    node: *mut XmlNode,
    operation: OperationPolicy<'_>,
) -> Result<SignatureContext, (c_int, String)> {
    // libxmlsec1 reports another child of the method as an unexpected node
    // and a second context as invalid content of its element.
    let reason = |error: &ParseError| match error {
        ParseError::UnexpectedElement { .. } => errors::R_UNEXPECTED_NODE,
        ParseError::DuplicateSignatureContext => errors::R_INVALID_NODE_CONTENT,
        _ => errors::R_INVALID_TRANSFORM,
    };
    // SAFETY: by the caller's contract.
    let (root, path) = unsafe { method_scope(node) };
    with_document_policy!(operation, |policy| {
        xml_sec_libxml2::document::subtree(root, policy)
            .map_err(|error| (errors::R_INVALID_TRANSFORM, error.to_string()))
            .and_then(|document| {
                document.with_view(|view| {
                    let mut method = view.document().root_element();
                    for index in path.into_iter().flatten() {
                        method = method
                            .children()
                            .filter(xml_sec::Node::is_element)
                            .nth(index)
                            .ok_or_else(|| {
                                (
                                    errors::R_INVALID_TRANSFORM,
                                    "the SignatureMethod element is not found".to_owned(),
                                )
                            })?;
                    }
                    parse_signature_method(method, operation.resources())
                        .map(|(_, _, context)| context)
                        .map_err(|error| (reason(&error), error.to_string()))
                })
            })
    })
}

/// `readNode`: the `SignatureContext` of the `SignatureMethod` element
/// `node`, read under the policy of the side the transform serves, or of the
/// chain's side while the operation is not yet known.
unsafe extern "C" fn read_node(
    transform: *mut XmlSecTransform,
    node: *mut XmlNode,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecOpenSSLEvpSignatureNodeRead");
        // SAFETY: the dispatcher passes a transform.
        let Some((object, _, _, signature)) = (unsafe { object(transform, here) }) else {
            return -1;
        };
        if node.is_null() || ctx.is_null() {
            errors::assertion(here, c"node != NULL");
            return -1;
        }
        // A verification the caller selected is as known as a signing: only
        // a transform with no operation yet guesses its side.
        let known = if object.operation == OPERATION_VERIFY {
            Some(Side::Verify)
        } else {
            operation_side(object.operation)
        };
        // SAFETY: a non-null, initialized context.
        let scope = unsafe {
            match known {
                Some(side) => run_policy(ctx, here).map(|pinned| (pinned, side)),
                None => read_scope(ctx, here),
            }
        };
        let Some((pinned, side)) = scope else {
            return -1;
        };
        // SAFETY: a live element, by the dispatcher's contract.
        match unsafe { context_of(node, pinned.of(side)) } {
            Ok(context) => {
                signature.context = context;
                signature.context_read = ContextRead::Under {
                    side,
                    revision: pinned,
                };
                0
            }
            // A method read before its operation is known may be refused by
            // the limits of the side guessed for it alone: when the other side
            // the method can serve reads it, the run reads it under its own.
            Err(_)
                if known.is_none()
                    && [Side::Sign, Side::Verify].into_iter().any(|other| {
                        // SAFETY: a live element, as above.
                        other != side && unsafe { context_of(node, pinned.of(other)) }.is_ok()
                    }) =>
            {
                signature.context_read = ContextRead::Deferred;
                0
            }
            Err((reason, message)) => {
                errors::report(here, name_of(object), std::ptr::null(), reason, &message);
                -1
            }
        }
    })
}

/// `setKeyReq`: a key of the method's family, private to sign and public to
/// verify.
unsafe extern "C" fn set_key_req(transform: *mut XmlSecTransform, req: *mut XmlSecKeyReq) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecOpenSSLEvpSignatureSetKeyReq");
        // SAFETY: the dispatcher passes a transform.
        let Some((object, _, family, _)) = (unsafe { object(transform, here) }) else {
            return -1;
        };
        if !signs_or_verifies(object, here) {
            return -1;
        }
        // SAFETY: null or the caller's key requirements.
        let Some(req) = (unsafe { req.as_mut() }) else {
            errors::assertion(here, c"keyReq != NULL");
            return -1;
        };
        req.key_id = family.klass();
        (req.key_type, req.key_usage) = if object.operation == OPERATION_SIGN {
            (TYPE_PRIVATE, KEY_USAGE_SIGN)
        } else {
            (TYPE_PUBLIC, KEY_USAGE_VERIFY)
        };
        0
    })
}

/// `setKey`: the public key of the key's value, of the method's family.
unsafe extern "C" fn set_key(transform: *mut XmlSecTransform, key: *mut c_void) -> c_int {
    let key = key.cast::<XmlSecKey>();
    contain(-1, || {
        let here = here!("xmlSecOpenSSLEvpSignatureSetKey");
        // SAFETY: the dispatcher passes a transform.
        let Some((object, algorithm, family, signature)) = (unsafe { object(transform, here) })
        else {
            return -1;
        };
        if !signs_or_verifies(object, here) {
            return -1;
        }
        if key.is_null() {
            errors::assertion(here, c"key != NULL");
            return -1;
        }
        let name = name_of(object);
        // SAFETY: a key whose value is null or key data.
        unsafe {
            let value = xmlSecKeyGetValue(key);
            if !check_id(value, family.klass()) {
                errors::assertion(here, c"xmlSecKeyCheckId(key, ctx->keyId)");
                return -1;
            }
            if xmlSecKeyGetSize(key) == 0 {
                errors::internal(here, name, c"xmlSecKeyGetSize");
                return -1;
            }
            let signing = object.operation == OPERATION_SIGN;
            let Some(spki) = public_spki(value) else {
                errors::internal(here, name, c"xmlSecKeyGetValue");
                return -1;
            };
            let private = private_pkcs8(value);
            if signing && private.is_none() {
                errors::report(
                    here,
                    name,
                    std::ptr::null(),
                    errors::R_INVALID_KEY_DATA,
                    "the key holds no private key",
                );
                return -1;
            }
            // A run that has started signs or verifies with the key it started
            // with, as libxmlsec1 binds the key to its signing or verification
            // context then; a transform runs once, so a later key is checked
            // and otherwise unused.
            if object.status != STATUS_NONE {
                return 0;
            }
            // The last key set is the transform's key: a private key from an
            // earlier one must not sign after a switch of operation.
            // A verifying run copies no private key.
            signature.private = private.filter(|_| signing).cloned();
            signature.key = Some(VerificationKey {
                algorithm,
                public_key_bytes: spki,
                certificate_der: None,
                name: None,
            });
        }
        0
    })
}

/// `verify`: the signature value of `size` bytes at `data` over the signed
/// bytes; a mismatch is a failed status, not an error.
unsafe extern "C" fn verify(
    transform: *mut XmlSecTransform,
    data: *const u8,
    size: usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecOpenSSLEvpSignatureVerify");
        // SAFETY: the dispatcher passes a transform.
        let Some((object, algorithm, _, signature)) = (unsafe { object(transform, here) }) else {
            return -1;
        };
        for (holds, expression) in [
            (
                object.operation == OPERATION_VERIFY,
                c"transform->operation == xmlSecTransformOperationVerify",
            ),
            (
                object.status == STATUS_FINISHED,
                c"transform->status == xmlSecTransformStatusFinished",
            ),
            (!data.is_null(), c"data != NULL"),
            (!ctx.is_null(), c"transformCtx != NULL"),
            // The signed bytes may be empty: the method digests them, and the
            // digest is never empty.
            (signature.key.is_some(), c"ctx->pKey != NULL"),
        ] {
            if !holds {
                errors::assertion(here, expression);
                return -1;
            }
        }
        let Some(key) = signature.key.as_ref() else {
            return -1;
        };
        let name = name_of(object);
        // A finished verifying run captured its snapshot in `execute`.
        let Some(RunPolicy::Verification(policy)) = signature.policy.as_ref() else {
            errors::assertion(here, c"ctx->policy != NULL");
            return -1;
        };
        // SAFETY: the caller's `size` bytes.
        let value = unsafe { std::slice::from_raw_parts(data, size) };
        match verify_signature_value(
            policy,
            xml_sec::provider::default_provider(),
            key,
            algorithm,
            &signature.context,
            &signature.data,
            value,
        ) {
            Ok(true) => object.status = STATUS_OK,
            Ok(false) => {
                errors::other(
                    here,
                    errors::R_DATA_NOT_MATCH,
                    name,
                    Some("Signature verification failed"),
                );
                object.status = STATUS_FAIL;
            }
            Err(error) => {
                errors::internal_with(here, name, c"verify_signature_value", &error.to_string());
                return -1;
            }
        }
        0
    })
}

/// Collects the input buffer of a working transform; on the `last` chunk
/// the transform is finished. Signing needs a private key, which no key of
/// these klasses holds yet.
fn collect(
    object: &mut XmlSecTransform,
    signature: &mut Signature,
    last: bool,
    here: Here,
) -> c_int {
    let name = name_of(object);
    let input = &raw mut object.in_buf;
    // SAFETY: the transform's own input buffer.
    unsafe {
        let size = xmlSecBufferGetSize(input);
        if size > 0 {
            // The collected bytes are signed data: the run's policy bounds
            // them before the buffer grows.
            let Some(maximum) = signature
                .policy
                .as_ref()
                .map(RunPolicy::max_canonicalized_bytes)
            else {
                errors::assertion(here, c"ctx->policy != NULL");
                return -1;
            };
            if signature
                .data
                .len()
                .checked_add(size)
                .is_none_or(|total| total > maximum)
            {
                errors::limit_exceeded(here, name, "canonicalized bytes", maximum);
                return -1;
            }
            signature
                .data
                .extend_from_slice(std::slice::from_raw_parts(xmlSecBufferGetData(input), size));
            if xmlSecBufferRemoveHead(input, size) < 0 {
                errors::internal_with(
                    here,
                    name,
                    c"xmlSecBufferRemoveHead",
                    &format!("size={size}"),
                );
                return -1;
            }
        }
    }
    if !last {
        return 0;
    }
    if object.operation == OPERATION_SIGN {
        let algorithm = method(object.id).map(|(algorithm, _)| algorithm);
        let (Some(algorithm), Some(signer)) = (algorithm, signature.signer.as_deref()) else {
            errors::assertion(here, c"ctx->pKey != NULL");
            return -1;
        };
        let Some(RunPolicy::Signing(policy)) = signature.policy.as_ref() else {
            errors::assertion(here, c"ctx->policy != NULL");
            return -1;
        };
        // The value document signing writes, ECDSA in the policy's encoding.
        let value = match sign_signature_value(
            policy,
            xml_sec::provider::default_provider(),
            signer,
            algorithm,
            &signature.context,
            &signature.data,
        ) {
            Ok(value) => value,
            Err(error) => {
                errors::internal_with(here, name, c"SigningKey::sign", &error.to_string());
                return -1;
            }
        };
        // SAFETY: the transform's own output buffer.
        let appended =
            unsafe { xmlSecBufferAppend(&raw mut object.out_buf, value.as_ptr(), value.len()) };
        if appended < 0 {
            errors::internal_with(
                here,
                name,
                c"xmlSecBufferAppend",
                &format!("size={}", value.len()),
            );
            return -1;
        }
    }
    object.status = STATUS_FINISHED;
    0
}

/// The signing key of the PKCS#8 key `private` for `algorithm`, admitted
/// under the run's signing `policy`: its family, strength and usage.
pub(crate) fn signing_key(
    policy: &SigningPolicy,
    algorithm: SignatureAlgorithm,
    private: &[u8],
) -> Result<Box<dyn SigningKey + Send + Sync>, String> {
    let mut inventory = KeyInventory::default();
    inventory
        .add_private_der(
            "key".to_owned(),
            private,
            None,
            KeyUsages::SIGN,
            &policy.resources,
        )
        .map_err(|error| error.to_string())?;
    inventory
        .signing_key("key", algorithm, policy)
        .map_err(|error| error.to_string())
}

/// `execute`: libxmlsec1's state machine over [`collect`]; the key must
/// have been set.
unsafe extern "C" fn execute(
    transform: *mut XmlSecTransform,
    last: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecOpenSSLEvpSignatureExecute");
        // SAFETY: the dispatcher passes a transform.
        let Some((object, algorithm, _, signature)) = (unsafe { object(transform, here) }) else {
            return -1;
        };
        if !signs_or_verifies(object, here) {
            return -1;
        }
        if ctx.is_null() {
            errors::assertion(here, c"transformCtx != NULL");
            return -1;
        }
        if signature.key.is_none() {
            errors::assertion(here, c"ctx->pKey != NULL");
            return -1;
        }
        if object.status == STATUS_NONE {
            // The run's policy revision, admitted before the first chunk.
            // SAFETY: a non-null context, initialized by the dispatcher's
            // contract.
            let Some(pinned) = (unsafe { run_policy(ctx, here) }) else {
                return -1;
            };
            // SAFETY: a non-null context, as above.
            let flags = unsafe { (*ctx).flags };
            match RunPolicy::admit(pinned.clone(), object.operation, algorithm, flags) {
                Ok(run) => signature.policy = Some(run),
                Err(violation) => {
                    errors::report(
                        here,
                        name_of(object),
                        std::ptr::null(),
                        errors::R_TRANSFORM_DISABLED,
                        &violation.to_string(),
                    );
                    return -1;
                }
            }
            // A context read before the operation was known, or under another
            // revision than the run's, is read again under the policy of the
            // side the run serves in the run's revision.
            if let Some(run) = signature.policy.as_ref() {
                let (operation, side) = run.operation();
                let reread = match &signature.context_read {
                    ContextRead::Unread => false,
                    ContextRead::Under {
                        side: read,
                        revision,
                    } => *read != side || !revision.of(side).same(pinned.of(side)),
                    ContextRead::Deferred => true,
                };
                if reread {
                    if object.here_node.is_null() {
                        errors::assertion(here, c"transform->hereNode != NULL");
                        return -1;
                    }
                    // SAFETY: the element the transform was read from, live
                    // for the operation.
                    match unsafe { context_of(object.here_node, operation) } {
                        Ok(context) => {
                            signature.context = context;
                            signature.context_read = ContextRead::Under {
                                side,
                                revision: pinned,
                            };
                        }
                        Err((reason, message)) => {
                            errors::report(
                                here,
                                name_of(object),
                                std::ptr::null(),
                                reason,
                                &message,
                            );
                            return -1;
                        }
                    }
                }
            }
            // A signing key the run's policy refuses (family, strength,
            // usage) ends the run before it takes any input. A key admitted
            // for an earlier run never signs this one.
            signature.signer = None;
            if let (Some(RunPolicy::Signing(policy)), Some(private)) =
                (signature.policy.as_ref(), signature.private.as_ref())
            {
                match signing_key(policy, algorithm, private) {
                    Ok(signer) => signature.signer = Some(signer),
                    Err(error) => {
                        errors::internal_with(here, name_of(object), c"signing_key", &error);
                        return -1;
                    }
                }
            }
            object.status = STATUS_WORKING;
        }
        match object.status {
            STATUS_WORKING => collect(object, signature, last != 0, here),
            // Only reached without input.
            STATUS_FINISHED => {
                // SAFETY: the transform's own input buffer.
                if unsafe { xmlSecBufferGetSize(&raw mut object.in_buf) } != 0 {
                    errors::assertion(here, c"xmlSecBufferGetSize(&(transform->inBuf)) == 0");
                    return -1;
                }
                0
            }
            status => {
                errors::invalid_status(here, name_of(object), status);
                -1
            }
        }
    })
}

#[cfg(test)]
mod tests;
