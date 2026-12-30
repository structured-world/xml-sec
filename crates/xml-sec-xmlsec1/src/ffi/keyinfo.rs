//! `xmlsec/keyinfo.h`: the `KeyInfo` processing context and the reading and
//! writing of a `KeyInfo` element through the key-data klasses of its
//! children, as libxmlsec1 processes it.
//!
//! The context has libxmlsec1's layout. Its encryption context is the
//! `xmlSecEncCtx` of the `XMLEnc` tier, which this layer never creates; a
//! caller-set one is released as libxmlsec1 releases it once that tier
//! provides it.

use std::ffi::{c_int, c_uint, c_void};

use xml_sec::policy::KeySourceKind;
use xml_sec_libxml2::ffi::tree::xsNodeName;

use super::base64::xmlSecBase64GetDefaultLineSize;
use super::errors::{self, check, here};
use super::keys::{
    XmlSecKey, XmlSecKeyReq, key_valid, xmlSecKeyCopy, xmlSecKeyDestroy, xmlSecKeyEmpty,
    xmlSecKeyMatch, xmlSecKeyReqDebugDump, xmlSecKeyReqDebugXmlDump, xmlSecKeyReqFinalize,
    xmlSecKeyReqInitialize, xmlSecKeyReqMatchKey, xmlSecKeyReqReset, xmlSecKeySetName,
};
use super::keysdata::{
    XmlSecKeyDataKlass, data_valid, xmlSecKeyDataIdListDebugDump, xmlSecKeyDataIdListDebugXmlDump,
    xmlSecKeyDataIdListFind, xmlSecKeyDataIdListFindByHref, xmlSecKeyDataIdListFindByNode,
    xmlSecKeyDataIdListGetKlass, xmlSecKeyDataIdsGet, xmlSecKeyDataIdsGetEnabled,
    xmlSecKeyDataNameGetKlass, xmlSecKeyDataValueGetKlass, xmlSecKeyDataXmlRead,
    xmlSecKeyDataXmlWrite,
};
use super::keysmngr::{XmlSecKeysMngr, xmlSecKeysMngrFindKey};
use super::list::{
    XmlSecPtrList, xmlSecPtrListCopy, xmlSecPtrListEmpty, xmlSecPtrListFinalize,
    xmlSecPtrListGetSize, xmlSecPtrListInitialize,
};
use super::transforms::{
    XmlSecTransformCtx,
    ctx::{
        xmlSecTransformCtxCopyUserPref, xmlSecTransformCtxDebugDump,
        xmlSecTransformCtxDebugXmlDump, xmlSecTransformCtxFinalize, xmlSecTransformCtxInitialize,
        xmlSecTransformCtxReset,
    },
};
use super::tree::{XmlNode, nodes, xmlStrEqual};
use super::xmlenc::{
    MODE_ENCRYPTED_KEY, XmlSecEncCtx, kept, key_source, xmlSecEncCtxCopyUserPref,
    xmlSecEncCtxDebugDump, xmlSecEncCtxDebugXmlDump, xmlSecEncCtxDestroy, xmlSecEncCtxReset,
};
use super::xmltree::{
    key_name_content, xmlSecAddChild, xmlSecGetNextElementNode, xmlSecGetNodeNsHref,
    xmlSecIsEmptyNode, xmlSecNodeEncodeAndSetContent,
};
use super::{contain, free, malloc, policy, registry, write_stream};

mod references;
pub(crate) use references::read_side;
#[cfg(test)]
mod enabled_tests;
#[cfg(test)]
mod tests;
pub(crate) use references::{
    next_reference_depth, reference_xml_read, reference_xml_write, retrieval_xml_read,
    retrieval_xml_write,
};

/// The policy revision a read with `ctx` runs under: the one pinned for the
/// running `KeyInfo` read, or the current one for a reader called on its own.
///
/// # Safety
/// `ctx` is a context.
pub(crate) unsafe fn read_policy(
    ctx: *mut XmlSecKeyInfoCtx,
    here: errors::Here,
) -> Option<policy::Pinned> {
    // SAFETY: by the caller's contract; the slot is null or a pin.
    match unsafe { policy::pinned((*ctx).reserved0) } {
        Some(pinned) => Some(pinned.clone()),
        None => policy::Pinned::current(here),
    }
}

/// Whether the Base64 content of `node`, external key material, decodes to
/// at most the policy's per-resource octets, checked before the reader
/// allocates for it; reported for the klass `object` at `here` otherwise.
/// Whitespace decodes to nothing; every four other characters decode to at
/// most three octets, less one for each trailing pad (RFC 4648 section 4).
/// The reader still validates the text.
pub(crate) fn key_value_within(
    here: errors::Here,
    object: *const std::ffi::c_char,
    node: *mut XmlNode,
    resources: &xml_sec::policy::ResourcePolicy,
) -> bool {
    let max = resources.max_external_resource_bytes;
    let (encoded, padding) = nodes::content(node).map_or((0, 0), |text| {
        let mut significant = text.bytes().filter(|byte| !byte.is_ascii_whitespace());
        let encoded = significant.clone().count();
        let padding = significant
            .by_ref()
            .rev()
            .take(2)
            .take_while(|&byte| byte == b'=')
            .count();
        (encoded, padding)
    });
    let decoded = encoded.div_ceil(4).checked_mul(3).map(|bound| {
        if encoded % 4 == 0 {
            bound - padding
        } else {
            bound
        }
    });
    if decoded.is_none_or(|decoded| decoded > max) {
        errors::limit_exceeded(here, object, "max_external_resource_bytes", max);
        return false;
    }
    true
}

/// Whether a key-store search of the read with `ctx` was refused for the
/// read's candidate allowance: a policy failure, not an unknown name.
///
/// # Safety
/// `ctx` is a context.
unsafe fn candidates_exhausted(ctx: *mut XmlSecKeyInfoCtx) -> bool {
    // SAFETY: by the caller's contract; the slot is null or a pin.
    unsafe { policy::key_candidates((*ctx).reserved0) }.is_some_and(|tally| tally.get().exhausted)
}

/// The key source of the document the klass `id` reads, as the verification
/// policy's `key_sources` names it: a key the document names, carries or
/// references. What a retrieval method finds is checked again as the klass
/// that reads it.
pub(crate) fn key_source(id: *const XmlSecKeyDataKlass) -> Option<KeySourceKind> {
    if std::ptr::eq(id, super::keysdata::xmlSecKeyDataRetrievalMethodGetKlass()) {
        return Some(KeySourceKind::RetrievalMethod);
    }
    if std::ptr::eq(id, xmlSecKeyDataNameGetKlass()) {
        return Some(KeySourceKind::KeyName);
    }
    if std::ptr::eq(id, xmlSecKeyDataValueGetKlass()) {
        return Some(KeySourceKind::KeyValue);
    }
    if std::ptr::eq(id, super::asymkeys::der_encoded_key_value()) {
        return Some(KeySourceKind::DerEncodedKeyValue);
    }
    if std::ptr::eq(id, super::keysdata::xmlSecKeyDataKeyInfoReferenceGetKlass()) {
        return Some(KeySourceKind::KeyInfoReference);
    }
    // SAFETY: the klass getters return static addresses.
    let (x509, raw) = unsafe { (super::x509::x509_data(), super::x509::raw_x509_cert()) };
    if std::ptr::eq(id, x509) || std::ptr::eq(id, raw) {
        return Some(KeySourceKind::X509Data);
    }
    // A value klass reads key material the document carries, inside
    // KeyValue or where a retrieval method finds it.
    // SAFETY: a klass the caller validated.
    let usage = unsafe { id.as_ref() }.map_or(0, |klass| klass.usage);
    (usage & USAGE_KEY_VALUE_NODE_READ != 0).then_some(KeySourceKind::KeyValue)
}

/// Charges one key candidate to the read with `ctx` when the klass `id`
/// reads a key value (a `KeyValue` child or `DEREncodedKeyValue`), before
/// its material is decoded: a value the key requirements later refuse costs
/// its decoding all the same. False, reported at `here`, once the read's
/// `max_key_candidates` is spent; the `KeyValue` container only hands its
/// child to such a reader and is not charged.
///
/// # Safety
/// `ctx` is a context whose slot holds the read's pin; `id` a klass.
pub(crate) unsafe fn charge_key_value(
    ctx: *mut XmlSecKeyInfoCtx,
    id: *const XmlSecKeyDataKlass,
    here: errors::Here,
) -> bool {
    if std::ptr::eq(id, xmlSecKeyDataValueGetKlass())
        || key_source(id).is_none_or(|source| {
            !matches!(
                source,
                KeySourceKind::KeyValue | KeySourceKind::DerEncodedKeyValue
            )
        })
    {
        return true;
    }
    // SAFETY: by the caller's contract.
    unsafe { charge_candidate(ctx, here, klass_name(id)) }
}

/// Charges one key candidate, named `object` in a report, to the read with
/// `ctx`: false, reported at `here`, once the read's `max_key_candidates` is
/// spent. A context outside a read charges nothing.
///
/// # Safety
/// `ctx` is a context; `object` null or a NUL-terminated name.
pub(crate) unsafe fn charge_candidate(
    ctx: *mut XmlSecKeyInfoCtx,
    here: errors::Here,
    object: *const std::ffi::c_char,
) -> bool {
    // SAFETY: by the caller's contract; the slot is null or the read's pin.
    let (Some(pinned), Some(tally)) = (unsafe {
        (
            policy::pinned((*ctx).reserved0),
            policy::key_candidates((*ctx).reserved0),
        )
    }) else {
        return true;
    };
    let mut current = tally.get();
    let charged = current.charge(
        pinned.verification.resources.max_key_candidates,
        here,
        object,
    );
    tally.set(current);
    charged
}

/// The key value kind the value klass `id` reads, by the element it reads
/// (`RSAKeyValue`, ...), as the core names it; `None` for another klass.
fn key_value_kind(id: *const XmlSecKeyDataKlass) -> Option<KeySourceKind> {
    // SAFETY: a klass the caller validated; its node name and namespace are
    // null or NUL-terminated static strings.
    let klass = unsafe { id.as_ref() }?;
    if klass.usage & USAGE_KEY_VALUE_NODE_READ == 0 || klass.data_node_name.is_null() {
        return None;
    }
    // SAFETY: as above.
    let (name, namespace) = unsafe {
        (
            std::ffi::CStr::from_ptr(klass.data_node_name.cast())
                .to_str()
                .ok()?,
            (!klass.data_node_ns.is_null())
                .then(|| {
                    std::ffi::CStr::from_ptr(klass.data_node_ns.cast())
                        .to_str()
                        .ok()
                })
                .flatten(),
        )
    };
    KeySourceKind::key_value(namespace, name)
}

/// The first source among those the klass `id` reads (its own, and for a
/// value klass its key value kind) that `pinned` does not permit.
fn denied_source(id: *const XmlSecKeyDataKlass, pinned: &policy::Pinned) -> Option<KeySourceKind> {
    let sources = pinned.verification.key_sources;
    [key_source(id), key_value_kind(id)]
        .into_iter()
        .flatten()
        .find(|source| !sources.contains(*source))
}

/// Whether `pinned` passes over the document key source the klass `id`
/// reads as absent: a source it does not permit under a policy that skips
/// such sources, as libxmlsec1 reads only the key data it enables.
pub(crate) fn source_skipped(id: *const XmlSecKeyDataKlass, pinned: &policy::Pinned) -> bool {
    pinned.verification.key_sources.skips_disabled() && denied_source(id, pinned).is_some()
}

/// Whether `pinned` refuses the document key source the klass `id` reads,
/// reported at `here` when it does.
pub(crate) fn source_refused(
    id: *const XmlSecKeyDataKlass,
    pinned: &policy::Pinned,
    here: errors::Here,
) -> bool {
    let Some(source) = denied_source(id, pinned) else {
        return false;
    };
    errors::report(
        here,
        // SAFETY: a klass the caller validated.
        unsafe { klass_name(id) },
        std::ptr::null(),
        errors::R_KEYDATA_DISABLED,
        &format!("key source {source:?} is not permitted by the policy"),
    );
    true
}

/// `xmlSecKeyInfoModeRead`.
pub(crate) const MODE_READ: c_int = 0;
/// `xmlSecKeyInfoModeWrite`.
pub(crate) const MODE_WRITE: c_int = 1;

/// `XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND`.
pub(crate) const FLAGS_DONT_STOP_ON_KEY_FOUND: c_uint = 0x0000_0001;
/// `XMLSEC_KEYINFO_FLAGS_STOP_ON_UNKNOWN_CHILD`.
pub(crate) const FLAGS_STOP_ON_UNKNOWN_CHILD: c_uint = 0x0000_0002;
/// `XMLSEC_KEYINFO_FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD`.
const FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD: c_uint = 0x0000_0008;
/// `XMLSEC_KEYINFO_FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF`.
pub(crate) const FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF: c_uint = 0x0000_0020;
/// `XMLSEC_KEYINFO_FLAGS_DEFAULT`: the flags a context starts with.
pub(crate) const FLAGS_DEFAULT: c_uint = FLAGS_RETRMETHOD_STOP_ON_MISMATCH_HREF;
/// `XMLSEC_KEYINFO_FLAGS_STOP_ON_EMPTY_NODE`.
const FLAGS_STOP_ON_EMPTY_NODE: c_uint = 0x0000_2000;

/// `xmlSecKeyDataUsageKeyInfoNodeRead`.
const USAGE_KEY_INFO_NODE_READ: c_uint = 0x00001;
/// `xmlSecKeyDataUsageKeyInfoNodeWrite`.
const USAGE_KEY_INFO_NODE_WRITE: c_uint = 0x00002;
/// `xmlSecKeyDataUsageKeyValueNodeRead`.
const USAGE_KEY_VALUE_NODE_READ: c_uint = 0x00004;
/// `xmlSecKeyDataUsageKeyValueNodeWrite`.
const USAGE_KEY_VALUE_NODE_WRITE: c_uint = 0x00008;
use errors::R_INVALID_KEY_DATA;

/// `xmlSecKeyInfoCtx`, with the `XMLEnc` and X.509 members of a build that
/// has both.
#[repr(C)]
pub(crate) struct XmlSecKeyInfoCtx {
    pub(crate) user_data: *mut c_void,
    pub(crate) flags: c_uint,
    pub(crate) flags2: c_uint,
    pub(crate) keys_mngr: *mut XmlSecKeysMngr,
    pub(crate) mode: c_int,
    pub(crate) enabled_key_data: XmlSecPtrList,
    pub(crate) base64_line_size: c_int,
    pub(crate) max_key_info_children: usize,
    pub(crate) retrieval_method_ctx: XmlSecTransformCtx,
    pub(crate) max_retrieval_method_level: c_int,
    pub(crate) key_info_reference_ctx: XmlSecTransformCtx,
    pub(crate) max_key_info_reference_level: c_int,
    pub(crate) enc_ctx: *mut c_void,
    pub(crate) max_encrypted_key_level: c_int,
    pub(crate) certs_verification_time: libc::time_t,
    pub(crate) certs_verification_depth: c_int,
    pub(crate) max_x509_data_children: usize,
    pub(crate) cur_retrieval_method_level: c_int,
    pub(crate) cur_key_info_reference_level: c_int,
    pub(crate) cur_encrypted_key_level: c_int,
    pub(crate) operation: c_int,
    pub(crate) key_req: XmlSecKeyReq,
    pub(crate) reserved0: *mut c_void,
    pub(crate) reserved1: *mut c_void,
}

/// The name of `node` for a report.
///
/// # Safety
/// Callable with any pointer; `unsafe` keeps the reporting helpers' shape.
unsafe fn node_name(node: *const XmlNode) -> String {
    nodes::name(node).unwrap_or_else(|| "NULL".to_owned())
}

/// The name of the klass `id` for a report object.
///
/// # Safety
/// `id` is null or a klass.
unsafe fn klass_name(id: *const XmlSecKeyDataKlass) -> *const std::ffi::c_char {
    // SAFETY: by the caller's contract.
    unsafe { id.as_ref() }.map_or(std::ptr::null(), |klass| klass.name.cast())
}

/// The registered klass an element or identifier names, as a context may use
/// it.
#[derive(Clone, Copy)]
enum Named {
    /// No registered klass has the name.
    Unknown,
    /// A registered klass the context does not enable.
    Disabled(*const XmlSecKeyDataKlass),
    /// A registered klass the context enables.
    Enabled(*const XmlSecKeyDataKlass),
}

/// The klass `id` found in the registry, null for none, as `ctx` may use it:
/// the klasses the context enables decide, or the registry's enabled ones
/// when it names none.
///
/// # Safety
/// `ctx` is a context; `id` is null or a klass.
unsafe fn named(ctx: *mut XmlSecKeyInfoCtx, id: *const XmlSecKeyDataKlass) -> Named {
    if id.is_null() {
        return Named::Unknown;
    }
    // SAFETY: by the caller's contract; the registry has a fixed address.
    let enabled = unsafe {
        let own = &raw mut (*ctx).enabled_key_data;
        if xmlSecPtrListGetSize(own) > 0 {
            registry::holds(own, id)
        } else {
            registry::holds(xmlSecKeyDataIdsGetEnabled(), id)
        }
    };
    if enabled {
        Named::Enabled(id)
    } else {
        Named::Disabled(id)
    }
}

/// The klass of the child `node` with usage `usage`.
///
/// # Safety
/// `ctx` is a context; `node` a live element.
unsafe fn child_klass(ctx: *mut XmlSecKeyInfoCtx, node: *mut XmlNode, usage: c_uint) -> Named {
    // SAFETY: by the caller's contract; the registry has a fixed address.
    unsafe {
        let id = xmlSecKeyDataIdListFindByNode(
            xmlSecKeyDataIdsGet(),
            xsNodeName(node),
            xmlSecGetNodeNsHref(node),
            usage,
        );
        named(ctx, id)
    }
}

/// The klass identified by `href` with usage `usage`.
///
/// # Safety
/// `ctx` is a context; `href` is NUL-terminated.
unsafe fn href_klass(ctx: *mut XmlSecKeyInfoCtx, href: *const u8, usage: c_uint) -> Named {
    // SAFETY: by the caller's contract; the registry has a fixed address.
    unsafe {
        let id = xmlSecKeyDataIdListFindByHref(xmlSecKeyDataIdsGet(), href, usage);
        named(ctx, id)
    }
}

/// Reports the child `node` a caller stops on: a klass that is not enabled by
/// its name, any other element as unexpected in `object`.
///
/// # Safety
/// `node` is a live element; `object` is null or NUL-terminated.
unsafe fn child_refused(
    here: errors::Here,
    node: *mut XmlNode,
    named: Named,
    object: *const std::ffi::c_char,
) {
    // SAFETY: by the caller's contract.
    unsafe {
        if let Named::Disabled(id) = named {
            errors::other(here, errors::R_KEYDATA_DISABLED, klass_name(id), None);
        } else {
            errors::unexpected_node(here, node, object);
        }
    }
}

/// Whether the child `node` of `key_info`, whose klass `named` is not enabled,
/// is passed over as the lax schema has it; `false`, after a report under the
/// `KeyInfo` element, when the caller stops on such a child.
///
/// # Safety
/// `key_info` and `node` are live elements; `ctx` is a context.
unsafe fn passed_over(
    here: errors::Here,
    key_info: *mut XmlNode,
    node: *mut XmlNode,
    named: Named,
    ctx: *mut XmlSecKeyInfoCtx,
) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        if (*ctx).flags & FLAGS_STOP_ON_UNKNOWN_CHILD == 0 {
            return true;
        }
        let parent = std::ffi::CString::new(node_name(key_info)).unwrap_or_default();
        child_refused(here, node, named, parent.as_ptr());
        false
    }
}

// ----------------------------------------------------------------------------
// High-level functions

/// `xmlSecKeyInfoNodeRead`: reads the children of `key_info_node` into
/// `key` through the klasses of their elements, until a key meeting the
/// requirements is found (or to the end with
/// `XMLSEC_KEYINFO_FLAGS_DONT_STOP_ON_KEY_FOUND`).
///
/// # Safety
/// `key_info_node` is null or a live node; `key` null or a key; `ctx` null
/// or a context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoNodeRead(
    key_info_node: *mut XmlNode,
    key: *mut XmlSecKey,
    ctx: *mut XmlSecKeyInfoCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !key_info_node.is_null(),
            "xmlSecKeyInfoNodeRead",
            c"keyInfoNode != NULL",
            -1
        );
        check!(!key.is_null(), "xmlSecKeyInfoNodeRead", c"key != NULL", -1);
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoNodeRead",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_READ,
            "xmlSecKeyInfoNodeRead",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeRead",
            -1
        );
        let here = here!("xmlSecKeyInfoNodeRead");
        // SAFETY: a key and a context; children are read in document order
        // as libxmlsec1 reads them.
        unsafe {
            // Every child, the references it follows and the chains it runs
            // read one policy revision, pinned for this read.
            let Some(_pin) = policy::SlotPin::hold(&raw mut (*ctx).reserved0, here) else {
                return -1;
            };
            // The pinned policy's `max_key_info_children` bounds the read;
            // the context's `maxKeyInfoChildren`, unless zero (no limit of
            // its own), can only narrow it.
            let pinned = policy::pinned((*ctx).reserved0).expect("the read holds its pin");
            let mut resources = pinned.of(references::read_side(ctx)).resources().clone();
            policy::narrow(
                &mut resources.max_key_info_children,
                (*ctx).max_key_info_children,
            );
            let mut cur = xmlSecGetNextElementNode(nodes::first_child(key_info_node));
            let mut children = 0_usize;
            while !cur.is_null() {
                // A key already meeting the requirements ends the read, unless
                // the caller asked for every child.
                if (*ctx).flags & FLAGS_DONT_STOP_ON_KEY_FOUND == 0 && key_valid(key) {
                    let matched = xmlSecKeyMatch(key, std::ptr::null(), &raw mut (*ctx).key_req);
                    if matched < 0 {
                        errors::internal(here, klass_name((*(*key).value).id), c"xmlSecKeyMatch");
                        return -1;
                    }
                    if matched != 0 {
                        break;
                    }
                }
                // Every child the read reaches counts, known or not.
                // Bounded by the document's element count, which fits usize.
                children += 1;
                if let Err(violation) = resources.validate_key_info_children(children) {
                    errors::count_refused(
                        here,
                        c"KeyInfo",
                        errors::R_MAX_KEYINFO_CHILDREN,
                        &violation,
                    );
                    return -1;
                }
                let named = child_klass(ctx, cur, USAGE_KEY_INFO_NODE_READ);
                let Named::Enabled(data_id) = named else {
                    if !passed_over(here, key_info_node, cur, named, ctx) {
                        return -1;
                    }
                    cur = xmlSecGetNextElementNode(nodes::next(cur));
                    continue;
                };
                if xmlSecKeyDataXmlRead(data_id, key.cast(), cur.cast(), ctx.cast()) < 0 {
                    errors::internal_with(
                        here,
                        klass_name(data_id),
                        c"xmlSecKeyDataXmlRead",
                        &format!("node={}", node_name(cur)),
                    );
                    return -1;
                }
                cur = xmlSecGetNextElementNode(nodes::next(cur));
            }
        }
        0
    })
}

/// `xmlSecKeyInfoNodeWrite`: writes `key` into the children of the
/// template `key_info_node` through the klasses of their elements.
///
/// # Safety
/// As for [`xmlSecKeyInfoNodeRead`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoNodeWrite(
    key_info_node: *mut XmlNode,
    key: *mut XmlSecKey,
    ctx: *mut XmlSecKeyInfoCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !key_info_node.is_null(),
            "xmlSecKeyInfoNodeWrite",
            c"keyInfoNode != NULL",
            -1
        );
        check!(!key.is_null(), "xmlSecKeyInfoNodeWrite", c"key != NULL", -1);
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoNodeWrite",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_WRITE,
            "xmlSecKeyInfoNodeWrite",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeWrite",
            -1
        );
        let here = here!("xmlSecKeyInfoNodeWrite");
        // SAFETY: a key and a context.
        unsafe {
            let mut cur = xmlSecGetNextElementNode(nodes::first_child(key_info_node));
            while !cur.is_null() {
                let named = child_klass(ctx, cur, USAGE_KEY_INFO_NODE_WRITE);
                let Named::Enabled(data_id) = named else {
                    if !passed_over(here, key_info_node, cur, named, ctx) {
                        return -1;
                    }
                    cur = xmlSecGetNextElementNode(nodes::next(cur));
                    continue;
                };
                if xmlSecKeyDataXmlWrite(data_id, key.cast(), cur.cast(), ctx.cast()) < 0 {
                    errors::internal_with(
                        here,
                        klass_name(data_id),
                        c"xmlSecKeyDataXmlWrite",
                        &format!("node={}", node_name(cur)),
                    );
                    return -1;
                }
                cur = xmlSecGetNextElementNode(nodes::next(cur));
            }
        }
        0
    })
}

// ----------------------------------------------------------------------------
// The context

/// `xmlSecKeyInfoCtxCreate`: a new context for `keys_mngr`, released with
/// [`xmlSecKeyInfoCtxDestroy`].
///
/// # Safety
/// `keys_mngr` is null or a keys manager outliving the context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxCreate(
    keys_mngr: *mut XmlSecKeysMngr,
) -> *mut XmlSecKeyInfoCtx {
    contain(std::ptr::null_mut(), || {
        let here = here!("xmlSecKeyInfoCtxCreate");
        let ctx = malloc(size_of::<XmlSecKeyInfoCtx>()).cast::<XmlSecKeyInfoCtx>();
        if ctx.is_null() {
            errors::malloc_failed(here, std::ptr::null(), size_of::<XmlSecKeyInfoCtx>());
            return ctx;
        }
        // SAFETY: a fresh allocation of the context's size.
        unsafe {
            if xmlSecKeyInfoCtxInitialize(ctx, keys_mngr) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecKeyInfoCtxInitialize");
                xmlSecKeyInfoCtxDestroy(ctx);
                return std::ptr::null_mut();
            }
        }
        ctx
    })
}

/// `xmlSecKeyInfoCtxDestroy`: releases a context from
/// [`xmlSecKeyInfoCtxCreate`].
///
/// # Safety
/// `ctx` is null or a created context that no call in progress uses, as for
/// [`xmlSecKeyInfoCtxFinalize`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxDestroy(ctx: *mut XmlSecKeyInfoCtx) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxDestroy",
            c"keyInfoCtx != NULL"
        );
        // SAFETY: a created context.
        unsafe {
            xmlSecKeyInfoCtxFinalize(ctx);
            free(ctx.cast());
        }
    });
}

/// `xmlSecKeyInfoCtxInitialize`: a read context for `keys_mngr` with
/// libxmlsec1's defaults: every registered key data enabled, the default
/// Base64 line size, one level of `RetrievalMethod`, `KeyInfoReference` and
/// `EncryptedKey`, a certificate depth of 9 and requirements any key meets.
///
/// # Safety
/// `ctx` is null or writable; `keys_mngr` null or a keys manager outliving
/// the context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxInitialize(
    ctx: *mut XmlSecKeyInfoCtx,
    keys_mngr: *mut XmlSecKeysMngr,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxInitialize",
            c"keyInfoCtx != NULL",
            -1
        );
        let here = here!("xmlSecKeyInfoCtxInitialize");
        // SAFETY: writable; every member is set from zero as in libxmlsec1.
        unsafe {
            ctx.cast::<u8>()
                .write_bytes(0, size_of::<XmlSecKeyInfoCtx>());
            let context = &mut *ctx;
            context.keys_mngr = keys_mngr;
            context.flags = FLAGS_DEFAULT;
            context.base64_line_size = xmlSecBase64GetDefaultLineSize();
            let limits = policy::CONTEXT_LIMITS;
            let reference_levels = c_int::from(limits.key_reference_levels);
            context.max_key_info_children = limits.key_info_children;
            if xmlSecPtrListInitialize(
                &raw mut context.enabled_key_data,
                xmlSecKeyDataIdListGetKlass(),
            ) < 0
            {
                errors::internal(here, std::ptr::null(), c"xmlSecPtrListInitialize");
                return -1;
            }
            context.max_retrieval_method_level = reference_levels;
            if xmlSecTransformCtxInitialize(&raw mut context.retrieval_method_ctx) < 0 {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxInitialize(retrievalMethodCtx)",
                );
                return -1;
            }
            context.max_key_info_reference_level = reference_levels;
            if xmlSecTransformCtxInitialize(&raw mut context.key_info_reference_ctx) < 0 {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxInitialize(keyInfoReferenceCtx)",
                );
                return -1;
            }
            context.max_encrypted_key_level = reference_levels;
            context.certs_verification_depth = c_int::from(limits.certificate_chain_depth);
            context.max_x509_data_children = limits.x509_data_children;
            if xmlSecKeyReqInitialize(&raw mut context.key_req) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecKeyReqInitialize");
                return -1;
            }
        }
        0
    })
}

/// `xmlSecKeyInfoCtxFinalize`: releases what the context owns and zeroes
/// it.
///
/// # Safety
/// `ctx` is null or an initialized context that no call in progress uses:
/// a read, or a callback it runs, must not finalize the context it reads
/// with, whose nested encryption context and state the read uses after the
/// callback returns, as libxmlsec1 requires too.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxFinalize(ctx: *mut XmlSecKeyInfoCtx) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxFinalize",
            c"keyInfoCtx != NULL"
        );
        // SAFETY: an initialized context.
        unsafe {
            let context = &mut *ctx;
            if !context.enc_ctx.is_null() {
                xmlSecEncCtxDestroy(context.enc_ctx.cast());
            }
            xmlSecPtrListFinalize(&raw mut context.enabled_key_data);
            xmlSecTransformCtxFinalize(&raw mut context.retrieval_method_ctx);
            xmlSecTransformCtxFinalize(&raw mut context.key_info_reference_ctx);
            xmlSecKeyReqFinalize(&raw mut context.key_req);
            // A read's guard releases its pin on return, so none is left
            // here; the slot is emptied the same way should one be.
            policy::release(&raw mut context.reserved0);
            kept::release(ctx);
            ctx.cast::<u8>()
                .write_bytes(0, size_of::<XmlSecKeyInfoCtx>());
        }
    });
}

/// `xmlSecKeyInfoCtxReset`: clears the processing state, keeping the user
/// settings.
///
/// # Safety
/// `ctx` is null or an initialized context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxReset(ctx: *mut XmlSecKeyInfoCtx) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxReset",
            c"keyInfoCtx != NULL"
        );
        // SAFETY: an initialized context.
        unsafe {
            let context = &mut *ctx;
            xmlSecTransformCtxReset(&raw mut context.retrieval_method_ctx);
            context.cur_retrieval_method_level = 0;
            xmlSecTransformCtxReset(&raw mut context.key_info_reference_ctx);
            context.cur_key_info_reference_level = 0;
            if !context.enc_ctx.is_null() {
                xmlSecEncCtxReset(context.enc_ctx.cast());
            }
            context.cur_encrypted_key_level = 0;
            // xmlSecTransformOperationNone.
            context.operation = 0;
            xmlSecKeyReqReset(&raw mut context.key_req);
            key_source::forget(ctx);
        }
    });
}

/// `xmlSecKeyInfoCtxCopyUserPref`: copies the user settings of `src` into
/// `dst`.
///
/// # Safety
/// `dst` and `src` are null or initialized contexts.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxCopyUserPref(
    dst: *mut XmlSecKeyInfoCtx,
    src: *mut XmlSecKeyInfoCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !dst.is_null(),
            "xmlSecKeyInfoCtxCopyUserPref",
            c"dst != NULL",
            -1
        );
        check!(
            !src.is_null(),
            "xmlSecKeyInfoCtxCopyUserPref",
            c"src != NULL",
            -1
        );
        // A context copied onto itself already holds its preferences.
        if dst == src {
            return 0;
        }
        let here = here!("xmlSecKeyInfoCtxCopyUserPref");
        // SAFETY: initialized contexts.
        unsafe {
            let (to, from) = (&mut *dst, &mut *src);
            to.user_data = from.user_data;
            to.flags = from.flags;
            to.flags2 = from.flags2;
            to.keys_mngr = from.keys_mngr;
            to.base64_line_size = from.base64_line_size;
            to.max_key_info_children = from.max_key_info_children;
            // The copy appends, so the destination's own list is emptied
            // first: the preferences are replaced, never merged.
            xmlSecPtrListEmpty(&raw mut to.enabled_key_data);
            if xmlSecPtrListCopy(&raw mut to.enabled_key_data, &raw mut from.enabled_key_data) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecPtrListCopy(enabledKeyData)");
                return -1;
            }
            to.max_retrieval_method_level = from.max_retrieval_method_level;
            if xmlSecTransformCtxCopyUserPref(
                &raw mut to.retrieval_method_ctx,
                &raw mut from.retrieval_method_ctx,
            ) < 0
            {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCopyUserPref(retrievalMethodCtx)",
                );
                return -1;
            }
            to.max_key_info_reference_level = from.max_key_info_reference_level;
            if xmlSecTransformCtxCopyUserPref(
                &raw mut to.key_info_reference_ctx,
                &raw mut from.key_info_reference_ctx,
            ) < 0
            {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCopyUserPref(keyInfoReferenceCtx)",
                );
                return -1;
            }
            to.max_encrypted_key_level = from.max_encrypted_key_level;
            to.certs_verification_time = from.certs_verification_time;
            to.certs_verification_depth = from.certs_verification_depth;
            to.max_x509_data_children = from.max_x509_data_children;
            kept::copy_transforms(dst, src);
            // As libxmlsec1 does, the settings of an encryption context go to
            // the one the destination already has. A source without one has
            // none to give: the destination's stay, which its owner may have
            // set there directly.
            let held = to.enc_ctx.cast::<XmlSecEncCtx>();
            let given = from.enc_ctx.cast::<XmlSecEncCtx>();
            if !held.is_null() && !given.is_null() {
                if xmlSecEncCtxCopyUserPref(held, given) < 0 {
                    errors::internal(here, std::ptr::null(), c"xmlSecEncCtxCopyUserPref");
                    return -1;
                }
                (*held).mode = MODE_ENCRYPTED_KEY;
            }
            // After the encryption context's own list was copied, which the
            // klasses enabled through the source replace.
            if !kept::apply(dst, here) {
                return -1;
            }
        }
        0
    })
}

/// `xmlSecKeyInfoCtxDebugDump`: prints the settings and state.
///
/// # Safety
/// `ctx` is null or an initialized context; `output` null or a live C
/// stream.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxDebugDump(
    ctx: *mut XmlSecKeyInfoCtx,
    output: *mut c_void,
) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxDebugDump",
            c"keyInfoCtx != NULL"
        );
        check!(
            !output.is_null(),
            "xmlSecKeyInfoCtxDebugDump",
            c"output != NULL"
        );
        // SAFETY: an initialized context and a live stream.
        unsafe {
            let context = &mut *ctx;
            match context.mode {
                MODE_READ => write_stream(output, "= KEY INFO READ CONTEXT\n"),
                MODE_WRITE => write_stream(output, "= KEY INFO WRITE CONTEXT\n"),
                _ => {}
            }
            write_stream(
                output,
                &format!(
                    "== flags: 0x{:08x}\n== flags2: 0x{:08x}\n",
                    context.flags, context.flags2
                ),
            );
            if xmlSecPtrListGetSize(&raw mut context.enabled_key_data) > 0 {
                write_stream(output, "== enabled key data: ");
                xmlSecKeyDataIdListDebugDump(&raw mut context.enabled_key_data, output);
            } else {
                write_stream(output, "== enabled key data: all\n");
            }
            write_stream(
                output,
                &format!(
                    "== maxKeyInfoChildren: {}\n== maxX509DataChildren: {}\n== certsVerificationDepth: {}\n",
                    context.max_key_info_children,
                    context.max_x509_data_children,
                    context.certs_verification_depth
                ),
            );
            write_stream(
                output,
                &format!(
                    "== RetrievalMethod level (cur/max): {}/{}\n",
                    context.cur_retrieval_method_level, context.max_retrieval_method_level
                ),
            );
            xmlSecTransformCtxDebugDump(&raw mut context.retrieval_method_ctx, output);
            write_stream(
                output,
                &format!(
                    "== KeyInfoReference level (cur/max): {}/{}\n",
                    context.cur_key_info_reference_level, context.max_key_info_reference_level
                ),
            );
            xmlSecTransformCtxDebugDump(&raw mut context.key_info_reference_ctx, output);
            write_stream(
                output,
                &format!(
                    "== EncryptedKey level (cur/max): {}/{}\n",
                    context.cur_encrypted_key_level, context.max_encrypted_key_level
                ),
            );
            if !context.enc_ctx.is_null() {
                xmlSecEncCtxDebugDump(context.enc_ctx.cast(), output);
            }
            xmlSecKeyReqDebugDump(&raw mut context.key_req, output);
        }
    });
}

/// `xmlSecKeyInfoCtxDebugXmlDump`: prints the settings and state as XML.
///
/// # Safety
/// As for [`xmlSecKeyInfoCtxDebugDump`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecKeyInfoCtxDebugXmlDump(
    ctx: *mut XmlSecKeyInfoCtx,
    output: *mut c_void,
) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecKeyInfoCtxDebugXmlDump",
            c"keyInfoCtx != NULL"
        );
        check!(
            !output.is_null(),
            "xmlSecKeyInfoCtxDebugXmlDump",
            c"output != NULL"
        );
        // SAFETY: an initialized context and a live stream.
        unsafe {
            let context = &mut *ctx;
            match context.mode {
                MODE_READ => write_stream(output, "<KeyInfoReadContext>\n"),
                MODE_WRITE => write_stream(output, "<KeyInfoWriteContext>\n"),
                _ => {}
            }
            write_stream(
                output,
                &format!(
                    "<Flags>{:08x}</Flags>\n<Flags2>{:08x}</Flags2>\n",
                    context.flags, context.flags2
                ),
            );
            if xmlSecPtrListGetSize(&raw mut context.enabled_key_data) > 0 {
                write_stream(output, "<EnabledKeyData>\n");
                xmlSecKeyDataIdListDebugXmlDump(&raw mut context.enabled_key_data, output);
                write_stream(output, "</EnabledKeyData>\n");
            } else {
                write_stream(output, "<EnabledKeyData>all</EnabledKeyData>\n");
            }
            write_stream(
                output,
                &format!(
                    "<MaxKeyInfoChildren>{}</MaxKeyInfoChildren>\n<MaxX509DataChildren>{}</MaxX509DataChildren>\n<CertsVerificationDepth>{}</CertsVerificationDepth>\n",
                    context.max_key_info_children,
                    context.max_x509_data_children,
                    context.certs_verification_depth
                ),
            );
            let levels = |cur: c_int, max: c_int| format!("cur=\"{cur}\" max=\"{max}\"");
            write_stream(
                output,
                &format!(
                    "<RetrievalMethodLevel {} />\n",
                    levels(
                        context.cur_retrieval_method_level,
                        context.max_retrieval_method_level
                    )
                ),
            );
            xmlSecTransformCtxDebugXmlDump(&raw mut context.retrieval_method_ctx, output);
            write_stream(
                output,
                &format!(
                    "<KeyInfoReferenceLevel {} />\n",
                    levels(
                        context.cur_key_info_reference_level,
                        context.max_key_info_reference_level
                    )
                ),
            );
            xmlSecTransformCtxDebugXmlDump(&raw mut context.key_info_reference_ctx, output);
            write_stream(
                output,
                &format!(
                    "<EncryptedKeyLevel {} />\n",
                    levels(
                        context.cur_encrypted_key_level,
                        context.max_encrypted_key_level
                    )
                ),
            );
            if !context.enc_ctx.is_null() {
                xmlSecEncCtxDebugXmlDump(context.enc_ctx.cast(), output);
            }
            xmlSecKeyReqDebugXmlDump(&raw mut context.key_req, output);
            match context.mode {
                MODE_READ => write_stream(output, "</KeyInfoReadContext>\n"),
                MODE_WRITE => write_stream(output, "</KeyInfoWriteContext>\n"),
                _ => {}
            }
        }
    });
}

// ----------------------------------------------------------------------------
// <dsig:KeyName/>

/// `xmlRead` of the `KeyName` klass: with a keys manager and no value yet,
/// takes the manager's key of that name; otherwise names the key, or checks
/// the name it already has.
pub(crate) unsafe extern "C" fn name_xml_read(
    id: *const XmlSecKeyDataKlass,
    key: *mut c_void,
    node: *mut c_void,
    ctx: *mut c_void,
) -> c_int {
    let (key, node, ctx) = (
        key.cast::<XmlSecKey>(),
        node.cast::<XmlNode>(),
        ctx.cast::<XmlSecKeyInfoCtx>(),
    );
    contain(-1, || {
        let here = here!("xmlSecKeyDataNameXmlRead");
        check!(
            std::ptr::eq(id, xmlSecKeyDataNameGetKlass()),
            "xmlSecKeyDataNameXmlRead",
            c"id == xmlSecKeyDataNameId",
            -1
        );
        check!(
            !key.is_null(),
            "xmlSecKeyDataNameXmlRead",
            c"key != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecKeyDataNameXmlRead",
            c"node != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecKeyDataNameXmlRead",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_READ,
            "xmlSecKeyDataNameXmlRead",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeRead",
            -1
        );
        // SAFETY: a context whose slot is null or a pin.
        let Some(pinned) = (unsafe { read_policy(ctx, here) }) else {
            return -1;
        };
        // SAFETY: as above.
        let key_names = pinned.of(unsafe { references::read_side(ctx) }).key_names();
        // SAFETY: a key, a live node and a context; the name is freed here.
        unsafe {
            let object = klass_name(id);
            let new_name = key_name_content(node, key_names);
            if new_name.is_null() || *new_name == 0 {
                errors::invalid_node_content(here, node, object, "empty");
                if !new_name.is_null() {
                    free(new_name.cast());
                }
                return -1;
            }
            let mut found = std::ptr::null_mut();
            // The keys manager is asked only for a key without a value, as
            // libxmlsec1 asks it: the first value of a KeyInfo wins, even one
            // the requirements later refuse, so a KeyName after a public
            // value does not swap in a stored private key.
            if (*key).value.is_null() && !(*ctx).keys_mngr.is_null() {
                found = xmlSecKeysMngrFindKey((*ctx).keys_mngr, new_name, ctx);
                if found.is_null() && candidates_exhausted(ctx) {
                    free(new_name.cast());
                    return -1;
                }
            }
            let result = if !found.is_null() {
                xmlSecKeyEmpty(key);
                let copied = xmlSecKeyCopy(key, found);
                xmlSecKeyDestroy(found);
                if copied < 0 {
                    errors::internal(here, object, c"xmlSecKeyCopy");
                    -1
                } else if xmlSecKeySetName(key, new_name) < 0 {
                    errors::internal(here, object, c"xmlSecKeySetName");
                    -1
                } else {
                    0
                }
            } else if !(*key).name.is_null() {
                // A name the manager does not know still names the key.
                if xmlStrEqual((*key).name, new_name) == 0 {
                    errors::other(here, R_INVALID_KEY_DATA, object, Some("key name mismatch"));
                    -1
                } else {
                    0
                }
            } else if xmlSecKeySetName(key, new_name) < 0 {
                errors::internal(here, object, c"xmlSecKeySetName");
                -1
            } else {
                0
            };
            free(new_name.cast());
            result
        }
    })
}

/// `xmlWrite` of the `KeyName` klass: writes the key's name into an empty
/// element; nothing for a key without a name.
pub(crate) unsafe extern "C" fn name_xml_write(
    id: *const XmlSecKeyDataKlass,
    key: *mut c_void,
    node: *mut c_void,
    ctx: *mut c_void,
) -> c_int {
    let (key, node, ctx) = (
        key.cast::<XmlSecKey>(),
        node.cast::<XmlNode>(),
        ctx.cast::<XmlSecKeyInfoCtx>(),
    );
    contain(-1, || {
        check!(
            std::ptr::eq(id, xmlSecKeyDataNameGetKlass()),
            "xmlSecKeyDataNameXmlWrite",
            c"id == xmlSecKeyDataNameId",
            -1
        );
        check!(
            !key.is_null(),
            "xmlSecKeyDataNameXmlWrite",
            c"key != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecKeyDataNameXmlWrite",
            c"node != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecKeyDataNameXmlWrite",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_WRITE,
            "xmlSecKeyDataNameXmlWrite",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeWrite",
            -1
        );
        // SAFETY: a key and a live node.
        unsafe {
            let name = (*key).name;
            if name.is_null() {
                return 0;
            }
            // libxmlsec1 treats the error result -1 as not empty too.
            if xmlSecIsEmptyNode(node) == 0 {
                return 0;
            }
            if xmlSecNodeEncodeAndSetContent(node, name) < 0 {
                errors::internal(
                    here!("xmlSecKeyDataNameXmlWrite"),
                    std::ptr::null(),
                    c"xmlSecNodeEncodeAndSetContent",
                );
                return -1;
            }
        }
        0
    })
}

// ----------------------------------------------------------------------------
// <dsig:KeyValue/>

/// `xmlRead` of the `KeyValue` klass: reads its single child through the
/// klass of that element.
pub(crate) unsafe extern "C" fn value_xml_read(
    id: *const XmlSecKeyDataKlass,
    key: *mut c_void,
    node: *mut c_void,
    ctx: *mut c_void,
) -> c_int {
    let (key, node, ctx) = (
        key.cast::<XmlSecKey>(),
        node.cast::<XmlNode>(),
        ctx.cast::<XmlSecKeyInfoCtx>(),
    );
    contain(-1, || {
        check!(
            std::ptr::eq(id, xmlSecKeyDataValueGetKlass()),
            "xmlSecKeyDataValueXmlRead",
            c"id == xmlSecKeyDataValueId",
            -1
        );
        check!(
            !key.is_null(),
            "xmlSecKeyDataValueXmlRead",
            c"key != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecKeyDataValueXmlRead",
            c"node != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecKeyDataValueXmlRead",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_READ,
            "xmlSecKeyDataValueXmlRead",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeRead",
            -1
        );
        let here = here!("xmlSecKeyDataValueXmlRead");
        // SAFETY: a key, a live node and a context.
        unsafe {
            let object = klass_name(id);
            let cur = xmlSecGetNextElementNode(nodes::first_child(node));
            if cur.is_null() {
                if (*ctx).flags & FLAGS_STOP_ON_EMPTY_NODE != 0 {
                    errors::invalid_node_content(here, node, object, "empty");
                    return -1;
                }
                return 0;
            }
            // A KeyValue whose key type the policy skips is passed over whole,
            // as the core skips it, before its content is checked.
            if skipped_key_value(ctx, cur) {
                return 0;
            }
            let named = child_klass(ctx, cur, USAGE_KEY_VALUE_NODE_READ);
            if let Named::Enabled(data_id) = named {
                if xmlSecKeyDataXmlRead(data_id, key.cast(), cur.cast(), ctx.cast()) < 0 {
                    // Reported for the klass of the child that failed.
                    errors::internal_with(
                        here,
                        klass_name(data_id),
                        c"xmlSecKeyDataXmlRead",
                        &format!("node={}", node_name(cur)),
                    );
                    return -1;
                }
            } else if (*ctx).flags & FLAGS_KEYVALUE_STOP_ON_UNKNOWN_CHILD != 0 {
                child_refused(here, cur, named, object);
                return -1;
            }
            let next = xmlSecGetNextElementNode(nodes::next(cur));
            if !next.is_null() {
                errors::unexpected_node(here, next, object);
                return -1;
            }
        }
        0
    })
}

/// Whether the policy pinned for `ctx`'s read skips the key type of the
/// `KeyValue` child `child`, named by its element as the core names it.
///
/// # Safety
/// `ctx` is a `KeyInfo` context whose read holds its policy pin; `child` is a
/// live element.
unsafe fn skipped_key_value(ctx: *mut XmlSecKeyInfoCtx, child: *mut XmlNode) -> bool {
    // SAFETY: by the caller's contract; the name and namespace are null or
    // NUL-terminated strings of the live element.
    unsafe {
        let Some(pinned) = policy::pinned((*ctx).reserved0) else {
            return false;
        };
        let sources = pinned.verification.key_sources;
        if !sources.skips_disabled() {
            return false;
        }
        let text = |text: *const u8| {
            (!text.is_null())
                .then(|| std::ffi::CStr::from_ptr(text.cast()).to_str().ok())
                .flatten()
        };
        text(xsNodeName(child).cast())
            .and_then(|name| {
                KeySourceKind::key_value(text(xmlSecGetNodeNsHref(child).cast()), name)
            })
            .is_some_and(|kind| !sources.contains(kind))
    }
}

/// `xmlWrite` of the `KeyValue` klass: replaces the element's content with
/// the key value's element, written by its klass, when the key's value may
/// be written there.
pub(crate) unsafe extern "C" fn value_xml_write(
    id: *const XmlSecKeyDataKlass,
    key: *mut c_void,
    node: *mut c_void,
    ctx: *mut c_void,
) -> c_int {
    let (key, node, ctx) = (
        key.cast::<XmlSecKey>(),
        node.cast::<XmlNode>(),
        ctx.cast::<XmlSecKeyInfoCtx>(),
    );
    contain(-1, || {
        check!(
            std::ptr::eq(id, xmlSecKeyDataValueGetKlass()),
            "xmlSecKeyDataValueXmlWrite",
            c"id == xmlSecKeyDataValueId",
            -1
        );
        check!(
            !key.is_null(),
            "xmlSecKeyDataValueXmlWrite",
            c"key != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecKeyDataValueXmlWrite",
            c"node != NULL",
            -1
        );
        check!(
            !ctx.is_null(),
            "xmlSecKeyDataValueXmlWrite",
            c"keyInfoCtx != NULL",
            -1
        );
        // SAFETY: a context.
        let mode = unsafe { (*ctx).mode };
        check!(
            mode == MODE_WRITE,
            "xmlSecKeyDataValueXmlWrite",
            c"keyInfoCtx->mode == xmlSecKeyInfoModeWrite",
            -1
        );
        let here = here!("xmlSecKeyDataValueXmlWrite");
        // SAFETY: a key, a live node and a context.
        unsafe {
            let object = klass_name(id);
            let value = (*key).value;
            if !data_valid(value) || (*(*value).id).usage & USAGE_KEY_VALUE_NODE_WRITE == 0 {
                return 0;
            }
            // An enabled list admits the value klass inside the element, as
            // when it is read (`named`): a klass the list leaves out is
            // never written, so a key requirement that admits symmetric keys
            // cannot export a disabled secret.
            let enabled = &raw mut (*ctx).enabled_key_data;
            if xmlSecPtrListGetSize(enabled) > 0
                && xmlSecKeyDataIdListFind(enabled, (*value).id) != 1
            {
                return 0;
            }
            let matched = xmlSecKeyReqMatchKey(&raw mut (*ctx).key_req, key);
            if matched < 0 {
                errors::internal(here, object, c"xmlSecKeyReqMatchKey");
                return -1;
            }
            if matched == 0 {
                return 0;
            }
            let klass = &*(*value).id;
            check!(
                !klass.data_node_name.is_null(),
                "xmlSecKeyDataValueXmlWrite",
                c"nodeName != NULL",
                -1
            );
            // xmlNodeSetContent(node, NULL): the old value goes first.
            if nodes::set_content(node, "").is_err() {
                errors::xml_failed_at(here, node, c"xmlNodeSetContent");
                return -1;
            }
            let cur = xmlSecAddChild(node, klass.data_node_name, klass.data_node_ns);
            if cur.is_null() {
                errors::internal_with(
                    here,
                    object,
                    c"xmlSecAddChild",
                    &format!("node={}", node_name(node)),
                );
                return -1;
            }
            if xmlSecKeyDataXmlWrite(klass, key.cast(), cur.cast(), ctx.cast()) < 0 {
                errors::internal_with(
                    here,
                    object,
                    c"xmlSecKeyDataXmlWrite",
                    &format!("node={}", node_name(cur)),
                );
                return -1;
            }
        }
        0
    })
}
