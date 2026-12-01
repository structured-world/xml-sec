//! Caller-resolved external resources (`xmlsec/xs_resources.h`): what an
//! operation of a signature or encryption context reads from outside its
//! document, listed by the core, and the bytes the caller read for it, kept
//! by the context and used before the input callbacks.

use std::collections::BTreeMap;
use std::ffi::{CString, c_int, c_void};

use xml_sec::document::DocumentView;
use xml_sec::document::owned_tree::TreeNode;
use xml_sec::xmldsig::{ExternalResource, ExternalResourceKind};

use super::contain;
use super::errors::{self, Here, here};
use super::tree::{XmlNode, nodes};
use super::xmldsig::XmlSecDSigCtx;
use super::xmlenc::XmlSecEncCtx;

#[cfg(test)]
pub(crate) mod tests;

/// The bytes a caller added to a context, under the keys a listing reports.
pub(crate) type Supplied = BTreeMap<String, Vec<u8>>;

/// `xsExternalResourceCallback`.
type ResourceCallback = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        kind: c_int,
        element: *mut XmlNode,
        through_retrieved: c_int,
        uri: *const u8,
        key: *const u8,
    ) -> c_int,
>;

/// One listed resource, its element as a node of the caller's tree.
pub(crate) struct Listed {
    kind: c_int,
    element: *mut XmlNode,
    through_retrieved: bool,
    uri: Option<CString>,
    key: CString,
}

/// The `xsExternalResourceKind` value of `kind`.
fn kind_code(kind: ExternalResourceKind) -> Option<c_int> {
    match kind {
        ExternalResourceKind::RetrievalMethod => Some(0),
        ExternalResourceKind::KeyInfoReference => Some(1),
        ExternalResourceKind::CipherReference => Some(2),
        ExternalResourceKind::Reference => Some(3),
        _ => None,
    }
}

/// `listed`, the core's listing over `view`, a snapshot of the tree whose
/// document handle is `slot`, with each element a node of that tree; `Err`
/// with the reason when an entry names no node of it.
pub(crate) fn listed_in(
    view: DocumentView<'_>,
    slot: usize,
    listed: Vec<ExternalResource>,
) -> Result<Vec<Listed>, String> {
    listed
        .into_iter()
        .map(|resource| {
            let kind = kind_code(resource.kind).ok_or("an unknown resource kind")?;
            // A listing names few elements, each found by its identity.
            let element = view
                .document()
                .descendants()
                .find(|node| view.identity_of(*node).ok() == Some(resource.element))
                .and_then(|node| view.external_node_of(node))
                .and_then(|external| TreeNode::try_from(external).ok())
                .map(|node| nodes::node_pointer(slot, node))
                .filter(|pointer| !pointer.is_null())
                .ok_or("a listed resource names no node of the tree")?;
            let text = |value: String| {
                CString::new(value).map_err(|_| "a listed URI holds a NUL octet".to_owned())
            };
            Ok(Listed {
                kind,
                element,
                through_retrieved: resource.through_retrieved,
                uri: resource.uri.map(text).transpose()?,
                key: text(resource.key)?,
            })
        })
        .collect()
}

/// Hands each of `listed` to `callback`; -1 after a report when it stops.
///
/// # Safety
/// `callback` is a callback of the caller taking `user_data`.
unsafe fn report_all(
    here: Here,
    listed: &[Listed],
    callback: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        *mut XmlNode,
        c_int,
        *const u8,
        *const u8,
    ) -> c_int,
    user_data: *mut c_void,
) -> c_int {
    for resource in listed {
        // SAFETY: the caller's callback with its data; the strings outlive
        // the call.
        let result = unsafe {
            callback(
                user_data,
                resource.kind,
                resource.element,
                c_int::from(resource.through_retrieved),
                resource
                    .uri
                    .as_ref()
                    .map_or(std::ptr::null(), |uri| uri.as_ptr().cast()),
                resource.key.as_ptr().cast(),
            )
        };
        if result < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"callback",
                &format!("ret={result}"),
            );
            return -1;
        }
    }
    0
}

/// Whether the URI types `enabled` (a context's `xmlSecTransformUriType`
/// mask) admit `uri`, as `xmlSecTransformCtxSetUri` checks when the
/// operation reads the element; false after its report. A listing reads no
/// element into the context, so it checks here.
pub(crate) fn uri_enabled(here: Here, enabled: std::ffi::c_uint, uri: &str) -> bool {
    let Ok(text) = CString::new(uri) else {
        errors::invalid_data(here, std::ptr::null(), "a URI holding a NUL octet");
        return false;
    };
    // SAFETY: a NUL-terminated URI.
    let admitted =
        unsafe { super::transforms::xmlSecTransformUriTypeCheck(enabled, text.as_ptr().cast()) };
    if admitted != 1 {
        errors::report(
            here,
            std::ptr::null(),
            std::ptr::null(),
            errors::R_INVALID_URI_TYPE,
            &format!("uri={uri}"),
        );
        return false;
    }
    true
}

/// The bytes supplied to the context whose slot is `slot`, if any.
///
/// # Safety
/// `slot` is null or a context's supplied slot.
pub(crate) unsafe fn supplied<'a>(slot: *mut c_void) -> Option<&'a Supplied> {
    // SAFETY: by the caller's contract, a map `add` boxed.
    unsafe { slot.cast::<Supplied>().as_ref() }
}

/// Drops the bytes supplied to the context whose slot is `slot`.
///
/// # Safety
/// `slot` holds null or a context's supplied map.
pub(crate) unsafe fn release(slot: &mut *mut c_void) {
    if !slot.is_null() {
        // SAFETY: the map `add` boxed, released once.
        drop(unsafe { Box::from_raw(slot.cast::<Supplied>()) });
        *slot = std::ptr::null_mut();
    }
}

/// Adds `size` bytes at `data` under `key` to the map behind `slot`.
///
/// # Safety
/// `slot` holds null or a context's supplied map; `key` is null or
/// NUL-terminated; `data` holds `size` bytes or `size` is 0.
unsafe fn add(
    here: Here,
    slot: &mut *mut c_void,
    key: *const u8,
    data: *const u8,
    size: usize,
) -> c_int {
    for (failed, expression) in [
        (key.is_null(), c"key != NULL"),
        (data.is_null() && size > 0, c"data != NULL"),
    ] {
        if failed {
            errors::assertion(here, expression);
            return -1;
        }
    }
    // SAFETY: `key` is NUL-terminated.
    let Ok(key) = unsafe { std::ffi::CStr::from_ptr(key.cast()) }.to_str() else {
        errors::invalid_data(here, std::ptr::null(), "a key that is not UTF-8");
        return -1;
    };
    let bytes = if size == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller's `size` bytes.
        unsafe { std::slice::from_raw_parts(data, size) }.to_vec()
    };
    if slot.is_null() {
        *slot = Box::into_raw(Box::<Supplied>::default()).cast();
    }
    // SAFETY: the map `add` boxed.
    let map = unsafe { &mut *slot.cast::<Supplied>() };
    map.insert(key.to_owned(), bytes);
    0
}

/// `xsDSigCtxListResources`: hands `callback` each external resource signing
/// the template `tmpl` with `ctx` reads and the context has no bytes for.
/// Returns 0, or -1 after a report.
///
/// # Safety
/// `ctx` is null or an initialized context; `tmpl` null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xsDSigCtxListResources(
    ctx: *mut XmlSecDSigCtx,
    tmpl: *mut XmlNode,
    callback: ResourceCallback,
    user_data: *mut c_void,
) -> c_int {
    contain(-1, || {
        let here = here!("xsDSigCtxListResources");
        // SAFETY: null or an initialized context.
        let Some(context) = (unsafe { ctx.as_mut() }) else {
            errors::assertion(here, c"dsigCtx != NULL");
            return -1;
        };
        let Some(callback) = callback else {
            errors::assertion(here, c"callback != NULL");
            return -1;
        };
        if tmpl.is_null() {
            errors::assertion(here, c"tmpl != NULL");
            return -1;
        }
        // SAFETY: a live node and an initialized context.
        let Some(listed) = (unsafe { super::xmldsig::process::signing_resources(context, tmpl) })
        else {
            return -1;
        };
        // SAFETY: the caller's callback.
        unsafe { report_all(here, &listed, callback, user_data) }
    })
}

/// `xsDSigCtxAddResource`: the bytes of the external resource `key` names
/// for the operations of `ctx`. Returns 0, or -1 after a report.
///
/// # Safety
/// `ctx` is null or an initialized context; `key` null or NUL-terminated;
/// `data` holds `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xsDSigCtxAddResource(
    ctx: *mut XmlSecDSigCtx,
    key: *const u8,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        let here = here!("xsDSigCtxAddResource");
        // SAFETY: null or an initialized context.
        let Some(context) = (unsafe { ctx.as_mut() }) else {
            errors::assertion(here, c"dsigCtx != NULL");
            return -1;
        };
        // SAFETY: the context's own slot and the caller's arguments.
        unsafe { add(here, &mut context.reserved1, key, data, size) }
    })
}

/// `xsEncCtxListResources`: hands `callback` each external resource
/// decrypting the `EncryptedData` element `node` with `ctx` reads and the
/// context has no bytes for. Returns 0, or -1 after a report.
///
/// # Safety
/// `ctx` is null or an initialized context; `node` null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xsEncCtxListResources(
    ctx: *mut XmlSecEncCtx,
    node: *mut XmlNode,
    callback: ResourceCallback,
    user_data: *mut c_void,
) -> c_int {
    contain(-1, || {
        let here = here!("xsEncCtxListResources");
        // SAFETY: null or an initialized context.
        let Some(context) = (unsafe { ctx.as_mut() }) else {
            errors::assertion(here, c"encCtx != NULL");
            return -1;
        };
        let Some(callback) = callback else {
            errors::assertion(here, c"callback != NULL");
            return -1;
        };
        if node.is_null() {
            errors::assertion(here, c"node != NULL");
            return -1;
        }
        // SAFETY: a live node and an initialized context.
        let Some(listed) = (unsafe { super::xmlenc::process::decryption_resources(context, node) })
        else {
            return -1;
        };
        // SAFETY: the caller's callback.
        unsafe { report_all(here, &listed, callback, user_data) }
    })
}

/// `xsEncCtxAddResource`: the bytes of the external resource `key` names
/// for the decryptions of `ctx`. Returns 0, or -1 after a report.
///
/// # Safety
/// `ctx` is null or an initialized context; `key` null or NUL-terminated;
/// `data` holds `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xsEncCtxAddResource(
    ctx: *mut XmlSecEncCtx,
    key: *const u8,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        let here = here!("xsEncCtxAddResource");
        // SAFETY: null or an initialized context.
        let Some(context) = (unsafe { ctx.as_mut() }) else {
            errors::assertion(here, c"encCtx != NULL");
            return -1;
        };
        // SAFETY: the context's own slot and the caller's arguments.
        unsafe { add(here, &mut context.reserved1, key, data, size) }
    })
}

/// The supplied bytes of `document`'s resources as the core takes them,
/// beside `read`, the ones the input callbacks gave: a key the caller
/// supplied keeps the caller's bytes. The supplied map is lent as is when
/// the callbacks gave nothing; it stays the context's for later operations,
/// so a mixed set copies the supplied bytes into the operation's map.
pub(crate) fn with_supplied(
    mut read: Supplied,
    supplied: Option<&Supplied>,
) -> std::borrow::Cow<'_, Supplied> {
    match supplied {
        Some(supplied) if read.is_empty() => std::borrow::Cow::Borrowed(supplied),
        Some(supplied) => {
            for (key, bytes) in supplied {
                read.insert(key.clone(), bytes.clone());
            }
            std::borrow::Cow::Owned(read)
        }
        None => std::borrow::Cow::Owned(read),
    }
}
