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
            let element = view
                .node_of_identity(resource.element)
                .ok()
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

/// What a context's supplied slot holds: the bytes, and whether an
/// operation reads them now. A callback of that operation may reenter the
/// library with the context, so the map is never changed or freed while it
/// is read.
struct SuppliedSlot {
    map: Supplied,
    /// The operations of the context reading the map now.
    readers: std::cell::Cell<usize>,
    /// The context released the bytes while an operation read them: the
    /// last reader frees them.
    released: std::cell::Cell<bool>,
}

/// An operation's reading of a context's supplied bytes: the map stays as
/// it is until the reading ends.
pub(crate) struct Reading {
    slot: std::ptr::NonNull<SuppliedSlot>,
}

impl Reading {
    /// The bytes, for as long as the reading lasts.
    pub(crate) fn map(&self) -> &Supplied {
        // SAFETY: a live slot, neither changed nor freed while read.
        unsafe { &self.slot.as_ref().map }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        // SAFETY: a live slot; the last reader of a released one frees it.
        unsafe {
            let slot = self.slot.as_ref();
            let readers = slot.readers.get() - 1;
            slot.readers.set(readers);
            if readers == 0 && slot.released.get() {
                drop(Box::from_raw(self.slot.as_ptr()));
            }
        }
    }
}

/// The bytes a caller added to the context an operation runs on, handed with
/// the operation's state to the runs it drives, nested `KeyInfo` work
/// included, which take them in place of the input callbacks.
#[derive(Clone, Copy)]
pub(crate) struct SuppliedBytes {
    map: std::ptr::NonNull<Supplied>,
    /// The core's reservation of the bytes the operation has not read yet,
    /// when the operation runs its chains in parts.
    reservation: Option<std::ptr::NonNull<xml_sec::xmldsig::SuppliedReservation>>,
}

impl SuppliedBytes {
    /// The bytes `reading` reads, for runs of the operation holding it.
    pub(crate) fn of(reading: &Reading) -> Self {
        Self {
            map: std::ptr::NonNull::from(reading.map()),
            reservation: None,
        }
    }

    /// The bytes of `map`, which outlives every use of them.
    #[cfg(test)]
    pub(crate) fn of_map(map: &Supplied) -> Self {
        Self {
            map: std::ptr::NonNull::from(map),
            reservation: None,
        }
    }

    /// The bytes of `map` with the core's `reservation` of them, both
    /// outliving every use.
    #[cfg(test)]
    pub(crate) fn of_map_reserved(
        map: &Supplied,
        reservation: &xml_sec::xmldsig::SuppliedReservation,
    ) -> Self {
        Self {
            map: std::ptr::NonNull::from(map),
            reservation: Some(std::ptr::NonNull::from(reservation)),
        }
    }

    /// The bytes.
    ///
    /// # Safety
    /// The operation that handed them on still holds its reading.
    pub(crate) unsafe fn map<'a>(self) -> &'a Supplied {
        // SAFETY: by the caller's contract.
        unsafe { self.map.as_ref() }
    }

    /// The core's reservation of the bytes the operation has not read yet.
    ///
    /// # Safety
    /// The operation that handed them on still holds its reading.
    pub(crate) unsafe fn reservation<'a>(
        self,
    ) -> Option<&'a xml_sec::xmldsig::SuppliedReservation> {
        // SAFETY: by the caller's contract; the operation owns the
        // reservation for as long as it holds its reading.
        self.reservation
            .map(|reservation| unsafe { reservation.as_ref() })
    }
}

/// An operation's hold on its context's supplied bytes: the context takes no
/// bytes until it ends, and its runs see the bytes it handed them until then.
pub(crate) struct Handed {
    _reading: Reading,
    /// The core's reservation of the bytes, which the runs point at.
    _reservation: Option<Box<xml_sec::xmldsig::SuppliedReservation>>,
    transforms: *mut super::transforms::ctx::XmlSecTransformCtx,
    /// The operation handed its runs bytes of its own.
    installed: bool,
    /// What the runs saw before, restored when the operation ends: the bytes
    /// of an enclosing operation, or none.
    previous: Option<SuppliedBytes>,
}

impl Drop for Handed {
    fn drop(&mut self) {
        // SAFETY: the operation's own chain context outlives the operation;
        // a run already forgotten holds nothing to restore.
        unsafe {
            if self.installed && !(*self.transforms).reserved0.is_null() {
                super::transforms::ctx::run_budget(self.transforms).supplied = self.previous;
            }
        }
    }
}

/// Starts an operation of the context whose slot is `slot` and whose chain
/// context is `transforms`: the context takes no bytes until the operation
/// ends, whether or not it holds any now, and the bytes it holds are handed
/// to its runs, nested `KeyInfo` work included, which take them in place of
/// the input callbacks. A context holding none leaves its runs the bytes an
/// enclosing operation handed them (an `EncryptedKey` its `KeyInfo` context
/// decrypts). The operation holds the result until it ends.
///
/// # Safety
/// `slot` holds null or a context's supplied slot; `transforms` is an
/// initialized context that outlives the result.
#[expect(
    clippy::expect_used,
    reason = "ensure_slot has just found or boxed the slot, so it holds a reading"
)]
pub(crate) unsafe fn hand_to_run(
    slot: &mut *mut c_void,
    transforms: *mut super::transforms::ctx::XmlSecTransformCtx,
) -> Handed {
    let held = ensure_slot(slot);
    // SAFETY: a slot `ensure_slot` boxed or found.
    let reading = unsafe { supplied(held) }.expect("the slot exists");
    let installed = !reading.map().is_empty();
    // The core reserves the bytes from the operation's total; a run reading
    // one releases it, so a stylesheet reads within what the rest leave.
    let reservation = installed.then(|| {
        Box::new(xml_sec::xmldsig::SuppliedReservation::reserving(
            reading.map(),
        ))
    });
    let previous = reservation.as_ref().and_then(|reservation| {
        // SAFETY: by the caller's contract.
        let run = unsafe { super::transforms::ctx::run_budget(transforms) };
        run.supplied.replace(SuppliedBytes {
            reservation: Some(std::ptr::NonNull::from(&**reservation)),
            ..SuppliedBytes::of(&reading)
        })
    });
    Handed {
        _reading: reading,
        _reservation: reservation,
        transforms,
        installed,
        previous,
    }
}

/// The slot `slot` holds, boxed empty when it holds none.
fn ensure_slot(slot: &mut *mut c_void) -> *mut c_void {
    if slot.is_null() {
        *slot = Box::into_raw(Box::new(SuppliedSlot {
            map: Supplied::new(),
            readers: std::cell::Cell::new(0),
            released: std::cell::Cell::new(false),
        }))
        .cast();
    }
    *slot
}

/// The bytes supplied to the context whose slot is `slot`, read until the
/// returned reading ends; `None` when nothing was supplied.
///
/// # Safety
/// `slot` is null or a context's supplied slot.
pub(crate) unsafe fn supplied(slot: *mut c_void) -> Option<Reading> {
    let slot = std::ptr::NonNull::new(slot.cast::<SuppliedSlot>())?;
    // SAFETY: by the caller's contract, a slot `add` boxed.
    let readers = unsafe { &slot.as_ref().readers };
    readers.set(readers.get() + 1);
    Some(Reading { slot })
}

/// Releases the bytes supplied to the context whose slot is `slot`; an
/// operation still reading them frees them when it ends.
///
/// # Safety
/// `slot` holds null or a context's supplied slot.
pub(crate) unsafe fn release(slot: &mut *mut c_void) {
    let Some(held) = std::ptr::NonNull::new(slot.cast::<SuppliedSlot>()) else {
        return;
    };
    *slot = std::ptr::null_mut();
    // SAFETY: the slot `add` boxed, released once by its context.
    unsafe {
        if held.as_ref().readers.get() == 0 {
            drop(Box::from_raw(held.as_ptr()));
        } else {
            held.as_ref().released.set(true);
        }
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
    // SAFETY: null or a slot `add` boxed.
    if let Some(held) = unsafe { slot.cast::<SuppliedSlot>().as_ref() }
        && held.readers.get() > 0
    {
        // A callback of the context's running operation: the operation
        // reads the bytes it started with.
        errors::report(
            here,
            std::ptr::null(),
            std::ptr::null(),
            errors::R_INVALID_STATUS,
            "an operation of the context reads its resources",
        );
        return -1;
    }
    let bytes = if size == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller's `size` bytes.
        unsafe { std::slice::from_raw_parts(data, size) }.to_vec()
    };
    // SAFETY: the slot `ensure_slot` boxed or found, read by no operation.
    let held = unsafe { &mut *ensure_slot(slot).cast::<SuppliedSlot>() };
    held.map.insert(key.to_owned(), bytes);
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
        let slot = &mut context.key_info_write_ctx.key_req.reserved2;
        // SAFETY: the context's own slot and the caller's arguments.
        unsafe { add(here, slot, key, data, size) }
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
