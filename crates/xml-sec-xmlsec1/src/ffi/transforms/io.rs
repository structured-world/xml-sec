//! `xmlsec/io.h` and the libxml2 I/O buffers over transforms and buffers.
//!
//! The process-global list of input callbacks keeps libxmlsec1's order and
//! lifetime: the caller registers callbacks during initialization and the
//! input-URI transform reads a URI through the most recently registered set
//! that matches it. The library registers no callbacks of its own, so it
//! reads no resource the caller does not read for it; every read is bounded
//! by the policy's external-resource budgets.
//!
//! Writing to an output buffer over a transform pushes binary data into it
//! (or appends it to a buffer); reading from an input buffer pops it.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr::NonNull;

use xml_sec::xmldsig::UriTypeSet;

use super::super::buffer::{XmlSecBuffer, xmlSecBufferAppend};
use super::super::errors::{self, check, here};
use super::super::list::{
    XmlSecPtrList, XmlSecPtrListKlass, xmlSecPtrListAdd, xmlSecPtrListEmpty, xmlSecPtrListFinalize,
};
use super::super::{contain, free, malloc, policy};
use super::builtin::klass;
use super::ctx::{Limit, charge, run_budget, run_scope};
use super::{
    DATA_BIN, Global, MODE_POP, MODE_PUSH, WithContext, XmlSecTransform, XmlSecTransformCtx,
    XmlSecTransformKlass, context_or, valid, xmlSecTransformGetDataType, xmlSecTransformPopBin,
    xmlSecTransformPushBin, zero_list,
};

#[cfg(test)]
mod tests;

/// libxml2's `xmlInputMatchCallback`.
pub(crate) type MatchCallback = Option<unsafe extern "C" fn(*const c_char) -> c_int>;
/// libxml2's `xmlInputOpenCallback`.
pub(crate) type OpenCallback = Option<unsafe extern "C" fn(*const c_char) -> *mut c_void>;
/// libxml2's `xmlInputReadCallback`.
pub(crate) type ReadCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int>;
/// libxml2's `xmlInputCloseCallback`.
pub(crate) type CloseCallback = Option<unsafe extern "C" fn(*mut c_void) -> c_int>;

/// One registered set of input callbacks.
#[derive(Clone, Copy)]
struct IoCallbacks {
    matches: unsafe extern "C" fn(*const c_char) -> c_int,
    open: OpenCallback,
    read: ReadCallback,
    close: CloseCallback,
}

unsafe extern "C" fn destroy_callbacks(item: *mut c_void) {
    if !item.is_null() {
        // SAFETY: every item of the callback list is a leaked `IoCallbacks`.
        drop(unsafe { Box::from_raw(item.cast::<IoCallbacks>()) });
    }
}

static IO_CALLBACK_LIST: XmlSecPtrListKlass = XmlSecPtrListKlass {
    name: c"io-callbacks-list".as_ptr().cast(),
    duplicate_item: None,
    destroy_item: Some(destroy_callbacks),
    debug_dump_item: None,
    debug_xml_dump_item: None,
};

/// The registered input callbacks, oldest first.
static IO_CALLBACKS: Global<XmlSecPtrList> = Global::new(zero_list());

/// `xmlSecIOInit`: an empty callback list with the default callbacks, of
/// which there are none.
///
/// # Safety
/// Called during initialization, while nothing reads the list.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecIOInit() -> c_int {
    contain(-1, || {
        let here = here!("xmlSecIOInit");
        // SAFETY: the list has a fixed address and is not in use.
        if unsafe {
            crate::ffi::list::initialize_registry(IO_CALLBACKS.get(), &raw const IO_CALLBACK_LIST)
        } < 0
        {
            errors::internal(here, std::ptr::null(), c"xmlSecPtrListInitialize");
            return -1;
        }
        // SAFETY: registering during initialization.
        if unsafe { xmlSecIORegisterDefaultCallbacks() } < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecIORegisterDefaultCallbacks");
            // Leaves nothing half initialized.
            // SAFETY: still during initialization.
            unsafe { xmlSecIOShutdown() };
            return -1;
        }
        0
    })
}

/// Whether the callback list is initialized and not shut down.
fn callbacks_live() -> bool {
    // SAFETY: the list has a fixed address; its klass pointer is plain data.
    std::ptr::eq(
        unsafe { (*IO_CALLBACKS.get()).id },
        &raw const IO_CALLBACK_LIST,
    )
}

/// `xmlSecIOShutdown`: releases every registered set; nothing to release
/// before initialization or after a shutdown.
///
/// # Safety
/// Called during shutdown, while nothing reads the list.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecIOShutdown() {
    contain((), || {
        if callbacks_live() {
            // SAFETY: the list has a fixed address and is not in use.
            unsafe { xmlSecPtrListFinalize(IO_CALLBACKS.get()) };
        }
    });
}

/// `xmlSecIOCleanupCallbacks`: removes every registered set, when the list
/// is live.
///
/// # Safety
/// As for [`xmlSecIOShutdown`]; an open input-URI transform keeps its own
/// copy of the set it opened with.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecIOCleanupCallbacks() {
    contain((), || {
        if callbacks_live() {
            // SAFETY: the list has a fixed address and is not in use.
            unsafe { xmlSecPtrListEmpty(IO_CALLBACKS.get()) };
        }
    });
}

/// `xmlSecIORegisterDefaultCallbacks`: libxmlsec1 registers file, HTTP and
/// FTP readers here; this library reads no resource itself, so it registers
/// none and the caller's own callbacks are the only way a URI is read.
///
/// # Safety
/// Callable during initialization.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecIORegisterDefaultCallbacks() -> c_int {
    0
}

/// `xmlSecIORegisterCallbacks`: adds a set of input callbacks, which takes
/// precedence over every set registered before it.
///
/// # Safety
/// Called during initialization; the callbacks are null or functions of
/// their signatures, callable while they stay registered.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecIORegisterCallbacks(
    matches: MatchCallback,
    open: OpenCallback,
    read: ReadCallback,
    close: CloseCallback,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecIORegisterCallbacks");
        // Every callback is required, as libxmlsec1 asserts: a set that
        // opens a resource must read and close it too.
        let Some(matches) = matches else {
            errors::assertion(here, c"matchFunc != NULL");
            return -1;
        };
        for (missing, assertion) in [
            (open.is_none(), c"openFunc != NULL"),
            (read.is_none(), c"readFunc != NULL"),
            (close.is_none(), c"closeFunc != NULL"),
        ] {
            if missing {
                errors::assertion(here, assertion);
                return -1;
            }
        }
        let item = Box::into_raw(Box::new(IoCallbacks {
            matches,
            open,
            read,
            close,
        }));
        // SAFETY: the list has a fixed address; it owns the item from here.
        if unsafe { xmlSecPtrListAdd(IO_CALLBACKS.get(), item.cast()) } < 0 {
            errors::internal(
                here!("xmlSecIORegisterCallbacks"),
                std::ptr::null(),
                c"xmlSecPtrListAdd",
            );
            // SAFETY: the list did not take the item.
            unsafe { destroy_callbacks(item.cast()) };
            return -1;
        }
        0
    })
}

/// The registered sets whose match callback accepts `uri`, the most recently
/// registered first; `None` ends the walk on a broken list, as
/// `xmlSecIOCallbackPtrListFind` reports it.
///
/// # Safety
/// `uri` is NUL-terminated; the list is initialized and not changed while
/// the walk runs.
unsafe fn matching_callbacks(uri: *const c_char) -> impl Iterator<Item = *mut IoCallbacks> {
    let here = here!("xmlSecIOCallbackPtrListFind");
    // SAFETY: the list has a fixed address.
    let list = unsafe { &*IO_CALLBACKS.get() };
    let items: &[*mut IoCallbacks] = if !std::ptr::eq(list.id, &raw const IO_CALLBACK_LIST) {
        errors::assertion(
            here,
            c"xmlSecPtrListCheckId(list, xmlSecIOCallbackPtrListId)",
        );
        &[]
    } else if list.used == 0 || list.data.is_null() {
        &[]
    } else {
        // SAFETY: a list's first `used` items are its entries.
        unsafe { std::slice::from_raw_parts(list.data.cast(), list.used) }
    };
    items
        .iter()
        .rev()
        .map_while(move |&item| {
            // SAFETY: the list holds the sets `xmlSecIORegisterCallbacks` made.
            if unsafe { item.as_ref() }.is_none() {
                errors::assertion(here, c"callbacks != NULL");
                return None;
            }
            Some(item)
        })
        // SAFETY: a non-null set of the list; the caller's match callback,
        // given a NUL-terminated URI.
        .filter(move |&item| unsafe { ((*item).matches)(uri) } != 0)
}

/// The most recently registered set whose match callback accepts `uri`.
///
/// # Safety
/// `uri` is NUL-terminated; the list is initialized.
unsafe fn find_callbacks(uri: *const c_char) -> *mut IoCallbacks {
    // SAFETY: by the caller's contract.
    unsafe { matching_callbacks(uri) }
        .next()
        .unwrap_or(std::ptr::null_mut())
}

/// The octets of `uri` read through the most recently registered callbacks
/// that match and open it, at most `most` and one more, so a longer resource
/// shows as longer without being read to its end. A matching set whose open
/// fails yields to the next one, as libxml2's loader (which libxslt reads
/// through) tries them; `Err` with the octets transferred before it failed
/// when none opens or a read fails, as that loader then loads nothing.
///
/// # Safety
/// Called while the callback list is not changed (libxmlsec1 registers
/// callbacks only during initialization).
pub(crate) unsafe fn read_bounded(uri: &str, most: usize) -> Result<Vec<u8>, usize> {
    if !callbacks_live() {
        return Err(0);
    }
    let text = std::ffi::CString::new(uri).map_err(|_| 0usize)?;
    // SAFETY: a NUL-terminated URI over the unchanged list. An opened set is
    // a registered one, copied so a later change of the list leaves this
    // read alone; registration requires every callback.
    let (read, close, context) = unsafe { matching_callbacks(text.as_ptr()) }
        .find_map(|item| {
            // SAFETY: a non-null set of the list.
            let set = unsafe { *item };
            let (Some(open), Some(read), Some(close)) = (set.open, set.read, set.close) else {
                return None;
            };
            // SAFETY: the caller's open callback, given the NUL-terminated URI.
            let context = unsafe { open(text.as_ptr()) };
            (!context.is_null()).then_some((read, close, context))
        })
        .ok_or(0usize)?;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let outcome = loop {
        if bytes.len() > most {
            break Some(());
        }
        // `bytes.len() <= most`, so the sum is at most `most + 1` octets
        // still wanted and at most the chunk, without overflow.
        let wanted = (most - bytes.len()).min(chunk.len() - 1) + 1;
        // At most the chunk's 4096 octets.
        let Ok(len) = c_int::try_from(wanted) else {
            break None;
        };
        // SAFETY: the caller's read callback with its context and `wanted`
        // writable octets.
        let got = unsafe { read(context, chunk.as_mut_ptr().cast(), len) };
        match usize::try_from(got) {
            Ok(0) => break Some(()),
            Ok(got) if got <= wanted => bytes.extend_from_slice(&chunk[..got]),
            // A negative count is the callback's failure; a count past what
            // was asked for is a broken one.
            _ => break None,
        }
    };
    // SAFETY: the context the open callback returned, closed once. Its
    // failure loses no octet already read.
    unsafe { close(context) };
    match outcome {
        Some(()) => Ok(bytes),
        None => Err(bytes.len()),
    }
}

/// The state of an input-URI transform: its own copy of the callbacks
/// reading its resource (the registered set may be removed while it is
/// open), their context, and the octets read from it so far.
#[repr(C)]
struct InputUri {
    callbacks: *mut IoCallbacks,
    context: *mut c_void,
    read: usize,
}

static INPUT_URI: XmlSecTransformKlass = XmlSecTransformKlass {
    initialize: Some(input_uri_initialize),
    finalize: Some(input_uri_finalize),
    pop_bin: Some(input_uri_pop_bin),
    ..klass(
        size_of::<WithContext<InputUri>>(),
        c"input-uri".as_ptr().cast(),
        std::ptr::null(),
        0,
    )
};

/// The URI input klass.
pub(crate) fn input_uri() -> *const XmlSecTransformKlass {
    &raw const INPUT_URI
}

/// `xmlSecTransformInputURIGetKlass`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformInputURIGetKlass() -> *const XmlSecTransformKlass {
    input_uri()
}

/// The state of the input-URI transform `$transform`, after libxmlsec1's
/// assertion inside the entry point `$func`, or `$ret` (nothing, without
/// `$ret`).
macro_rules! input_uri_or {
    ($transform:expr, $func:literal $(, $ret:expr)?) => {
        context_or!(
            $transform,
            InputUri,
            input_uri(),
            $func,
            c"xmlSecTransformCheckId(transform, xmlSecTransformInputURIId)"
            $(, $ret)?
        )
    };
}

/// Whether the reference URI permission `references` admits the class of
/// `uri` (empty, same-document or external); the class depends only on the
/// first octet, so a lossy reading of other octets cannot change it.
fn admits(references: UriTypeSet, uri: &[u8]) -> bool {
    references.allows(&String::from_utf8_lossy(uri))
}

/// `xmlSecTransformInputURIOpen`: opens `uri`, as given, through the most
/// recently registered callbacks that match it; the open callback interprets
/// any escapes. The policy's reference URI permission decides first whether
/// the URI's class may be read at all. A failed open leaves the transform
/// unopened.
///
/// # Safety
/// `transform` is null or a valid transform; `uri` is null or
/// NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformInputURIOpen(
    transform: *mut XmlSecTransform,
    uri: *const u8,
) -> c_int {
    // SAFETY: by the caller's contract.
    unsafe { open(transform, uri, None) }
}

/// [`xmlSecTransformInputURIOpen`] admitting the URI classes `classes` the
/// run that opens it grants, or the current policy's reference classes for a
/// caller outside a run.
///
/// # Safety
/// As for [`xmlSecTransformInputURIOpen`].
pub(crate) unsafe fn open(
    transform: *mut XmlSecTransform,
    uri: *const u8,
    classes: Option<UriTypeSet>,
) -> c_int {
    contain(-1, || {
        let state = input_uri_or!(transform, "xmlSecTransformInputURIOpen", -1);
        check!(
            !uri.is_null(),
            "xmlSecTransformInputURIOpen",
            c"uri != NULL",
            -1
        );
        check!(
            state.callbacks.is_null(),
            "xmlSecTransformInputURIOpen",
            c"ctx->clbks == NULL",
            -1
        );
        check!(
            state.context.is_null(),
            "xmlSecTransformInputURIOpen",
            c"ctx->clbksCtx == NULL",
            -1
        );
        // SAFETY: `uri` is NUL-terminated.
        let text = unsafe { CStr::from_ptr(uri.cast()) }.to_bytes();
        let here = here!("xmlSecTransformInputURIOpen");
        let Some(classes) =
            classes.or_else(|| policy::verification_at(here).map(|policy| policy.uris.references))
        else {
            return -1;
        };
        if !admits(classes, text) {
            errors::uri_refused(here, c"input-uri".as_ptr(), text);
            return -1;
        }
        let shown = String::from_utf8_lossy(text);
        let io_failed = |message: String| {
            errors::report(
                here,
                c"input-uri".as_ptr(),
                std::ptr::null(),
                errors::R_IO_FAILED,
                &message,
            );
        };
        // SAFETY: `uri` is NUL-terminated; a found set is a registered one.
        let Some(found) = (unsafe { find_callbacks(uri.cast()).as_ref() }) else {
            io_failed(format!("no matching handler for URI='{shown}'"));
            return -1;
        };
        // Registration requires every callback.
        let Some(open) = found.open else {
            errors::assertion(here, c"callbacks->opencallback != NULL");
            return -1;
        };
        let callbacks = *found;
        // SAFETY: the caller's open callback, given the NUL-terminated URI.
        let context = unsafe { open(uri.cast()) };
        // The caller's callback failing is an I/O failure, as libxmlsec1
        // reports it.
        if context.is_null() {
            errors::report(
                here,
                c"input-uri".as_ptr(),
                std::ptr::null(),
                errors::R_IO_FAILED,
                &format!("ctx->clbks->opencallback failed; uri='{shown}'"),
            );
            return -1;
        }
        state.callbacks = Box::into_raw(Box::new(callbacks));
        state.context = context;
        state.read = 0;
        0
    })
}

/// Bytes the caller added for a resource, read in place of its callbacks.
struct AddedResource {
    data: *const u8,
    len: usize,
    sent: usize,
    /// The operation's reservation of the bytes and their key, released at
    /// the first read: a run that fails before it read nothing and leaves
    /// them reserved.
    reserved: Option<(NonNull<xml_sec::xmldsig::SuppliedReservation>, String)>,
}

/// The reservation of bytes the caller added, and the key it holds them
/// under, which their first read releases.
pub(crate) struct AddedReservation<'a> {
    pub(crate) reservation: &'a xml_sec::xmldsig::SuppliedReservation,
    pub(crate) key: String,
}

unsafe extern "C" fn added_matches(_uri: *const c_char) -> c_int {
    0
}

unsafe extern "C" fn added_read(context: *mut c_void, buffer: *mut c_char, len: c_int) -> c_int {
    // SAFETY: the resource `open_bytes` boxed, its bytes live while the
    // operation that added them reads them.
    let resource = unsafe { &mut *context.cast::<AddedResource>() };
    // The bytes are read from here, so their room leaves the reservation
    // before the transforms after the read run over them.
    if let Some((reservation, key)) = resource.reserved.take() {
        // SAFETY: the operation that added the bytes holds the reservation
        // while it reads them.
        unsafe { reservation.as_ref() }.release(&key);
    }
    let wanted = usize::try_from(len).unwrap_or(0);
    let count = (resource.len - resource.sent).min(wanted);
    // SAFETY: `count` bytes of the resource and of the caller's buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(resource.data.add(resource.sent), buffer.cast(), count);
    }
    resource.sent += count;
    // At most `len`, a `c_int`.
    c_int::try_from(count).unwrap_or(0)
}

unsafe extern "C" fn added_close(context: *mut c_void) -> c_int {
    // SAFETY: the resource `open_bytes` boxed, closed once.
    drop(unsafe { Box::from_raw(context.cast::<AddedResource>()) });
    0
}

/// [`open`] over `bytes`, which the caller added for `uri`, in place of the
/// callbacks: the URI is admitted under `classes` as an opened one is, and
/// the bytes are read within the same per-resource and per-run limits. The
/// first read releases them from `reserved`, the operation's reservation.
///
/// # Safety
/// As for [`open`]; `bytes` and `reserved` live until the transform is
/// closed.
pub(crate) unsafe fn open_bytes(
    transform: *mut XmlSecTransform,
    uri: *const u8,
    classes: UriTypeSet,
    bytes: &[u8],
    reserved: Option<AddedReservation<'_>>,
) -> c_int {
    contain(-1, || {
        let state = input_uri_or!(transform, "xmlSecTransformInputURIOpen", -1);
        check!(
            !uri.is_null(),
            "xmlSecTransformInputURIOpen",
            c"uri != NULL",
            -1
        );
        check!(
            state.callbacks.is_null(),
            "xmlSecTransformInputURIOpen",
            c"ctx->clbks == NULL",
            -1
        );
        // SAFETY: `uri` is NUL-terminated.
        let text = unsafe { CStr::from_ptr(uri.cast()) }.to_bytes();
        let here = here!("xmlSecTransformInputURIOpen");
        if !admits(classes, text) {
            errors::uri_refused(here, c"input-uri".as_ptr(), text);
            return -1;
        }
        state.context = Box::into_raw(Box::new(AddedResource {
            data: bytes.as_ptr(),
            len: bytes.len(),
            sent: 0,
            reserved: reserved.map(|reserved| (NonNull::from(reserved.reservation), reserved.key)),
        }))
        .cast();
        state.callbacks = Box::into_raw(Box::new(IoCallbacks {
            matches: added_matches,
            open: None,
            read: Some(added_read),
            close: Some(added_close),
        }));
        state.read = 0;
        0
    })
}

/// `xmlSecTransformInputURIClose`: closes the resource, when it is open and
/// its callbacks can close it, and resets the transform to unopened; -1 when
/// the close callback fails, the resource then being the caller's to release.
///
/// # Safety
/// `transform` is null or a valid transform.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformInputURIClose(
    transform: *mut XmlSecTransform,
) -> c_int {
    contain(-1, || {
        let state = input_uri_or!(transform, "xmlSecTransformInputURIClose", -1);
        let mut result = 0;
        // SAFETY: the transform's own copy of the set it opened with.
        let set = unsafe { state.callbacks.as_ref() }.filter(|_| !state.context.is_null());
        // Registration requires every callback.
        if set.is_some_and(|set| set.close.is_none()) {
            errors::assertion(
                here!("xmlSecTransformInputURIClose"),
                c"ctx->clbks->closecallback != NULL",
            );
            return -1;
        }
        if let Some(close) = set.and_then(|set| set.close)
            // SAFETY: the context the open callback returned.
            && unsafe { close(state.context) } != 0
        {
            errors::report(
                here!("xmlSecTransformInputURIClose"),
                c"input-uri".as_ptr(),
                std::ptr::null(),
                errors::R_IO_FAILED,
                "ctx->clbks->closecallback failed",
            );
            result = -1;
        }
        state.context = std::ptr::null_mut();
        state.read = 0;
        if !state.callbacks.is_null() {
            // SAFETY: the copy `open` leaked.
            drop(unsafe { Box::from_raw(state.callbacks) });
            state.callbacks = std::ptr::null_mut();
        }
        result
    })
}

unsafe extern "C" fn input_uri_initialize(transform: *mut XmlSecTransform) -> c_int {
    let state = input_uri_or!(transform, "xmlSecTransformInputURIInitialize", -1);
    *state = InputUri {
        callbacks: std::ptr::null_mut(),
        context: std::ptr::null_mut(),
        read: 0,
    };
    0
}

unsafe extern "C" fn input_uri_finalize(transform: *mut XmlSecTransform) {
    let state = input_uri_or!(transform, "xmlSecTransformInputURIFinalize");
    // SAFETY: an input-URI transform being destroyed.
    let closed = unsafe { xmlSecTransformInputURIClose(transform) };
    if closed < 0 {
        // The resource stays the caller's to release.
        errors::internal_with(
            here!("xmlSecTransformInputURIFinalize"),
            c"input-uri".as_ptr(),
            c"xmlSecTransformInputURIClose",
            &format!("ret={closed}"),
        );
        return;
    }
    *state = InputUri {
        callbacks: std::ptr::null_mut(),
        context: std::ptr::null_mut(),
        read: 0,
    };
}

/// Reads the next octets of the resource through the caller's read
/// callback, within the policy's per-resource and per-run external-resource
/// budgets: a read asks for at most one octet more than both still allow,
/// so the resource cannot make the run read past them unnoticed.
unsafe extern "C" fn input_uri_pop_bin(
    transform: *mut XmlSecTransform,
    data: *mut u8,
    max_size: usize,
    size: *mut usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let state = input_uri_or!(transform, "xmlSecTransformInputURIPopBin", -1);
    check!(
        !data.is_null(),
        "xmlSecTransformInputURIPopBin",
        c"data != NULL",
        -1
    );
    check!(
        !size.is_null(),
        "xmlSecTransformInputURIPopBin",
        c"dataSize != NULL",
        -1
    );
    check!(
        !ctx.is_null(),
        "xmlSecTransformInputURIPopBin",
        c"transformCtx != NULL",
        -1
    );
    let here = here!("xmlSecTransformInputURIPopBin");
    let name = c"input-uri".as_ptr();
    // No data until a read gives some, on every failure path below too, as
    // libxmlsec1 clears it first.
    // SAFETY: `size` is writable.
    unsafe { size.write(0) };
    // SAFETY: the set the transform opened with, while registered.
    let Some(set) = (unsafe { state.callbacks.as_ref() }).filter(|_| !state.context.is_null())
    else {
        // A transform that never opened its URI has no data, not an empty
        // resource: libxmlsec1 fails the read rather than end the input.
        errors::other(
            here,
            errors::R_INVALID_OPERATION,
            name,
            Some("uri is not open"),
        );
        return -1;
    };
    // Registration requires every callback.
    let Some(read) = set.read else {
        errors::assertion(here, c"ctx->clbks->readcallback != NULL");
        return -1;
    };
    // SAFETY: an initialized context.
    let Some((pinned, served)) = (unsafe { run_scope(ctx, here) }) else {
        return -1;
    };
    let resources = pinned.of(served).resources();
    // libxmlsec1 fails a URI once the octets read from it exceed the
    // context's `uriReadBytesLimit` (0 disables it): a resource of exactly
    // the limit is accepted, except that its counter saturating at the
    // largest size fails too, so that limit gives one octet less. A context
    // limit only narrows the policy's per-resource one.
    // SAFETY: an initialized context.
    let limit = unsafe { (*ctx).uri_read_bytes_limit };
    let narrowed = (limit != 0)
        .then(|| limit.min(usize::MAX - 1))
        .filter(|most| *most < resources.max_external_resource_bytes);
    // SAFETY: the context's run budget.
    let budget = unsafe { run_budget(ctx) };
    let per_resource = Limit {
        name: if narrowed.is_some() {
            "uriReadBytesLimit"
        } else {
            "max_external_resource_bytes"
        },
        max: narrowed.unwrap_or(resources.max_external_resource_bytes),
    };
    let per_run = Limit {
        name: "max_external_resource_total_bytes",
        max: resources.max_external_resource_total_bytes,
    };
    // The run may start past the aggregate limit, having taken what an
    // earlier part of its operation (a key read) spent under that part's own
    // limits; this resource may stand past its own once the caller lowers
    // the context's limit between reads. Either is a refusal.
    let Some(left) = per_run.max.checked_sub(budget.external_resources) else {
        errors::limit_exceeded(here, name, per_run.name, per_run.max);
        budget.refused_by.get_or_insert(per_run);
        return -1;
    };
    let Some(left_here) = per_resource.max.checked_sub(state.read) else {
        errors::limit_exceeded(here, name, per_resource.name, per_resource.max);
        budget.refused_by.get_or_insert(per_resource);
        return -1;
    };
    let allowance = left_here.min(left);
    let wanted = allowance
        .checked_add(1)
        .map_or(max_size, |room| room.min(max_size));
    let Ok(len) = c_int::try_from(wanted) else {
        errors::size_to_int_impossible(here, wanted);
        return -1;
    };
    // SAFETY: the caller's read callback with its context and `wanted`
    // writable bytes at `data`.
    let got = unsafe { read(state.context, data.cast(), len) };
    let Ok(got) = usize::try_from(got) else {
        errors::internal(here, name, c"ctx->clbks->readcallback");
        return -1;
    };
    if got > wanted {
        errors::invalid_data(
            here,
            name,
            &format!("the read callback returned {got} bytes for {wanted}"),
        );
        return -1;
    }
    if charge(&mut state.read, got, per_resource, here, name).is_none() {
        budget.refused_by.get_or_insert(per_resource);
        budget.rejected = got;
        return -1;
    }
    if charge(&mut budget.external_resources, got, per_run, here, name).is_none() {
        budget.refused_by.get_or_insert(per_run);
        budget.rejected = got;
        return -1;
    }
    // SAFETY: `size` is writable.
    unsafe { size.write(got) };
    0
}

pub(crate) use xml_sec_libxml2::ffi::io::{
    InputBuffer, OutputBuffer, xsOutputBufferClose as xmlOutputBufferClose,
    xsOutputBufferWrite as xmlOutputBufferWrite,
};
use xml_sec_libxml2::ffi::io::{
    xsOutputBufferCreateIO as xmlOutputBufferCreateIO,
    xsParserInputBufferCreateIO as xmlParserInputBufferCreateIO,
};

/// `XML_CHAR_ENCODING_NONE`.
const ENCODING_NONE: c_int = 0;

/// What an I/O buffer over a transform reads from or writes to.
struct TransformIo {
    write: bool,
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
    /// The octets reading may return in all; reading past them fails.
    limit: Limit,
    /// The octets read so far.
    read: usize,
}

/// The transform I/O state of a callback, after libxmlsec1's assertions
/// inside the entry point at `here` (`write` is the mode the callback
/// serves, `None` for closing); the transform's name comes with it.
///
/// # Safety
/// `context` is null or a live [`TransformIo`].
unsafe fn state<'a>(
    context: *mut c_void,
    write: Option<bool>,
    here: errors::Here,
) -> Option<(&'a mut TransformIo, *const c_char)> {
    // SAFETY: by the caller's contract.
    let Some(io) = (unsafe { context.cast::<TransformIo>().as_mut() }) else {
        errors::assertion(here, c"buffer != NULL");
        return None;
    };
    if write.is_some_and(|write| write != io.write) {
        let mode = if io.write {
            c"buffer->mode == xmlSecTransformIOBufferModeRead"
        } else {
            c"buffer->mode == xmlSecTransformIOBufferModeWrite"
        };
        errors::assertion(here, mode);
        return None;
    }
    // SAFETY: the state names the transform it was created for.
    let Some((_, klass)) = (unsafe { valid(io.transform) }) else {
        errors::assertion(here, c"xmlSecTransformIsValid(buffer->transform)");
        return None;
    };
    if io.ctx.is_null() {
        errors::assertion(here, c"buffer->transformCtx != NULL");
        return None;
    }
    Some((io, klass.name.cast()))
}

unsafe extern "C" fn transform_write(
    context: *mut c_void,
    data: *const c_char,
    len: c_int,
) -> c_int {
    let here = here!("xmlSecTransformIOBufferWrite");
    // SAFETY: libxml2 passes the state it was created with.
    let Some((io, name)) = (unsafe { state(context, Some(true), here) }) else {
        return -1;
    };
    check!(
        !data.is_null(),
        "xmlSecTransformIOBufferWrite",
        c"buf != NULL",
        -1
    );
    let Ok(size) = usize::try_from(len) else {
        errors::int_to_size_impossible(here, len);
        return -1;
    };
    // SAFETY: `len` readable bytes at `data`.
    if unsafe { xmlSecTransformPushBin(io.transform, data.cast(), size, 0, io.ctx) } < 0 {
        errors::internal(here, name, c"xmlSecTransformPushBin");
        return -1;
    }
    len
}

#[expect(
    clippy::expect_used,
    reason = "a pop returns at most the `len` octets asked for, which fit `c_int`"
)]
unsafe extern "C" fn transform_read(context: *mut c_void, data: *mut c_char, len: c_int) -> c_int {
    let here = here!("xmlSecTransformIOBufferRead");
    // SAFETY: libxml2 passes the state it was created with.
    let Some((io, name)) = (unsafe { state(context, Some(false), here) }) else {
        return -1;
    };
    check!(
        !data.is_null(),
        "xmlSecTransformIOBufferRead",
        c"buf != NULL",
        -1
    );
    let Ok(mut size) = usize::try_from(len) else {
        errors::int_to_size_impossible(here, len);
        return -1;
    };
    // SAFETY: `len` writable bytes at `data`.
    if unsafe { xmlSecTransformPopBin(io.transform, data.cast(), size, &raw mut size, io.ctx) } < 0
    {
        errors::internal(here, name, c"xmlSecTransformPopBin");
        return -1;
    }
    if charge(&mut io.read, size, io.limit, here, name).is_none() {
        return -1;
    }
    // A pop returns at most the `len` octets asked for.
    c_int::try_from(size).expect("a pop returns at most the requested size")
}

unsafe extern "C" fn transform_close(context: *mut c_void) -> c_int {
    let here = here!("xmlSecTransformIOBufferClose");
    // SAFETY: libxml2 passes the state it was created with, closing it once.
    let Some((io, name)) = (unsafe { state(context, None, here) }) else {
        return -1;
    };
    // Writing ends with the final push that flushes the chain.
    let mut result = 0;
    if io.write {
        // SAFETY: the state's live transform and context.
        let flushed =
            unsafe { xmlSecTransformPushBin(io.transform, std::ptr::null(), 0, 1, io.ctx) };
        if flushed < 0 {
            errors::internal(here, name, c"xmlSecTransformPushBin");
            result = -1;
        }
    }
    // SAFETY: the state `create` allocated, closed once.
    unsafe { free(context) };
    result
}

/// A new I/O state for `transform`, reported from the entry point at `here`
/// when it cannot be allocated.
fn create(
    write: bool,
    (transform, ctx): (*mut XmlSecTransform, *mut XmlSecTransformCtx),
    limit: Limit,
    here: errors::Here,
) -> *mut c_void {
    let io = malloc(size_of::<TransformIo>()).cast::<TransformIo>();
    if io.is_null() {
        errors::malloc_failed(here, std::ptr::null(), size_of::<TransformIo>());
        return io.cast();
    }
    // SAFETY: a fresh allocation of the state's size.
    unsafe {
        io.write(TransformIo {
            write,
            transform,
            ctx,
            limit,
            read: 0,
        });
    }
    io.cast()
}

/// The checks both buffer constructors make: a valid transform, a context
/// and binary data in the direction `mode`; the transform's name.
///
/// # Safety
/// `transform` is null or a valid transform; `ctx` is null or a context.
unsafe fn buffer_target(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
    mode: c_int,
    here: errors::Here,
) -> Option<*const c_char> {
    // SAFETY: by the caller's contract.
    let Some((_, klass)) = (unsafe { valid(transform) }) else {
        errors::assertion(here, c"xmlSecTransformIsValid(transform)");
        return None;
    };
    if ctx.is_null() {
        errors::assertion(here, c"transformCtx != NULL");
        return None;
    }
    let name = klass.name.cast();
    // The klass's own answer: a klass with a custom data-type method may
    // take binary data its default methods would not show.
    // SAFETY: by the caller's contract.
    let kind = unsafe { xmlSecTransformGetDataType(transform, mode, ctx) };
    if kind & DATA_BIN == 0 {
        let direction = if mode == MODE_PUSH { "push" } else { "pop" };
        errors::report(
            here,
            name,
            std::ptr::null(),
            errors::R_INVALID_TRANSFORM,
            &format!("{direction} binary data not supported, type=\"{kind}\""),
        );
        return None;
    }
    Some(name)
}

/// `xmlSecTransformCreateOutputBuffer`: an output buffer whose writes push
/// binary data into `transform`; closing it pushes the final call.
///
/// # Safety
/// `transform` is null or a valid transform; `ctx` is null or a context;
/// both outlive the buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCreateOutputBuffer(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> *mut OutputBuffer {
    contain(std::ptr::null_mut(), || {
        let here = here!("xmlSecTransformCreateOutputBuffer");
        // SAFETY: by the caller's contract.
        let Some(name) = (unsafe { buffer_target(transform, ctx, MODE_PUSH, here) }) else {
            return std::ptr::null_mut();
        };
        let unbounded = Limit {
            name: "none",
            max: usize::MAX,
        };
        let io = create(
            true,
            (transform, ctx),
            unbounded,
            here!("xmlSecTransformIOBufferCreate"),
        );
        if io.is_null() {
            errors::internal(here, name, c"xmlSecTransformIOBufferCreate");
            return std::ptr::null_mut();
        }
        // SAFETY: the buffer keeps the state as the callbacks' context.
        let output = unsafe {
            xmlOutputBufferCreateIO(
                Some(transform_write),
                Some(transform_close),
                io,
                std::ptr::null_mut(),
            )
        };
        if output.is_null() {
            errors::xml_failed(here, name, c"xmlOutputBufferCreateIO");
            // SAFETY: the state the buffer did not take.
            unsafe { free(io) };
        }
        output
    })
}

/// `xmlSecTransformCreateInputBuffer`: an input buffer whose reads pop
/// binary data from `transform`.
///
/// # Safety
/// As for [`xmlSecTransformCreateOutputBuffer`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCreateInputBuffer(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> *mut InputBuffer {
    contain(std::ptr::null_mut(), || {
        let unbounded = Limit {
            name: "none",
            max: usize::MAX,
        };
        // SAFETY: by the caller's contract.
        unsafe {
            bounded_input_buffer(
                transform,
                ctx,
                unbounded,
                here!("xmlSecTransformCreateInputBuffer"),
            )
        }
    })
}

/// An input buffer popping binary data from `transform` that fails a read
/// past `limit` in all; failures are reported from the entry point at
/// `here`.
///
/// # Safety
/// As for [`xmlSecTransformCreateOutputBuffer`].
pub(crate) unsafe fn bounded_input_buffer(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
    limit: Limit,
    here: errors::Here,
) -> *mut InputBuffer {
    // SAFETY: by the caller's contract.
    let Some(name) = (unsafe { buffer_target(transform, ctx, MODE_POP, here) }) else {
        return std::ptr::null_mut();
    };
    let io = create(
        false,
        (transform, ctx),
        limit,
        here!("xmlSecTransformIOBufferCreate"),
    );
    if io.is_null() {
        errors::internal(here, name, c"xmlSecTransformIOBufferCreate");
        return std::ptr::null_mut();
    }
    // SAFETY: the buffer keeps the state as the callbacks' context.
    let input = unsafe {
        xmlParserInputBufferCreateIO(
            Some(transform_read),
            Some(transform_close),
            io,
            ENCODING_NONE,
        )
    };
    if input.is_null() {
        errors::xml_failed(here, name, c"xmlParserInputBufferCreateIO");
        // SAFETY: the state the buffer did not take.
        unsafe { free(io) };
    }
    input
}

unsafe extern "C" fn buffer_write(context: *mut c_void, data: *const c_char, len: c_int) -> c_int {
    check!(
        !context.is_null(),
        "xmlSecBufferIOWrite",
        c"buf != NULL",
        -1
    );
    check!(!data.is_null(), "xmlSecBufferIOWrite", c"data != NULL", -1);
    let Ok(size) = usize::try_from(len) else {
        errors::assertion(here!("xmlSecBufferIOWrite"), c"len >= 0");
        return -1;
    };
    let here = here!("xmlSecBufferIOWrite");
    // SAFETY: libxml2 passes the buffer it was created with and `len`
    // readable bytes at `data`.
    if unsafe { xmlSecBufferAppend(context.cast(), data.cast(), size) } < 0 {
        errors::internal_with(
            here,
            std::ptr::null(),
            c"xmlSecBufferAppend",
            &format!("size={size}"),
        );
        return -1;
    }
    len
}

unsafe extern "C" fn buffer_close(context: *mut c_void) -> c_int {
    check!(
        !context.is_null(),
        "xmlSecBufferIOClose",
        c"buf != NULL",
        -1
    );
    0
}

/// `xmlSecBufferCreateOutputBuffer`: an output buffer appending to `buf`,
/// which the caller keeps owning.
///
/// # Safety
/// `buf` is null or a valid buffer that outlives the output buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferCreateOutputBuffer(
    buf: *mut XmlSecBuffer,
) -> *mut OutputBuffer {
    contain(std::ptr::null_mut(), || {
        check!(
            !buf.is_null(),
            "xmlSecBufferCreateOutputBuffer",
            c"buf != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: the buffer keeps `buf` as the callbacks' context only; the
        // output is appended to it, so it doubles, as libxmlsec1 sets it.
        unsafe {
            (*buf).alloc_mode = crate::ffi::ALLOC_MODE_DOUBLE;
            xmlOutputBufferCreateIO(
                Some(buffer_write),
                Some(buffer_close),
                buf.cast(),
                std::ptr::null_mut(),
            )
        }
    })
}
