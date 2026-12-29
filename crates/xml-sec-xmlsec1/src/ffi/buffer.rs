//! `xmlsec/buffer.h`: the growable byte buffer.
//!
//! The bytes between `size` and `maxSize` are kept zero, as libxmlsec1 keeps
//! them, because callers read `data` up to `maxSize` (a NUL terminator for
//! text, a scratch area for in-place decoding). Every buffer is wiped as
//! libxmlsec1 wipes a secure one, so the secure flag only answers
//! [`xmlSecBufferIsSecure`].

use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use super::tree::XmlNode;

use super::accessors::{getters, setters};
use super::errors::{self, check, here};
use super::{
    ALLOC_MODE_DOUBLE, ALLOC_MODE_EXACT, ALLOC_MODE_INVALID, ALLOC_MODE_ONE_AND_HALF, contain,
    free, grown, list, malloc, report_growth,
};

#[cfg(test)]
mod tests;

/// `xmlSecBuffer`.
#[repr(C)]
pub(crate) struct XmlSecBuffer {
    pub(crate) data: *mut u8,
    pub(crate) size: usize,
    pub(crate) max_size: usize,
    pub(crate) alloc_mode: c_int,
    pub(crate) flags: c_int,
}

/// `XMLSEC_BUFFER_FLAG_SECURE`.
const FLAG_SECURE: c_int = 0x0001;

/// The allocation mode of buffers initialized from now on; exact, as in
/// libxmlsec1, so a size derived from untrusted input is not doubled. A
/// buffer that grows by appends sets doubling itself.
static DEFAULT_ALLOC_MODE: AtomicI32 = AtomicI32::new(ALLOC_MODE_EXACT);
/// The smallest allocation of a buffer.
static DEFAULT_INITIAL_SIZE: AtomicUsize = AtomicUsize::new(1024);

getters! { XmlSecBuffer, c"buf != NULL";
    xmlSecBufferGetAllocMode -> c_int = ALLOC_MODE_INVALID, alloc_mode;
}

setters! { XmlSecBuffer, c"buf != NULL";
    xmlSecBufferSetAllocMode(alloc_mode: c_int);
}

/// `xmlSecBufferClear`: the name 1.4 gives [`xmlSecBufferEmpty`].
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferClear(buf: *mut XmlSecBuffer) {
    contain((), || {
        check!(!buf.is_null(), "xmlSecBufferClear", c"buf != NULL");
        // SAFETY: a valid buffer.
        unsafe { xmlSecBufferEmpty(buf) };
    });
}

/// `xmlSecAllocModeGetDefault`: the mode buffers are created with. Lists have
/// their own until [`xmlSecAllocModeSetDefault`] sets one mode for both.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAllocModeGetDefault() -> c_int {
    DEFAULT_ALLOC_MODE.load(Ordering::Relaxed)
}

/// `xmlSecAllocModeSetDefault`: the mode of the buffers and lists created from
/// now on. It is checked when one of them grows.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAllocModeSetDefault(alloc_mode: c_int) {
    DEFAULT_ALLOC_MODE.store(alloc_mode, Ordering::Relaxed);
    list::DEFAULT_ALLOC_MODE.store(alloc_mode, Ordering::Relaxed);
}

/// `xmlSecAllocModeGrowSize`: `size` grown under `alloc_mode` by at least
/// `min_delta` and at most `max_delta`, zero for no maximum; 0 when a value is
/// refused or the size overflows.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAllocModeGrowSize(
    alloc_mode: c_int,
    size: usize,
    min_delta: usize,
    max_delta: usize,
) -> usize {
    contain(0, || {
        let here = here!("xmlSecAllocModeGrowSize");
        check!(min_delta > 0, "xmlSecAllocModeGrowSize", c"minDelta > 0", 0);
        check!(
            max_delta == 0 || min_delta <= max_delta,
            "xmlSecAllocModeGrowSize",
            c"(maxDelta == 0) || (minDelta <= maxDelta)",
            0
        );
        let delta = match alloc_mode {
            ALLOC_MODE_EXACT => min_delta,
            ALLOC_MODE_ONE_AND_HALF => size / 2,
            ALLOC_MODE_DOUBLE => size,
            _ => {
                errors::unsupported_enum(here, std::ptr::null(), "alloc mode", alloc_mode);
                return 0;
            }
        };
        let most = if max_delta == 0 {
            usize::MAX
        } else {
            max_delta
        };
        let delta = delta.clamp(min_delta, most);
        size.checked_add(delta).unwrap_or_else(|| {
            errors::size_more_than(here, std::ptr::null(), "size", size, usize::MAX - delta);
            0
        })
    })
}

/// Zeroes `buf`'s bytes from `size` up to `maxSize`.
///
/// # Safety
/// `buf` is a valid buffer whose `data` holds `maxSize` bytes, and
/// `size <= maxSize`.
unsafe fn zero_tail(buf: &mut XmlSecBuffer) {
    // SAFETY: `size..maxSize` lies inside the `maxSize` bytes of `data`.
    unsafe {
        buf.data
            .add(buf.size)
            .write_bytes(0, buf.max_size - buf.size);
    }
}

/// Zeroes the `len` bytes at `data` in writes the compiler keeps, even when
/// the block is freed right after: a buffer may hold key material.
///
/// # Safety
/// `data` holds `len` writable bytes.
unsafe fn wipe(data: *mut u8, len: usize) {
    use zeroize::Zeroize as _;
    // SAFETY: by the caller's contract.
    unsafe { std::slice::from_raw_parts_mut(data, len) }.zeroize();
}

/// `xmlSecBufferSetDefaultAllocMode`: the mode and smallest allocation of
/// buffers initialized from now on. A zero size is refused.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferSetDefaultAllocMode(
    def_alloc_mode: c_int,
    def_initial_size: usize,
) {
    if def_initial_size == 0 {
        return;
    }
    DEFAULT_ALLOC_MODE.store(def_alloc_mode, Ordering::Relaxed);
    DEFAULT_INITIAL_SIZE.store(def_initial_size, Ordering::Relaxed);
}

/// `xmlSecBufferCreate`: a new buffer with room for `size` bytes, released
/// with [`xmlSecBufferDestroy`]; null on failure.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferCreate(size: usize) -> *mut XmlSecBuffer {
    contain(std::ptr::null_mut(), || {
        let buf = malloc(size_of::<XmlSecBuffer>()).cast::<XmlSecBuffer>();
        if buf.is_null() {
            errors::malloc_failed(
                here!("xmlSecBufferCreate"),
                std::ptr::null(),
                size_of::<XmlSecBuffer>(),
            );
            return buf;
        }
        // SAFETY: `buf` is a fresh allocation of a buffer's size.
        if unsafe { xmlSecBufferInitialize(buf, size) } < 0 {
            errors::internal_with(
                here!("xmlSecBufferCreate"),
                std::ptr::null(),
                c"xmlSecBufferInitialize",
                &format!("size={size}"),
            );
            // SAFETY: initialization left `buf` a valid, empty buffer.
            unsafe { xmlSecBufferDestroy(buf) };
            return std::ptr::null_mut();
        }
        buf
    })
}

/// `xmlSecBufferDestroy`: finalizes and frees a buffer from
/// [`xmlSecBufferCreate`].
///
/// # Safety
/// `buf` is null or came from [`xmlSecBufferCreate`] and was not destroyed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferDestroy(buf: *mut XmlSecBuffer) {
    contain((), || {
        check!(!buf.is_null(), "xmlSecBufferDestroy", c"buf != NULL");
        // SAFETY: the caller passes a live created buffer.
        unsafe {
            xmlSecBufferFinalize(buf);
            free(buf.cast::<c_void>());
        }
    });
}

/// `xmlSecBufferInitialize`: makes `buf` an empty buffer with room for
/// `size` bytes, for a buffer the caller owns (on the stack, in a struct).
///
/// # Safety
/// `buf` is null or points to writable memory of a buffer's size; its
/// previous contents are not read.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferInitialize(
    buf: *mut XmlSecBuffer,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferInitialize", c"buf != NULL", -1);
        // SAFETY: `buf` is writable; the write does not read the old value.
        unsafe {
            buf.write(XmlSecBuffer {
                data: std::ptr::null_mut(),
                size: 0,
                max_size: 0,
                alloc_mode: DEFAULT_ALLOC_MODE.load(Ordering::Relaxed),
                flags: 0,
            });
            xmlSecBufferSetMaxSize(buf, size)
        }
    })
}

/// `xmlSecBufferFinalize`: releases the data of an initialized buffer,
/// leaving it empty.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferFinalize(buf: *mut XmlSecBuffer) {
    contain((), || {
        check!(!buf.is_null(), "xmlSecBufferFinalize", c"buf != NULL");
        // SAFETY: the caller passes a valid buffer, whose data is null or a
        // libxml2 allocation it owns.
        unsafe {
            xmlSecBufferEmpty(buf);
            let buf = &mut *buf;
            free(buf.data.cast::<c_void>());
            buf.data = std::ptr::null_mut();
            buf.size = 0;
            buf.max_size = 0;
            buf.flags = 0;
        }
    });
}

/// `xmlSecBufferMakeSecure`: marks `buf` as holding secrets.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferMakeSecure(buf: *mut XmlSecBuffer) {
    contain((), || {
        check!(!buf.is_null(), "xmlSecBufferMakeSecure", c"buf != NULL");
        // SAFETY: the caller passes a valid buffer.
        unsafe { (*buf).flags |= FLAG_SECURE };
    });
}

/// `xmlSecBufferIsSecure`: 1 when `buf` is marked as holding secrets.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferIsSecure(buf: *mut XmlSecBuffer) -> c_int {
    contain(0, || {
        check!(!buf.is_null(), "xmlSecBufferIsSecure", c"buf != NULL", 0);
        // SAFETY: the caller passes a valid buffer.
        c_int::from(unsafe { (*buf).flags } & FLAG_SECURE != 0)
    })
}

/// `xmlSecBufferEmpty`: zeroes the data and sets the size to zero, keeping
/// the allocation.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferEmpty(buf: *mut XmlSecBuffer) {
    contain((), || {
        // SAFETY: the caller passes null or a valid buffer.
        let buf = unsafe { buf.as_mut() };
        check!(buf.is_some(), "xmlSecBufferEmpty", c"buf != NULL");
        let Some(buf) = buf else { return };
        if !buf.data.is_null() {
            check!(buf.max_size > 0, "xmlSecBufferEmpty", c"buf->maxSize > 0",);
            // SAFETY: `data` holds `maxSize` bytes.
            unsafe { wipe(buf.data, buf.max_size) };
        }
        buf.size = 0;
    });
}

/// `xmlSecBufferIsEmpty`: 1 when `buf` is null, has no data or has size 0.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferIsEmpty(buf: *mut XmlSecBuffer) -> c_int {
    contain(1, || {
        // SAFETY: the caller passes null or a valid buffer.
        match unsafe { buf.as_ref() } {
            Some(buf) if !buf.data.is_null() && buf.size > 0 => 0,
            _ => 1,
        }
    })
}

/// `xmlSecBufferGetData`: the buffer's data, null for a null buffer.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferGetData(buf: *mut XmlSecBuffer) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        check!(
            !buf.is_null(),
            "xmlSecBufferGetData",
            c"buf != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: the caller passes a valid buffer.
        unsafe { (*buf).data }
    })
}

/// `xmlSecBufferSetData`: replaces the contents with `size` bytes of `data`;
/// null data with a zero size empties the buffer.
///
/// # Safety
/// `buf` is null or a valid buffer; `data` is null or readable for `size`
/// bytes and does not point into `buf`'s data.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferSetData(
    buf: *mut XmlSecBuffer,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferSetData", c"buf != NULL", -1);
        check!(
            !data.is_null() || size == 0,
            "xmlSecBufferSetData",
            c"(data != NULL) || (size == 0)",
            -1
        );
        // SAFETY: the caller passes a valid buffer and `size` readable bytes
        // at `data`; after growing, `buf`'s data holds at least `size` bytes.
        unsafe {
            xmlSecBufferEmpty(buf);
            if size > 0 {
                if xmlSecBufferSetMaxSize(buf, size) < 0 {
                    errors::internal_with(
                        here!("xmlSecBufferSetData"),
                        std::ptr::null(),
                        c"xmlSecBufferSetMaxSize",
                        &format!("size={size}"),
                    );
                    return -1;
                }
                data.copy_to((*buf).data, size);
            }
            (*buf).size = size;
        }
        0
    })
}

/// `xmlSecBufferGetSize`: the data size, 0 for a null buffer.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferGetSize(buf: *mut XmlSecBuffer) -> usize {
    contain(0, || {
        check!(!buf.is_null(), "xmlSecBufferGetSize", c"buf != NULL", 0);
        // SAFETY: the caller passes a valid buffer.
        unsafe { (*buf).size }
    })
}

/// `xmlSecBufferSetSize`: sets the data size, growing the allocation when
/// needed; bytes dropped from the end are zeroed.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferSetSize(buf: *mut XmlSecBuffer, size: usize) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferSetSize", c"buf != NULL", -1);
        // SAFETY: the caller passes a valid buffer; after growing, its data
        // holds `maxSize >= max(size, old size)` bytes.
        unsafe {
            if xmlSecBufferSetMaxSize(buf, size) < 0 {
                errors::internal_with(
                    here!("xmlSecBufferSetSize"),
                    std::ptr::null(),
                    c"xmlSecBufferSetMaxSize",
                    &format!("size={size}"),
                );
                return -1;
            }
            let buf = &mut *buf;
            if size < buf.size {
                check!(
                    !buf.data.is_null(),
                    "xmlSecBufferSetSize",
                    c"buf->data != NULL",
                    -1
                );
                buf.data.add(size).write_bytes(0, buf.size - size);
            }
            buf.size = size;
        }
        0
    })
}

/// `xmlSecBufferGetMaxSize`: the allocation size, 0 for a null buffer.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferGetMaxSize(buf: *mut XmlSecBuffer) -> usize {
    contain(0, || {
        check!(!buf.is_null(), "xmlSecBufferGetMaxSize", c"buf != NULL", 0);
        // SAFETY: the caller passes a valid buffer.
        unsafe { (*buf).max_size }
    })
}

/// `xmlSecBufferSetMaxSize`: grows the allocation to hold at least `size`
/// bytes by the buffer's allocation mode; never shrinks it.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferSetMaxSize(
    buf: *mut XmlSecBuffer,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferSetMaxSize", c"buf != NULL", -1);
        // SAFETY: the caller passes a valid buffer.
        let buf = unsafe { &mut *buf };
        if size <= buf.max_size {
            return 0;
        }
        let initial = DEFAULT_INITIAL_SIZE.load(Ordering::Relaxed);
        let new_size = match grown(buf.alloc_mode, size, initial) {
            Ok(new_size) => new_size,
            Err(refused) => {
                report_growth(
                    here!("xmlSecBufferSetMaxSize"),
                    std::ptr::null(),
                    refused,
                    size,
                    buf.alloc_mode,
                );
                return -1;
            }
        };
        // Not `realloc`: a block it moves stays in the heap with the old
        // bytes, a key's among them. The new block takes the contents and the
        // old one is wiped before it is freed.
        let data = malloc(new_size).cast::<u8>();
        if data.is_null() {
            errors::malloc_failed(here!("xmlSecBufferSetMaxSize"), std::ptr::null(), new_size);
            return -1;
        }
        if !buf.data.is_null() {
            // SAFETY: the old block holds `maxSize >= size` bytes and the new
            // one `new_size > maxSize`; they are distinct allocations.
            unsafe {
                data.copy_from_nonoverlapping(buf.data, buf.size);
                wipe(buf.data, buf.max_size);
                // The old block as it is released, while it is still allocated.
                #[cfg(test)]
                tests::released(std::slice::from_raw_parts(buf.data, buf.max_size));
                free(buf.data.cast::<c_void>());
            }
        }
        buf.data = data;
        buf.max_size = new_size;
        if buf.size < buf.max_size {
            // SAFETY: `data` now holds `maxSize > size` bytes.
            unsafe { zero_tail(buf) };
        }
        0
    })
}

/// `xmlSecBufferSwap`: exchanges the contents of two buffers.
///
/// # Safety
/// Each pointer is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferSwap(buf1: *mut XmlSecBuffer, buf2: *mut XmlSecBuffer) {
    contain((), || {
        check!(!buf1.is_null(), "xmlSecBufferSwap", c"buf1 != NULL");
        check!(!buf2.is_null(), "xmlSecBufferSwap", c"buf2 != NULL");
        // SAFETY: both are valid buffers; `swap` allows them to be the same.
        unsafe { std::ptr::swap(buf1, buf2) };
    });
}

/// Grows `buf` to hold `size` more bytes than its contents; the new total,
/// or `None` after reporting the failure as the entry point at `here`.
///
/// # Safety
/// `buf` is a valid buffer.
unsafe fn grow_by(buf: *mut XmlSecBuffer, size: usize, here: errors::Here) -> Option<usize> {
    // SAFETY: by the caller's contract.
    let current = unsafe { (*buf).size };
    let Some(total) = current.checked_add(size) else {
        errors::size_more_than(here, std::ptr::null(), "size", size, usize::MAX - current);
        return None;
    };
    // SAFETY: by the caller's contract.
    if unsafe { xmlSecBufferSetMaxSize(buf, total) } < 0 {
        errors::internal_with(
            here,
            std::ptr::null(),
            c"xmlSecBufferSetMaxSize",
            &format!("size={total}"),
        );
        return None;
    }
    Some(total)
}

/// `xmlSecBufferAppend`: adds `size` bytes of `data` after the contents.
///
/// # Safety
/// `buf` is null or a valid buffer; `data` is null or readable for `size`
/// bytes and does not point into `buf`'s data.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferAppend(
    buf: *mut XmlSecBuffer,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferAppend", c"buf != NULL", -1);
        if size == 0 {
            return 0;
        }
        check!(!data.is_null(), "xmlSecBufferAppend", c"data != NULL", -1);
        // SAFETY: the caller passes a valid buffer and `size` readable bytes
        // at `data`; after growing, the buffer holds `old size + size` bytes.
        unsafe {
            let Some(total) = grow_by(buf, size, here!("xmlSecBufferAppend")) else {
                return -1;
            };
            let buf = &mut *buf;
            data.copy_to(buf.data.add(buf.size), size);
            buf.size = total;
        }
        0
    })
}

/// `xmlSecBufferPrepend`: adds `size` bytes of `data` before the contents.
///
/// # Safety
/// `buf` is null or a valid buffer; `data` is null or readable for `size`
/// bytes and does not point into `buf`'s data.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferPrepend(
    buf: *mut XmlSecBuffer,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferPrepend", c"buf != NULL", -1);
        if size == 0 {
            return 0;
        }
        check!(!data.is_null(), "xmlSecBufferPrepend", c"data != NULL", -1);
        // SAFETY: as for append; the old contents move within the grown data.
        unsafe {
            let Some(total) = grow_by(buf, size, here!("xmlSecBufferPrepend")) else {
                return -1;
            };
            let buf = &mut *buf;
            buf.data.copy_to(buf.data.add(size), buf.size);
            data.copy_to(buf.data, size);
            buf.size = total;
        }
        0
    })
}

/// `xmlSecBufferRemoveHead`: drops `size` bytes from the start; dropping
/// more than the contents empties the buffer.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferRemoveHead(
    buf: *mut XmlSecBuffer,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferRemoveHead", c"buf != NULL", -1);
        // SAFETY: the caller passes a valid buffer.
        let buf = unsafe { &mut *buf };
        if size == 0 {
            return 0;
        }
        if size < buf.size {
            check!(
                !buf.data.is_null(),
                "xmlSecBufferRemoveHead",
                c"buf->data != NULL",
                -1
            );
            buf.size -= size;
            // SAFETY: both ranges lie inside the old `size` bytes of data;
            // the `size` stale bytes the shift leaves are wiped, the capacity
            // beyond them already being zero.
            unsafe {
                buf.data.add(size).copy_to(buf.data, buf.size);
                wipe_removed(buf, buf.size, size);
            }
        // SAFETY: a valid buffer.
        } else if !unsafe { empty_contents(buf, here!("xmlSecBufferRemoveHead")) } {
            return -1;
        }
        0
    })
}

/// Wipes the `len` bytes of `buf` at `at`, removed from its contents, as
/// libxmlsec1's `xmlSecBufferWipe` does: cleansed for a secure buffer,
/// zeroed otherwise, both kept by the compiler.
///
/// # Safety
/// `at + len` lies inside the data of `buf`.
unsafe fn wipe_removed(buf: &XmlSecBuffer, at: usize, len: usize) {
    // SAFETY: by the caller's contract.
    unsafe { wipe(buf.data.add(at), len) };
}

/// Empties `buf`, wiping its old contents; false for a buffer without data
/// that is not empty, which libxmlsec1 asserts at `here`.
///
/// # Safety
/// `buf` is a valid buffer.
unsafe fn empty_contents(buf: &mut XmlSecBuffer, here: errors::Here) -> bool {
    if buf.data.is_null() {
        if buf.size != 0 {
            errors::assertion(here, c"buf->size == 0");
            return false;
        }
        return true;
    }
    // SAFETY: the old contents lie inside the data.
    unsafe { wipe_removed(buf, 0, buf.size) };
    buf.size = 0;
    true
}

/// `xmlSecBufferRemoveTail`: drops `size` bytes from the end; dropping more
/// than the contents empties the buffer.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferRemoveTail(
    buf: *mut XmlSecBuffer,
    size: usize,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferRemoveTail", c"buf != NULL", -1);
        // SAFETY: the caller passes a valid buffer.
        let buf = unsafe { &mut *buf };
        if size == 0 {
            return 0;
        }
        if size < buf.size {
            check!(
                !buf.data.is_null(),
                "xmlSecBufferRemoveTail",
                c"buf->data != NULL",
                -1
            );
            buf.size -= size;
            // SAFETY: the removed bytes lie inside the old contents.
            unsafe { wipe_removed(buf, buf.size, size) };
        // Removing more than the contents empties the buffer, as libxmlsec1
        // specifies.
        // SAFETY: a valid buffer.
        } else if !unsafe { empty_contents(buf, here!("xmlSecBufferRemoveTail")) } {
            return -1;
        }
        0
    })
}

/// `xmlSecBufferReverse`: reverses the order of the bytes.
///
/// # Safety
/// `buf` is null or a valid buffer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferReverse(buf: *mut XmlSecBuffer) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferReverse", c"buf != NULL", -1);
        // SAFETY: the caller passes a valid buffer.
        let buf = unsafe { &mut *buf };
        if buf.size <= 1 {
            return 0;
        }
        check!(
            !buf.data.is_null(),
            "xmlSecBufferReverse",
            c"pp != NULL",
            -1
        );
        // SAFETY: data holds `size` initialized bytes the buffer owns.
        unsafe { std::slice::from_raw_parts_mut(buf.data, buf.size) }.reverse();
        0
    })
}

/// The value of an ASCII hex digit.
fn hex_digit(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

/// `xmlSecBufferHexRead`: replaces the contents with the bytes the hex string
/// `hex_str` encodes. A bad digit fails and leaves the buffer empty rather
/// than partly decoded, as in libxmlsec1.
///
/// # Safety
/// `buf` is null or a valid buffer; `hex_str` is null or a NUL-terminated
/// string.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferHexRead(
    buf: *mut XmlSecBuffer,
    hex_str: *const u8,
) -> c_int {
    contain(-1, || {
        check!(!buf.is_null(), "xmlSecBufferHexRead", c"buf != NULL", -1);
        check!(
            !hex_str.is_null(),
            "xmlSecBufferHexRead",
            c"hexStr != NULL",
            -1
        );
        // SAFETY: the caller passes a NUL-terminated string.
        let hex = unsafe { CStr::from_ptr(hex_str.cast::<c_char>()) }.to_bytes();
        if hex.is_empty() {
            // SAFETY: `buf` is valid.
            unsafe { xmlSecBufferEmpty(buf) };
            return 0;
        }
        if hex.len() % 2 != 0 {
            errors::report(
                here!("xmlSecBufferHexRead"),
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_DATA,
                &format!(
                    "invalid data for 'hexStrSize': actual={} and expected even",
                    hex.len()
                ),
            );
            return -1;
        }
        let size = hex.len() / 2;
        // SAFETY: `buf` is valid; after sizing, its data holds `size` bytes.
        unsafe {
            if xmlSecBufferSetSize(buf, size) < 0 {
                errors::internal_with(
                    here!("xmlSecBufferHexRead"),
                    std::ptr::null(),
                    c"xmlSecBufferSetSize",
                    &format!("bufSize={size}"),
                );
                return -1;
            }
            let data = (*buf).data;
            check!(!data.is_null(), "xmlSecBufferHexRead", c"data != NULL", -1);
            for (index, [first, second]) in hex.as_chunks::<2>().0.iter().enumerate() {
                let (Some(high), Some(low)) = (hex_digit(*first), hex_digit(*second)) else {
                    errors::report(
                        here!("xmlSecBufferHexRead"),
                        std::ptr::null(),
                        std::ptr::null(),
                        errors::R_INVALID_DATA,
                        "Unexpected character (not hex)",
                    );
                    xmlSecBufferEmpty(buf);
                    return -1;
                };
                data.add(index).write((high << 4) | low);
            }
        }
        0
    })
}

/// `xmlSecBufferBase64NodeContentRead`: replaces the contents with the
/// Base64 decoding of `node`'s trimmed text content; empty content is the
/// encoding of no bytes, and content that fails to decode leaves it empty.
///
/// # Safety
/// `buf` is null or a valid buffer; `node` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferBase64NodeContentRead(
    buf: *mut XmlSecBuffer,
    node: *mut XmlNode,
) -> c_int {
    contain(-1, || {
        check!(
            !buf.is_null(),
            "xmlSecBufferBase64NodeContentRead",
            c"buf != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecBufferBase64NodeContentRead",
            c"node != NULL",
            -1
        );
        // Base64 decodes to fewer bytes than its text.
        // SAFETY: a valid buffer and live node.
        unsafe {
            read_base64_content(
                buf,
                node,
                here!("xmlSecBufferBase64NodeContentRead"),
                |len| len,
            )
        }
    })
}

/// `xmlSecBufferBase64NodeContentReadWithMaxSize`: as
/// [`xmlSecBufferBase64NodeContentRead`], refusing content that decodes to
/// more than `max_size` bytes while it is decoded; empty content is accepted.
///
/// # Safety
/// `buf` is null or a valid buffer; `node` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferBase64NodeContentReadWithMaxSize(
    buf: *mut XmlSecBuffer,
    node: *mut XmlNode,
    max_size: usize,
) -> c_int {
    contain(-1, || {
        check!(
            !buf.is_null(),
            "xmlSecBufferBase64NodeContentReadWithMaxSize",
            c"buf != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecBufferBase64NodeContentReadWithMaxSize",
            c"node != NULL",
            -1
        );
        check!(
            max_size > 0,
            "xmlSecBufferBase64NodeContentReadWithMaxSize",
            c"maxSize > 0",
            -1
        );
        // Base64 decodes to fewer bytes than its text, so the maximum bounds
        // the decoding and the text the allocation.
        // SAFETY: a valid buffer and live node.
        unsafe {
            read_base64_content(
                buf,
                node,
                here!("xmlSecBufferBase64NodeContentReadWithMaxSize"),
                |len| len.min(max_size),
            )
        }
    })
}

/// Replaces the contents of `buf` with the Base64 decoding of `node`'s
/// trimmed text, decoded into `capacity(text length)` bytes at most; empty
/// text is the encoding of no bytes. Whatever fails leaves the buffer empty,
/// as libxmlsec1 wipes it on every failure.
///
/// # Safety
/// `buf` is a valid buffer; `node` is a live node.
unsafe fn read_base64_content(
    buf: *mut XmlSecBuffer,
    node: *mut XmlNode,
    here: errors::Here,
    capacity: impl FnOnce(usize) -> usize,
) -> c_int {
    // SAFETY: by the caller's contract; the content is freed on every path.
    unsafe {
        let content = super::xmltree::xmlSecGetNodeContentAndTrim(node);
        if content.is_null() {
            errors::internal(here, std::ptr::null(), c"xmlSecGetNodeContentAndTrim");
            xmlSecBufferEmpty(buf);
            return -1;
        }
        let len = CStr::from_ptr(content.cast::<c_char>()).to_bytes().len();
        let mut written = 0;
        // The decoder gets the capacity itself, not the buffer's, which an
        // earlier use may have left larger.
        let limit = capacity(len);
        let failed = if len == 0 {
            let emptied = xmlSecBufferSetSize(buf, 0) < 0;
            if emptied {
                errors::internal(here, std::ptr::null(), c"xmlSecBufferSetSize");
            }
            emptied
        } else if xmlSecBufferSetMaxSize(buf, limit) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecBufferSetMaxSize");
            true
        } else if super::base64::xmlSecBase64Decode_ex(
            content,
            xmlSecBufferGetData(buf),
            limit,
            &raw mut written,
        ) < 0
        {
            errors::internal(here, std::ptr::null(), c"xmlSecBase64Decode_ex");
            true
        } else if xmlSecBufferSetSize(buf, written) < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecBufferSetSize",
                &format!("size={written}"),
            );
            true
        } else {
            false
        };
        free(content.cast());
        if failed {
            xmlSecBufferEmpty(buf);
            return -1;
        }
        0
    }
}

/// `xmlSecBufferBase64NodeContentWrite`: appends the Base64 encoding of the
/// contents, in lines of `columns`, to `node`'s content.
///
/// # Safety
/// `buf` is null or a valid buffer; `node` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferBase64NodeContentWrite(
    buf: *mut XmlSecBuffer,
    node: *mut XmlNode,
    columns: c_int,
) -> c_int {
    contain(-1, || {
        check!(
            !buf.is_null(),
            "xmlSecBufferBase64NodeContentWrite",
            c"buf != NULL",
            -1
        );
        check!(
            !node.is_null(),
            "xmlSecBufferBase64NodeContentWrite",
            c"node != NULL",
            -1
        );
        // SAFETY: a valid buffer and live node; the encoding is freed after
        // libxml2 copies it.
        unsafe {
            let (data, size) = (xmlSecBufferGetData(buf), xmlSecBufferGetSize(buf));
            if size > 0 && data.is_null() {
                errors::other(
                    here!("xmlSecBufferBase64NodeContentWrite"),
                    errors::R_INVALID_DATA,
                    std::ptr::null(),
                    Some("buffer size is non-zero but data is NULL"),
                );
                return -1;
            }
            let content = super::base64::xmlSecBase64Encode(data, size, columns);
            if content.is_null() {
                errors::internal(
                    here!("xmlSecBufferBase64NodeContentWrite"),
                    std::ptr::null(),
                    c"xmlSecBase64Encode",
                );
                return -1;
            }
            let text = super::tree::c_text(content).map(str::to_owned);
            free(content.cast());
            // The encoding is ASCII, so it is text.
            if text.is_none_or(|text| super::tree::nodes::add_content(node, &text).is_err()) {
                errors::xml_failed_at(
                    here!("xmlSecBufferBase64NodeContentWrite"),
                    node,
                    c"xmlNodeAddContent",
                );
                return -1;
            }
        }
        0
    })
}

/// `xmlSecBufferDebugHexDump`: the contents in lowercase hex, 32 bytes per
/// line.
///
/// # Safety
/// `buf` is null or a valid buffer; `output` is null or a C stream.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecBufferDebugHexDump(
    buf: *mut XmlSecBuffer,
    output: *mut c_void,
) {
    contain((), || {
        check!(!buf.is_null(), "xmlSecBufferDebugHexDump", c"buf != NULL",);
        check!(
            !output.is_null(),
            "xmlSecBufferDebugHexDump",
            c"output != NULL",
        );
        // SAFETY: a valid buffer holds `size` bytes at `data`.
        let bytes = unsafe {
            let size = xmlSecBufferGetSize(buf);
            let data = xmlSecBufferGetData(buf);
            if data.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(data, size)
            }
        };
        let digits = b"0123456789abcdef";
        let mut text = String::with_capacity(bytes.len() * 2 + bytes.len() / 32);
        for (index, byte) in bytes.iter().enumerate() {
            text.push(char::from(digits[usize::from(byte >> 4)]));
            text.push(char::from(digits[usize::from(byte & 0x0f)]));
            if (index + 1) % 32 == 0 {
                text.push('\n');
            }
        }
        // SAFETY: `output` is a live stream.
        unsafe { super::write_stream(output, &text) };
    });
}

/// `xmlSecMemEqual`: 1 when the `size` bytes at `buf1` and `buf2` are equal,
/// in time independent of where they differ; 0 when they differ, -1 for a
/// null pointer with a nonzero size.
///
/// # Safety
/// Each pointer is null or readable for `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecMemEqual(
    buf1: *const u8,
    buf2: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        if size == 0 {
            return 1;
        }
        if buf1.is_null() || buf2.is_null() {
            return -1;
        }
        // SAFETY: both are readable for `size` bytes.
        let (left, right) = unsafe {
            (
                std::slice::from_raw_parts(buf1, size),
                std::slice::from_raw_parts(buf2, size),
            )
        };
        let mut diff = 0u8;
        for (a, b) in left.iter().zip(right) {
            // The opaque accumulator keeps the loop from ending at the first
            // difference.
            diff = std::hint::black_box(diff | (a ^ b));
        }
        c_int::from(diff == 0)
    })
}

/// `xmlSecMemCleanse`: zeroes the `size` bytes at `data` in writes the
/// compiler keeps; nothing for null or zero.
///
/// # Safety
/// `data` is null or writable for `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecMemCleanse(data: *mut c_void, size: usize) {
    contain((), || {
        if data.is_null() || size == 0 {
            return;
        }
        // SAFETY: by the caller's contract.
        unsafe { wipe(data.cast(), size) };
    });
}
