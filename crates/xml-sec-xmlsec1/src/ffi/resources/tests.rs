use std::ffi::{CStr, c_int, c_void};

use super::super::tree::XmlNode;
use super::*;

/// One entry a listing reported: its kind, element, whether a retrieved
/// document names it, its URI as written and its key.
pub(crate) type Entry = (c_int, *mut XmlNode, c_int, Option<String>, String);

/// The listing callback collecting into the `Vec<Entry>` at `user_data`.
pub(crate) unsafe extern "C" fn collect(
    user_data: *mut c_void,
    kind: c_int,
    element: *mut XmlNode,
    through_retrieved: c_int,
    uri: *const u8,
    key: *const u8,
) -> c_int {
    let text = |pointer: *const u8| {
        (!pointer.is_null()).then(|| {
            // SAFETY: the listing passes null or NUL-terminated strings.
            unsafe { CStr::from_ptr(pointer.cast()) }
                .to_string_lossy()
                .into_owned()
        })
    };
    // SAFETY: the test's own vector.
    let entries = unsafe { &mut *user_data.cast::<Vec<Entry>>() };
    entries.push((
        kind,
        element,
        through_retrieved,
        text(uri),
        text(key).expect("a key"),
    ));
    0
}

/// A callback that stops the listing at its first entry.
unsafe extern "C" fn stop(
    _user_data: *mut c_void,
    _kind: c_int,
    _element: *mut XmlNode,
    _through_retrieved: c_int,
    _uri: *const u8,
    _key: *const u8,
) -> c_int {
    -1
}

#[test]
fn the_entry_points_check_their_arguments() {
    // A missing context, node, callback or key is refused with libxmlsec1's
    // assertion report, before anything is listed or kept.
    // SAFETY: null arguments, which every entry point refuses.
    unsafe {
        assert_eq!(
            xsDSigCtxListResources(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                Some(collect),
                std::ptr::null_mut()
            ),
            -1
        );
        assert_eq!(
            xsEncCtxListResources(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                Some(stop),
                std::ptr::null_mut()
            ),
            -1
        );
        assert_eq!(
            xsDSigCtxAddResource(
                std::ptr::null_mut(),
                c"k".as_ptr().cast(),
                std::ptr::null(),
                0
            ),
            -1
        );
        assert_eq!(
            xsEncCtxAddResource(
                std::ptr::null_mut(),
                c"k".as_ptr().cast(),
                std::ptr::null(),
                0
            ),
            -1
        );
    }
}

#[test]
fn added_bytes_replace_and_are_released() {
    // A later addition under one key replaces the bytes; an empty resource
    // needs no data; the map is released with its slot.
    let mut slot = std::ptr::null_mut();
    let here = here!("xsDSigCtxAddResource");
    // SAFETY: a slot owned by this test and NUL-terminated keys.
    unsafe {
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"one".as_ptr(), 3),
            0
        );
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"two!".as_ptr(), 4),
            0
        );
        assert_eq!(
            add(here, &mut slot, c"e".as_ptr().cast(), std::ptr::null(), 0),
            0
        );
        assert_eq!(
            add(here, &mut slot, std::ptr::null(), b"x".as_ptr(), 1),
            -1,
            "a key is required"
        );
        let reading = supplied(slot).expect("bytes were added");
        assert_eq!(reading.map()["k"], b"two!");
        assert_eq!(reading.map()["e"], b"", "an empty resource keeps no bytes");
        drop(reading);
        release(&mut slot);
    }
    assert!(slot.is_null());
}

#[test]
fn bytes_an_operation_reads_are_neither_changed_nor_freed() {
    // A callback of a running operation may reenter the library with its
    // context: adding bytes is refused while the operation reads them, and
    // releasing them leaves them to the operation, which frees them when it
    // ends, so the map it reads never changes under it.
    let mut slot = std::ptr::null_mut();
    let here = here!("xsDSigCtxAddResource");
    // SAFETY: a slot owned by this test and NUL-terminated keys.
    unsafe {
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"read".as_ptr(), 4),
            0
        );
        let reading = supplied(slot).expect("bytes were added");
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"late".as_ptr(), 4),
            -1,
            "the operation reads the bytes"
        );
        assert_eq!(reading.map()["k"], b"read");
        release(&mut slot);
        assert!(slot.is_null(), "the context holds nothing more");
        assert_eq!(
            reading.map()["k"],
            b"read",
            "the operation still reads them"
        );
        drop(reading);
    }
}

#[test]
fn an_operation_started_without_bytes_takes_none_until_it_ends() {
    // A context holding no bytes when its operation starts takes none from a
    // callback of that operation either, so the operation never reads bytes
    // that arrived while it ran; once it ended, adding works again.
    let mut slot = std::ptr::null_mut();
    let here = here!("xsDSigCtxAddResource");
    // SAFETY: a slot and a chain context owned by this test, NUL-terminated
    // keys.
    unsafe {
        let chain = super::super::transforms::ctx::xmlSecTransformCtxCreate();
        assert!(!chain.is_null());
        let handed = hand_to_run(&mut slot, chain);
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"late".as_ptr(), 4),
            -1,
            "the running operation started without bytes"
        );
        drop(handed);
        assert_eq!(
            add(here, &mut slot, c"k".as_ptr().cast(), b"next".as_ptr(), 4),
            0,
            "the operation ended"
        );
        release(&mut slot);
        super::super::transforms::ctx::xmlSecTransformCtxDestroy(chain);
    }
    assert!(slot.is_null());
}

#[test]
fn with_supplied_lends_the_supplied_map_when_nothing_was_read() {
    // Supplied bytes stand in for a read and win over it; with nothing read
    // the context's map is lent, not copied.
    let supplied = Supplied::from([("a".to_owned(), b"supplied".to_vec())]);
    let lent = with_supplied(Supplied::new(), Some(&supplied));
    assert!(matches!(lent, std::borrow::Cow::Borrowed(_)));
    let read = Supplied::from([
        ("a".to_owned(), b"read".to_vec()),
        ("b".to_owned(), b"read".to_vec()),
    ]);
    let merged = with_supplied(read, Some(&supplied));
    assert_eq!(merged["a"], b"supplied");
    assert_eq!(merged["b"], b"read");
}
