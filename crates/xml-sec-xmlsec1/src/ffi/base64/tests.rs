//! The C entry points over the core codec: state kept in `xmlSecBase64Ctx`
//! between calls, the terminating NUL and failure values. The codec's own
//! rules are tested in the core; the C program compares these calls with
//! libxmlsec1 byte for byte.

use super::{
    xmlSecBase64CtxCreate, xmlSecBase64CtxDestroy, xmlSecBase64CtxFinal_ex,
    xmlSecBase64CtxUpdate_ex, xmlSecBase64Decode_ex, xmlSecBase64DecodeInPlace, xmlSecBase64Encode,
};
use std::ffi::CStr;

/// A stream fed one byte per call resumes from the state the context keeps,
/// in both directions.
#[test]
fn context_carries_the_stream_between_calls() {
    for (encode, input, expected) in [
        (1, &b"foobar"[..], &b"Zm9v\nYmFy"[..]),
        (0, &b"Zm9v\nYmFy"[..], &b"foobar"[..]),
    ] {
        // SAFETY: the context and buffers are used while live.
        unsafe {
            let ctx = xmlSecBase64CtxCreate(encode, 4);
            assert!(!ctx.is_null());
            let mut out = [0u8; 32];
            let mut total = 0;
            for byte in input {
                let mut written = 0;
                assert_eq!(
                    xmlSecBase64CtxUpdate_ex(
                        ctx,
                        byte,
                        1,
                        out.as_mut_ptr().add(total),
                        out.len() - total,
                        &raw mut written
                    ),
                    0
                );
                total += written;
            }
            let mut written = 0;
            assert_eq!(
                xmlSecBase64CtxFinal_ex(
                    ctx,
                    out.as_mut_ptr().add(total),
                    out.len() - total,
                    &raw mut written
                ),
                0
            );
            total += written;
            assert_eq!(&out[..total], expected);
            xmlSecBase64CtxDestroy(ctx);
        }
    }
}

/// The reports made during [`reports_of`]: function, subject and message.
static REPORTS: std::sync::Mutex<Vec<[String; 3]>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    subject: *const std::ffi::c_char,
    _reason: std::ffi::c_int,
    message: *const std::ffi::c_char,
) {
    let text = |text: *const std::ffi::c_char| {
        // SAFETY: the library passes null or NUL-terminated strings.
        unsafe { text.as_ref() }.map_or_else(String::new, |_| {
            // SAFETY: as above.
            unsafe { CStr::from_ptr(text) }
                .to_string_lossy()
                .into_owned()
        })
    };
    REPORTS
        .lock()
        .expect("one test thread")
        .push([text(func), text(subject), text(message)]);
}

/// `run`'s result and the reports made while it ran. The report callback is
/// process-global, so the calling test runs in a process of its own.
fn reports_of<T>(run: impl FnOnce() -> T) -> (T, Vec<[String; 3]>) {
    crate::ffi::tests::own_process();
    REPORTS.lock().expect("one test thread").clear();
    // SAFETY: the callback has the callback's signature.
    unsafe {
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
    }
    let result = run();
    // SAFETY: restores the default callback.
    unsafe { crate::ffi::errors::xmlSecErrorsClearCallback() };
    (result, REPORTS.lock().expect("one test thread").clone())
}

/// `xmlSecBase64CtxFinal_ex` over a context fed `input`, into `room` bytes.
fn finish_after(encode: i32, input: &[u8], room: usize) -> (i32, Vec<[String; 3]>) {
    // SAFETY: the context and buffers are used while live; `room` is at
    // most the buffer's length.
    unsafe {
        let ctx = xmlSecBase64CtxCreate(encode, 0);
        assert!(!ctx.is_null());
        let mut out = [0u8; 16];
        let mut written = 0;
        assert_eq!(
            xmlSecBase64CtxUpdate_ex(
                ctx,
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                out.len(),
                &raw mut written
            ),
            0
        );
        let finished =
            reports_of(|| xmlSecBase64CtxFinal_ex(ctx, out.as_mut_ptr(), room, &raw mut written));
        xmlSecBase64CtxDestroy(ctx);
        finished
    }
}

/// libxmlsec1 master reports an unfinished group from its decoder's own
/// final step, which `xmlSecBase64CtxFinal_ex` names with the room it had.
#[test]
fn an_unfinished_group_is_reported_by_the_decoders_final_step() {
    let (finished, reports) = finish_after(0, b"AAA", 14);
    assert_eq!(finished, -1);
    assert_eq!(
        reports,
        [
            [
                "xmlSecBase64CtxDecodeFinal".to_owned(),
                String::new(),
                "invalid size: Base64 data is incomplete".to_owned(),
            ],
            [
                "xmlSecBase64CtxFinal_ex".to_owned(),
                "xmlSecBase64CtxDecodeFinal".to_owned(),
                "outSize=14".to_owned(),
            ],
        ]
    );
}

/// An encoder's pending group with no room left is the encoder's too-small
/// output, as master reports it, not a failed argument check.
#[test]
fn a_pending_group_without_room_is_a_too_small_output() {
    let (finished, reports) = finish_after(1, b"f", 0);
    assert_eq!(finished, -1);
    assert_eq!(
        reports,
        [
            [
                "xmlSecBase64CtxEncodeFinal".to_owned(),
                String::new(),
                "invalid size: output base64 buffer size is too small".to_owned(),
            ],
            [
                "xmlSecBase64CtxFinal_ex".to_owned(),
                "xmlSecBase64CtxEncodeFinal".to_owned(),
                "outSize=0".to_owned(),
            ],
        ]
    );
}

/// The C entry points: an allocated string, a bounded decode and the
/// in-place decode of a writable string.
#[test]
fn c_entry_points() {
    // SAFETY: the inputs are readable and NUL-terminated as each requires;
    // the encoded string is libxml2-allocated and freed with its allocator.
    unsafe {
        let text = xmlSecBase64Encode(b"foobar".as_ptr(), 6, 0);
        assert_eq!(CStr::from_ptr(text.cast()), c"Zm9vYmFy");
        crate::ffi::free(text.cast());
        let mut out = [0u8; 16];
        let mut written = 0;
        assert_eq!(
            xmlSecBase64Decode_ex(
                c"Zm9v".as_ptr().cast(),
                out.as_mut_ptr(),
                16,
                &raw mut written
            ),
            0
        );
        assert_eq!(&out[..written], b"foo");
        assert_eq!(
            xmlSecBase64Decode_ex(
                c"Zm9v".as_ptr().cast(),
                out.as_mut_ptr(),
                2,
                &raw mut written
            ),
            -1
        );
        let mut in_place = *b"Zm9vYmFy\0";
        assert_eq!(
            xmlSecBase64DecodeInPlace(in_place.as_mut_ptr(), &raw mut written),
            0
        );
        assert_eq!(&in_place[..written], b"foobar");
    }
}
