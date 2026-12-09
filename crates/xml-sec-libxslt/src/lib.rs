//! Interfaces shaped like libxslt's, without libxslt or any other C library.
//!
//! The libxmlsec1 surface names a few libxslt types and calls, which programs
//! written against libxmlsec1 use: today the security preferences of
//! libxslt's `security.h`. This crate offers them as a Rust API
//! ([`security`]) and, for C code, as our own functions shaped like libxslt's
//! and exported under the `xs` prefix where libxslt has `xslt`
//! (`include/xs_xslt.h`), as `xml-sec-libxml2` does for libxml2's tree. A
//! program written against libxslt ports by renaming those calls.
//!
//! The XSLT engine reads no file and no URL: a stylesheet reaches a resource
//! only through a resolver its caller supplies. `SAFETY.md` records the
//! invariants of the crate's single `unsafe` module.

#![deny(
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks,
    clippy::unnecessary_safety_comment,
    clippy::unnecessary_safety_doc
)]

pub mod security;

// The one boundary where C pointers are read and written.
#[expect(
    unsafe_code,
    reason = "the C boundary; its invariants are recorded in SAFETY.md"
)]
pub mod ffi;
