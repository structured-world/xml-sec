//! The `xml-sec-fips` C library: the clean C API of `xml-sec-capi` built with
//! the AWS-LC FIPS provider. The library's exports are those of
//! `xml-sec-capi`; this crate only gives them their own package name.
#![forbid(unsafe_code)]

// Linked for its `#[unsafe(no_mangle)]` functions, which become this
// library's exports.
extern crate xml_sec_capi;
