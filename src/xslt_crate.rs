//! A parser-independent XSLT 1.0 compiler and execution engine.
//!
//! Compilation and execution are separate: [`Compiler`] produces an immutable
//! [`Stylesheet`] which can be shared between threads and applied repeatedly.
//! The crate performs no implicit filesystem, network, or environment access:
//! stylesheet modules and `document()` resources come only from the caller's
//! [`Resolver`], and [`NoResolver`] refuses all of them.
//!
//! Principal and resolver-provided XML bytes honor declarations, BOMs, UTF-16
//! initial patterns, and explicit encoding metadata through [`Document::parse_bytes`]
//! and [`Compiler::compile_bytes`]. Untrusted source documents use
//! [`Document::parse_with_budget`] or [`Document::parse_bytes_with_budget`] so decoded bytes,
//! arena nodes, element depth, entity-reference count and expansion bytes, and namespace-scope
//! storage are rejected before their corresponding work or allocations.
//!
//! ```
//! use std::sync::Arc;
//! use xml_sec_xslt::{CompileBudget, Compiler, NoResolver};
//!
//! let stylesheet = Compiler::new(
//!     Arc::new(NoResolver),
//!     CompileBudget::new(64 * 1024, 0, 128, 256 * 1024),
//! ).compile(
//!     r#"<xsl:stylesheet version="1.0"
//!          xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
//!          <xsl:template match="/"><result/></xsl:template>
//!        </xsl:stylesheet>"#,
//!     None,
//! ).expect("stylesheet compiles");
//! assert_eq!(stylesheet.resource_identities(), []);
//! ```

// The library root of the standalone engine. `xml-sec` mounts the same modules
// under the same names in its own root, so `crate::` paths resolve in both.
// Every module below lies in this file's directory at the path it has in a
// package, where this file is `src/lib.rs`.

#![deny(unsafe_code)]

#[cfg(not(feature = "std"))]
compile_error!("the XSLT engine needs the standard library: enable the `std` feature");

extern crate alloc;
// The XPath engine's own XML parser only builds test documents.
#[cfg(test)]
#[macro_use]
extern crate peresil;

#[allow(dead_code)]
mod collections;
mod hard_limits {
    pub(crate) mod xpath;
}
#[allow(dead_code, unused_imports, missing_docs)]
#[path = "sxd_document/lib.rs"]
mod sxd_document;
#[allow(dead_code, unused_imports, missing_docs)]
#[path = "sxd_xpath/lib.rs"]
mod sxd_xpath;
#[allow(dead_code)]
#[path = "xml_input/shared.rs"]
mod xml_input_shared;
#[path = "xslt/lib.rs"]
mod xslt;

#[cfg(test)]
pub(crate) use sxd_document::{Package, QName, dom};
pub(crate) use sxd_document::{StorageRequirements, XML_NS_PREFIX, XML_NS_URI, str, string_pool};
#[cfg(test)]
pub(crate) use sxd_xpath::{Context, Factory};
pub(crate) use sxd_xpath::{
    OwnedPrefixedName, OwnedQName, axis, context, expression, function, node_test,
    node_to_num_with_context, nodeset, parser, runtime, str_to_num, token, tokenizer,
};

pub use xslt::*;

/// Compiles and runs the example of the crate's README.
#[cfg(doctest)]
#[doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))]
struct Readme;
