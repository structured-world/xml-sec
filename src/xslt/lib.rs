#![deny(unsafe_code)]
#![forbid(clippy::unwrap_used)]
//! A parser-independent XSLT 1.0 compiler and execution engine.
//!
//! Compilation and execution are separate: [`Compiler`] produces an immutable
//! [`Stylesheet`] which can be shared between threads and applied repeatedly.
//! The crate performs no implicit filesystem, network, or environment access.
//! Principal and resolver-provided XML bytes honor declarations, BOMs, UTF-16
//! initial patterns, and explicit encoding metadata through [`Document::parse_bytes`]
//! and [`Compiler::compile_bytes`]. Untrusted source documents use
//! [`Document::parse_with_budget`] or [`Document::parse_bytes_with_budget`] so decoded bytes,
//! arena nodes, element depth, entity-reference count and expansion bytes, and namespace-scope
//! storage are rejected before their corresponding work or allocations.
//!
//! ```
//! # #[cfg(not(feature = "embedded"))]
//! # {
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
//! # }
//! ```

mod budget;
mod compiler;
mod environment;
mod error;
mod expression;
mod exslt_date;
mod lexical;
mod model;
mod number;
mod resolver;
mod runtime;
mod serializer;
mod value;
mod xpath;

pub use budget::{
    BudgetKind, CompileBudget, ExecutionBudget, ExecutionUsage, ParseBudget, ParseUsage, Reported,
    UnwoundUsage, XmlBaseBudget,
};
pub use compiler::{Compiler, Stylesheet, UnboundPrefixLists};
pub use environment::{Clock, ExecutionEnvironment, FixedClock, SystemClock};
pub use error::{Error, ErrorKind, Result};
pub use model::{
    AfterProlog, Attribute, Document, DocumentBuilder, ExpandedName, Namespace, Node, NodeId,
    NodeKind, NodeReference, SourceText,
};
pub use resolver::{
    AccessDenialReason, NoResolver, ResolvePurpose, ResolveRequest, ResolvedResource, Resolver,
    ResourceAccess, ResourceIdentity, XmlAdmissionLimits,
};
// The embedding resolves a request as the engine does before it checks the URI.
#[cfg(feature = "embedded")]
pub(crate) use resolver::resolve_uri_reference;
// The node-set source's tests compare its prolog with the parse's.
#[cfg(all(test, feature = "embedded"))]
pub(crate) use model::prolog_read;
#[cfg(feature = "benchmark-internals")]
#[doc(hidden)]
pub use runtime::MeasuredTree;
pub use runtime::{ExecutionOptions, Message, Parameters, SecondaryOutput, TransformResult};
pub use serializer::{OutputDefinition, OutputMethod, SerializedOutput};
pub use value::Value;
