#![deny(unsafe_code)]
#![forbid(clippy::unwrap_used)]
//! The XSLT 1.0 compiler and execution engine.
//!
//! `xml-sec` compiles this module for its XSLT transform; `src/xslt_crate.rs`
//! is the root of the standalone engine library, whose public API it is.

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
