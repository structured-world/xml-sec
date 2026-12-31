#![deny(unsafe_code)]
#![forbid(clippy::unwrap_used)]
//! The XSLT 1.0 compiler and execution engine.
//!
//! The public API of the `xml-sec-xslt` library, whose root is
//! `src/xslt_crate.rs`; `xml-sec` depends on that library for its XSLT
//! transform.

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
#[cfg(feature = "benchmark-internals")]
#[doc(hidden)]
pub use runtime::MeasuredTree;
pub use runtime::{ExecutionOptions, Message, Parameters, SecondaryOutput, TransformResult};
pub use serializer::{OutputDefinition, OutputMethod, SerializedOutput};
pub use value::Value;
