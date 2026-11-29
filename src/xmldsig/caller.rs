//! Transforms the caller implements, run by the core as steps of a chain.
//!
//! A compatibility layer that lets its callers register their own transform
//! classes (libxmlsec1's custom transform klasses) offers them to one
//! operation through [`CallerTransforms`]. The core resolves an algorithm URI
//! it does not implement against that registry while it reads a chain, admits
//! it through the operation's policy as it admits a built-in algorithm, and
//! runs it as one step of its own plan: the preceding data is converted to
//! what the step consumes, and what the step produces is charged to the
//! operation's budgets as a built-in step's output is. A registered transform
//! extends what may run; it never widens what the policy admits.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Node;

/// The data a caller transform consumes or produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerDataKind {
    /// Octets.
    Octets,
    /// An exact node set of the operation's document, as the nodes of the
    /// caller's tree it was projected from. A step of this kind runs only on
    /// a tree-backed document, whose nodes the caller can address.
    NodeSet,
}

/// What one caller transform consumes and produces, which decides the
/// conversions around it (`XMLDSig` 1.1 section 4.4.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerTransformShape {
    /// What the step consumes; the preceding data is converted to it.
    pub input: CallerDataKind,
    /// What the step produces.
    pub output: CallerDataKind,
}

/// The data a caller transform receives, borrowed from the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerInput<'i, 'a> {
    /// Octets.
    Octets(&'i [u8]),
    /// Nodes of the caller's tree, in document order.
    #[cfg(feature = "external-tree")]
    NodeSet(&'i [crate::xmldsig::select::SelectedNode<'a>]),
    #[doc(hidden)]
    #[cfg(not(feature = "external-tree"))]
    __Nodes(core::marker::PhantomData<&'i &'a ()>),
}

/// The data a caller transform returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerData<'a> {
    /// Octets.
    Octets(Vec<u8>),
    /// Nodes of the caller's tree, in document order.
    #[cfg(feature = "external-tree")]
    NodeSet(Vec<crate::xmldsig::select::SelectedNode<'a>>),
    #[doc(hidden)]
    #[cfg(not(feature = "external-tree"))]
    __Nodes(core::marker::PhantomData<&'a ()>),
}

/// The most a caller transform may produce in one run: the operation's
/// remaining allowance for the output kind. A step producing more fails the
/// operation with the budget's limit, as a built-in step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerAllowance {
    /// Octets the step may still produce.
    pub octets: usize,
    /// Nodes the step may still produce.
    pub nodes: usize,
}

/// Why a caller transform did not complete: the operation fails with it as
/// a typed transform failure, never as a verification result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("caller transform {algorithm} failed: {reason}")]
pub struct CallerTransformError {
    /// The algorithm of the failed step.
    pub algorithm: String,
    /// The caller's account of the failure.
    pub reason: String,
}

/// One transform the caller implements for one `<Transform>` element.
pub trait CallerTransform {
    /// Run the step over `input`, which has the kind of
    /// [`CallerTransformShape::input`], producing data of the kind of
    /// [`CallerTransformShape::output`] within `allowance`.
    ///
    /// # Errors
    /// Any failure of the step; the operation fails with it.
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError>;
}

/// The `<Transform>` element a caller transform is resolved for, which holds
/// its parameters.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CallerElement<'n> {
    /// The element, in the document generation the chain runs over.
    pub node: Node<'n, 'n>,
}

impl CallerElement<'_> {
    /// The node of the caller's tree the element was projected from, for a
    /// tree-backed document; it names the element across the generations
    /// an operation that changes the document (signing) goes through.
    #[cfg(feature = "external-tree")]
    #[must_use]
    pub fn external(&self) -> Option<crate::document::external::ExternalNode> {
        self.node.document().external_node(self.node.id())
    }
}

/// The caller transforms one operation may run.
pub trait CallerTransforms {
    /// Every algorithm the caller implements a transform of, with its shape.
    /// The core reads the list once per operation; an algorithm it implements
    /// itself keeps its own transform.
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)>;

    /// The transform of `algorithm` for the `<Transform>` element
    /// `transform`, which holds its parameters; `None` when the caller has
    /// none for that element.
    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform>;
}
