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
    /// caller's tree it was projected from. As input, a step of this kind
    /// runs only on a tree-backed document, whose nodes the caller can
    /// address, and is refused before it runs on any other, also when the set
    /// is empty. As output, the set lands on the caller's tree the chain
    /// started on, also after a step that gave octets; it is refused on a
    /// document without that tree and on a parse of the chain's octets.
    NodeSet,
    /// As input, whichever the preceding step gives, as libxmlsec1 pushes a
    /// node set to a klass that takes both; a node set of a document without
    /// tree nodes reaches the step as its inclusive C14N 1.0. As output, the
    /// kind the step receives, as a libxmlsec1 klass giving both passes on
    /// what it is pushed: the core resolves it where it reads the chain,
    /// where a caller step giving a node set puts the chain back on the
    /// caller's tree.
    Either,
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
pub enum CallerData<'a> {
    /// Octets.
    Octets(Vec<u8>),
    /// A node set of the operation's document, which the core reads node by
    /// node through its membership test.
    #[cfg(feature = "external-tree")]
    NodeSet(alloc::boxed::Box<dyn CallerNodeSet + 'a>),
    #[doc(hidden)]
    #[cfg(not(feature = "external-tree"))]
    __Nodes(core::marker::PhantomData<&'a ()>),
}

impl core::fmt::Debug for CallerData<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Octets(bytes) => formatter.debug_tuple("Octets").field(bytes).finish(),
            #[cfg(feature = "external-tree")]
            Self::NodeSet(_) => formatter.write_str("NodeSet(..)"),
            #[cfg(not(feature = "external-tree"))]
            Self::__Nodes(_) => formatter.write_str("NodeSet(..)"),
        }
    }
}

/// A node set a caller transform produced, as a membership test over the
/// nodes of the caller's tree; the core asks it about every node of the
/// operation's document, as libxmlsec1 asks its own node sets.
#[cfg(feature = "external-tree")]
pub trait CallerNodeSet {
    /// Whether the set holds the document, element, text, comment or
    /// processing-instruction node `node`.
    fn contains_node(&self, node: crate::document::external::ExternalNode) -> bool;

    /// Whether the set holds the attribute `local_name` in `namespace` of
    /// the element `owner`.
    fn contains_attribute(
        &self,
        owner: crate::document::external::ExternalNode,
        namespace: Option<&str>,
        local_name: &str,
    ) -> bool;

    /// Whether the set holds the namespace node binding `prefix` (`None`
    /// for the default namespace) to `uri` in scope at the element `owner`.
    fn contains_namespace(
        &self,
        owner: crate::document::external::ExternalNode,
        prefix: Option<&str>,
        uri: &str,
    ) -> bool;
}

/// A list of nodes, as [`crate::xmldsig::select`] returns them or a caller
/// transform receives them, as a node set: sorted once, so each membership
/// test the core asks for every node of the document is a binary search.
///
/// # Examples
///
/// ```
/// use xml_sec::document::external::ExternalNode;
/// use xml_sec::xmldsig::caller::{CallerNodeSet, SelectedNodeSet};
/// use xml_sec::xmldsig::select::SelectedNode;
///
/// let set = SelectedNodeSet::from(vec![
///     SelectedNode::Node(ExternalNode(7)),
///     SelectedNode::Node(ExternalNode(3)),
/// ]);
/// assert!(set.contains_node(ExternalNode(3)));
/// assert!(!set.contains_node(ExternalNode(5)));
/// ```
#[cfg(feature = "external-tree")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectedNodeSet<'a> {
    sorted: Vec<crate::xmldsig::select::SelectedNode<'a>>,
}

#[cfg(feature = "external-tree")]
impl<'a> From<Vec<crate::xmldsig::select::SelectedNode<'a>>> for SelectedNodeSet<'a> {
    fn from(mut nodes: Vec<crate::xmldsig::select::SelectedNode<'a>>) -> Self {
        nodes.sort_unstable();
        nodes.dedup();
        Self { sorted: nodes }
    }
}

#[cfg(feature = "external-tree")]
impl<'a> From<&[crate::xmldsig::select::SelectedNode<'a>]> for SelectedNodeSet<'a> {
    fn from(nodes: &[crate::xmldsig::select::SelectedNode<'a>]) -> Self {
        Self::from(nodes.to_vec())
    }
}

#[cfg(feature = "external-tree")]
impl SelectedNodeSet<'_> {
    fn holds(&self, node: &crate::xmldsig::select::SelectedNode<'_>) -> bool {
        self.sorted.binary_search(node).is_ok()
    }
}

#[cfg(feature = "external-tree")]
impl CallerNodeSet for SelectedNodeSet<'_> {
    fn contains_node(&self, node: crate::document::external::ExternalNode) -> bool {
        self.holds(&crate::xmldsig::select::SelectedNode::Node(node))
    }

    fn contains_attribute(
        &self,
        owner: crate::document::external::ExternalNode,
        namespace: Option<&str>,
        local_name: &str,
    ) -> bool {
        self.holds(&crate::xmldsig::select::SelectedNode::Attribute {
            owner,
            namespace,
            local_name,
        })
    }

    fn contains_namespace(
        &self,
        owner: crate::document::external::ExternalNode,
        prefix: Option<&str>,
        uri: &str,
    ) -> bool {
        self.holds(&crate::xmldsig::select::SelectedNode::Namespace { owner, prefix, uri })
    }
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
    /// Membership tests (nodes, attributes and namespace nodes) a node set
    /// the step produces may still take to read, as a built-in filter's
    /// tests are bounded. The step lowers it by the tests it spends, and
    /// the operation's node-set filter work is charged for them, whether
    /// the step completes or not.
    pub node_tests: usize,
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
    /// The part of its [`CallerAllowance`] the step needed more of, if
    /// that is why it stopped: the operation then fails with the resource
    /// limit of the budget the allowance came from, as a built-in step does.
    pub exceeded: Option<CallerLimit>,
}

/// A part of a [`CallerAllowance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallerLimit {
    /// [`CallerAllowance::octets`].
    Octets,
    /// [`CallerAllowance::nodes`].
    Nodes,
    /// [`CallerAllowance::node_tests`].
    NodeTests,
}

/// One transform the caller implements for one `<Transform>` element.
pub trait CallerTransform {
    /// Run the step over `input`, which has the kind of
    /// [`CallerTransformShape::input`], producing data of the kind of
    /// [`CallerTransformShape::output`] within `allowance`, lowering its
    /// [`CallerAllowance::node_tests`] by the membership tests it spends.
    ///
    /// # Errors
    /// Any failure of the step; the operation fails with it.
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: &mut CallerAllowance,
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

    /// The shape of the transform of single `<Transform>` elements of a
    /// tree-backed document, named by their nodes of the caller's tree, where
    /// it differs from the shape [`Self::algorithms`] gives their algorithm
    /// (a transform whose parameters decide what it takes or gives). The core
    /// reads it once per operation, with the algorithms; none by default.
    #[cfg(feature = "external-tree")]
    fn element_shapes(
        &self,
    ) -> Vec<(
        crate::document::external::ExternalNode,
        CallerTransformShape,
    )> {
        Vec::new()
    }

    /// The transform of `algorithm` for the `<Transform>` element
    /// `transform`, which holds its parameters; `None` when the caller has
    /// none for that element.
    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform>;
}
