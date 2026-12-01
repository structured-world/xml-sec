//! Node sets crossing between a chain and a caller transform: the core's
//! projection as the caller's tree nodes, and back.

use crate::c14n::scratch::{List as _, Scratch};
use crate::xml::dom::Node;
use crate::xml::dom::storage::Storage as DomStorage;

use super::super::caller::CallerNodeSet;
use super::super::select::SelectedNode;
use super::super::types::projection::{Keys, Projection};
use super::super::types::{NodeSetMaterializationBudget, TransformError};

/// The members of `nodes` as the caller's tree nodes, in document order: a
/// node, then its namespace nodes, then its attributes. A text node joined
/// from adjacent tree text is each of its tree nodes. Every node, namespace
/// and attribute tested is charged to `filter`, as a built-in filter's tests
/// are; the list holds no more than the members of `nodes`, which their
/// projection already bounds, and the tree nodes of their joined text. It is
/// held in `scratch`, so a query's memory account admits it.
///
/// # Errors
/// A member with no node of the caller's tree (an untree-backed document,
/// text an entity produced), or an exhausted budget.
pub(super) fn selected_nodes<'d, K: Keys, D: DomStorage, S: Scratch>(
    nodes: &Projection<'d, K, D>,
    filter: &super::NodeFilterWorkBudget,
    scratch: &S,
) -> Result<S::Values<SelectedNode<'d>>, TransformError> {
    let document = nodes.document();
    nodes.admit_walk(document.node_count())?;
    let external = |node: Node<'d, 'd, D>| {
        document
            .external_node(node.id())
            .ok_or(TransformError::CrossDocumentNodeSetInput)
    };
    let mut selected = scratch.values();
    for node in document.root().descendants() {
        // Each namespace and attribute of an element, and the node itself:
        // once for each tree node of joined text, as reading the set back
        // charges each.
        filter.charge(node.namespaces().len() + node.attributes().len())?;
        let run = document.external_text_run(node.id());
        filter.charge(run.map_or(1, <[_]>::len))?;
        if nodes.contains_tree(node)? {
            match run {
                Some(run) => {
                    for part in run {
                        selected.push(SelectedNode::Node(
                            part.ok_or(TransformError::CrossDocumentNodeSetInput)?,
                        ))?;
                    }
                }
                None => selected.push(SelectedNode::Node(external(node)?))?,
            }
        }
        if !node.is_element() {
            continue;
        }
        for (ordinal, namespace) in node.namespaces().enumerate() {
            if nodes.contains_namespace_at(node, ordinal)? {
                selected.push(SelectedNode::Namespace {
                    owner: external(node)?,
                    prefix: namespace.name(),
                    uri: namespace.uri(),
                })?;
            }
        }
        for (ordinal, attribute) in node.attributes().enumerate() {
            if nodes.contains_attribute_at(node, ordinal)? {
                selected.push(SelectedNode::Attribute {
                    owner: external(node)?,
                    namespace: attribute.namespace(),
                    local_name: attribute.name(),
                })?;
            }
        }
    }
    Ok(selected)
}

/// The projection over the document of `like` holding the nodes `set`
/// holds, read node by node and charged to `budget` as a built-in step's
/// output is; every node, namespace and attribute tested is charged to
/// `filter`, as a built-in filter's tests are. A text node joined from
/// adjacent tree text is held when the set holds all of its tree nodes and
/// left out when it holds none. A node with no node of the caller's tree
/// (text an entity produced) is one the set cannot hold, so it is left out.
///
/// # Errors
/// A set holding part of a joined text node, which the core's node holds
/// whole; an exhausted budget.
pub(super) fn projection_of<'d, K: Keys, D: DomStorage>(
    like: &Projection<'d, K, D>,
    set: &dyn CallerNodeSet,
    (budget, filter): (&NodeSetMaterializationBudget, &super::NodeFilterWorkBudget),
) -> Result<Projection<'d, K, D>, TransformError> {
    let document = like.document();
    like.admit_walk(document.node_count())?;
    let mut projection = like.empty_like();
    for node in document.root().descendants() {
        // Each namespace and attribute of an element; the node is charged
        // per membership test below, once for each part of joined text.
        filter.charge(node.namespaces().len() + node.attributes().len())?;
        let held = if let Some(run) = document.external_text_run(node.id()) {
            // A part with no tree node is not held: the set holds the whole
            // node only when it holds every part, and no part otherwise.
            let mut held = 0usize;
            let mut parts = 0usize;
            for part in run {
                filter.charge(1)?;
                parts += 1;
                if part.is_some_and(|part| set.contains_node(part)) {
                    held += 1;
                }
            }
            if held != 0 && held != parts {
                return Err(TransformError::CrossDocumentNodeSetInput);
            }
            held != 0
        } else {
            filter.charge(1)?;
            document
                .external_node(node.id())
                .is_some_and(|external| set.contains_node(external))
        };
        if held {
            projection.insert_tree(node, Some(budget))?;
        }
        if !node.is_element() {
            continue;
        }
        // An element with no tree node has no namespace or attribute the
        // set can name.
        let Some(owner) = document.external_node(node.id()) else {
            continue;
        };
        for (ordinal, namespace) in node.namespaces().enumerate() {
            if set.contains_namespace(owner, namespace.name(), namespace.uri()) {
                projection.insert_namespace_at(node, ordinal, budget)?;
            }
        }
        for (ordinal, attribute) in node.attributes().enumerate() {
            if set.contains_attribute(owner, attribute.namespace(), attribute.name()) {
                projection.insert_attribute_at(node, ordinal, budget)?;
            }
        }
    }
    Ok(projection)
}

#[cfg(test)]
mod tests;
