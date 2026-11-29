use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;

use super::super::super::select::SelectedNode;
use super::super::super::types::NodeSetMaterializationBudget;
use super::super::super::types::projection::{NativeKeys, Projection};
use super::super::NodeFilterWorkBudget;
use super::projection_of;
use crate::ParseError;
use crate::document::external::{ExternalNode, ExternalTree, TreeEdit, TreeEditError, TreeSink};
use crate::policy::{ResourcePolicy, VerificationPolicy};

/// `<r a="1"><k/></r>`, as a caller's tree reports it.
struct Tree;

impl ExternalTree for Tree {
    fn document(&self) -> ExternalNode {
        ExternalNode(1)
    }
    fn project(&self, sink: &mut TreeSink<'_>) -> Result<(), ParseError> {
        sink.begin_element(ExternalNode(2), "r", None, None)?;
        sink.attribute("a", None, None, "1", false)?;
        sink.open_element()?;
        sink.begin_element(ExternalNode(3), "k", None, None)?;
        sink.open_element()?;
        sink.end_element()?;
        sink.end_element()
    }
    fn apply(&mut self, _: &[TreeEdit<'_>]) -> Result<(), TreeEditError> {
        Err(TreeEditError("read-only".into()))
    }
    fn checkpoint(&mut self) -> usize {
        0
    }
    fn rollback(&mut self, _: usize) {}
    fn release(&mut self, _: usize) {}
}

/// Reading a caller's node set tests every node, namespace and attribute of
/// the document, and the node-set filter work of the operation pays for it:
/// an exhausted allowance refuses even an empty set.
#[test]
fn reading_a_caller_set_charges_the_filter_work() {
    let document =
        crate::XmlDocument::from_external_tree(Box::new(Tree), &VerificationPolicy::default())
            .expect("tree-backed document");
    let resources = ResourcePolicy::default();
    let materialization = NodeSetMaterializationBudget::with_limits(
        resources.max_node_set_entries,
        resources.max_node_set_owned_string_bytes,
        resources.max_node_set_cumulative_owned_string_bytes,
    );
    document.with_view(|view| {
        let like = Projection::subtree(view.document().root(), true, &materialization, NativeKeys)
            .expect("projection");
        let empty: Vec<SelectedNode<'_>> = Vec::new();
        let ample = NodeFilterWorkBudget {
            remaining: Cell::new(64),
            maximum: 64,
        };
        let read = projection_of(&like, &empty, (&materialization, &ample)).expect("ample work");
        assert_eq!(read.len(), 0);
        assert!(ample.remaining.get() < 64);
        let exhausted = NodeFilterWorkBudget {
            remaining: Cell::new(1),
            maximum: 1,
        };
        assert!(projection_of(&like, &empty, (&materialization, &exhausted)).is_err());
    });
}
