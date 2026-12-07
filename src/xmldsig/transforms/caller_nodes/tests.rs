use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;

use super::super::super::caller::SelectedNodeSet;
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

/// `<r>` holding `parts` adjacent text nodes, which the core joins into one.
struct Text {
    parts: u64,
}

impl ExternalTree for Text {
    fn document(&self) -> ExternalNode {
        ExternalNode(1)
    }
    fn project(&self, sink: &mut TreeSink<'_>) -> Result<(), ParseError> {
        sink.begin_element(ExternalNode(2), "r", None, None)?;
        sink.open_element()?;
        for part in 0..self.parts {
            sink.text(ExternalNode(3 + part), "t")?;
        }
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

fn materialization() -> NodeSetMaterializationBudget {
    let resources = ResourcePolicy::default();
    NodeSetMaterializationBudget::with_limits(
        resources.max_node_set_entries,
        resources.max_node_set_owned_string_bytes,
        resources.max_node_set_cumulative_owned_string_bytes,
    )
}

fn ample() -> NodeFilterWorkBudget {
    NodeFilterWorkBudget {
        remaining: Cell::new(64),
        maximum: 64,
    }
}

/// The filter work reading a caller's set over `<r>` with `parts` text nodes.
fn joined_text_work(parts: u64) -> usize {
    let document = crate::XmlDocument::from_external_tree(
        Box::new(Text { parts }),
        &VerificationPolicy::default(),
    )
    .expect("tree-backed document");
    let materialization = materialization();
    document.with_view(|view| {
        let like = Projection::subtree(view.document().root(), true, &materialization, NativeKeys)
            .expect("projection");
        let every = SelectedNodeSet::from(
            (2..3 + parts)
                .map(|node| SelectedNode::Node(ExternalNode(node)))
                .collect::<Vec<_>>(),
        );
        let filter = ample();
        projection_of(&like, &every, (&materialization, &filter)).expect("ample work");
        64 - filter.remaining.get()
    })
}

/// Each tree node of joined text is one membership test of the caller's set,
/// and each is charged: three parts cost two tests more than one.
#[test]
fn each_part_of_joined_text_is_charged() {
    assert_eq!(joined_text_work(3), joined_text_work(1) + 2);
}

/// The filter work naming the whole of `<r>` with `parts` text nodes as the
/// caller's nodes.
fn joined_text_naming_work(parts: u64) -> usize {
    use super::selected_nodes;
    let document = crate::XmlDocument::from_external_tree(
        Box::new(Text { parts }),
        &VerificationPolicy::default(),
    )
    .expect("tree-backed document");
    let materialization = materialization();
    document.with_view(|view| {
        let like = Projection::subtree(view.document().root(), true, &materialization, NativeKeys)
            .expect("projection");
        let filter = ample();
        let named = selected_nodes(&like, &filter, &crate::c14n::scratch::Native)
            .expect("ample work")
            .len();
        assert_eq!(named, usize::try_from(parts).expect("small") + 2);
        64 - filter.remaining.get()
    })
}

/// Naming joined text as the caller's nodes yields each of its tree nodes,
/// and each is charged, as reading it back charges each: three parts cost
/// two units more than one.
#[test]
fn each_named_part_of_joined_text_is_charged() {
    assert_eq!(joined_text_naming_work(3), joined_text_naming_work(1) + 2);
}

/// Text an entity produced has no node of the caller's tree, so a caller's
/// set cannot hold it: reading back a set of other nodes leaves it out
/// instead of refusing the whole output.
#[cfg(feature = "owned-tree")]
#[test]
fn text_without_a_tree_node_is_absent_from_a_callers_set() {
    let mut policy = VerificationPolicy::default();
    policy.xml.allow_internal_dtd = true;
    let tree = crate::document::owned_tree::OwnedTree::parse_with_policy(
        "<!DOCTYPE r [<!ENTITY e 'x'>]><r><a>t</a><b>&e;</b></r>",
        &policy,
    )
    .expect("the document parses");
    let document =
        crate::XmlDocument::from_external_tree(Box::new(tree), &policy).expect("the tree projects");
    let materialization = materialization();
    document.with_view(|view| {
        let tree = view.document();
        let like = Projection::subtree(tree.root(), true, &materialization, NativeKeys)
            .expect("projection");
        let a = tree
            .root()
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == "a")
            .expect("element a");
        let named: Vec<_> = a
            .descendants()
            .map(|node| SelectedNode::Node(tree.external_node(node.id()).expect("tree node")))
            .collect();
        let read = projection_of(
            &like,
            &SelectedNodeSet::from(named),
            (&materialization, &ample()),
        )
        .expect("a set of tree nodes reads back");
        assert_eq!(read.len(), 2);
    });
}

/// Naming a node set as the caller's nodes tests every node of the document,
/// and the operation's filter work pays for it: an exhausted allowance
/// refuses the walk.
#[test]
fn naming_a_set_for_the_caller_charges_the_filter_work() {
    use super::selected_nodes;
    let document =
        crate::XmlDocument::from_external_tree(Box::new(Tree), &VerificationPolicy::default())
            .expect("tree-backed document");
    let materialization = materialization();
    document.with_view(|view| {
        let like = Projection::subtree(view.document().root(), true, &materialization, NativeKeys)
            .expect("projection");
        let filter = ample();
        let native = crate::c14n::scratch::Native;
        assert_ne!(
            selected_nodes(&like, &filter, &native)
                .expect("ample work")
                .len(),
            0
        );
        assert!(filter.remaining.get() < 64);
        let exhausted = NodeFilterWorkBudget {
            remaining: Cell::new(1),
            maximum: 1,
        };
        assert!(selected_nodes(&like, &exhausted, &native).is_err());
    });
}

/// Two elements of one algorithm may take or give other data, as their
/// parameters decide: a shape the caller gives for an element is that
/// element's, and the algorithm's shape stays every other element's.
#[test]
fn an_element_keeps_its_own_shape() {
    use super::super::super::caller::{CallerDataKind, CallerTransformShape};
    use super::super::AdmittedCallers;
    let octets = CallerTransformShape {
        input: CallerDataKind::Octets,
        output: CallerDataKind::Octets,
    };
    let nodes = CallerTransformShape {
        input: CallerDataKind::NodeSet,
        output: CallerDataKind::NodeSet,
    };
    let admitted = AdmittedCallers {
        algorithms: alloc::vec![("urn:test:step".into(), octets)],
        elements: alloc::vec![(ExternalNode(3), nodes)],
    };
    let document =
        crate::XmlDocument::from_external_tree(Box::new(Tree), &VerificationPolicy::default())
            .expect("tree-backed document");
    document.with_view(|view| {
        let root = view.document().root_element();
        let child = root
            .children()
            .find(crate::xml::dom::Node::is_element)
            .expect("k");
        assert_eq!(admitted.shape("urn:test:step", child), Some(nodes));
        assert_eq!(admitted.shape("urn:test:step", root), Some(octets));
        assert_eq!(admitted.shape("urn:test:other", child), None);
    });
}

/// A chain that parsed octets again holds no node of the caller's tree, so a
/// step taking either receives that node set as its implicit C14N even in a
/// document naming the caller's nodes, and the audit names the conversion.
#[test]
fn a_reparsed_node_set_reaches_a_step_as_its_implicit_conversion() {
    use super::super::super::caller::{CallerDataKind, CallerTransformShape};
    use super::super::{
        CallerTransformStep, DEFAULT_IMPLICIT_C14N_URI, Transform, XPathExpression,
        transform_algorithms,
    };
    let document = crate::Document::parse("<r/>").expect("document");
    let either = Transform::Caller(CallerTransformStep {
        algorithm: "urn:test:step".into(),
        transform: document.root_element().id(),
        shape: CallerTransformShape {
            input: CallerDataKind::Either,
            output: CallerDataKind::Octets,
        },
    });
    let exclusive = crate::c14n::C14nAlgorithm::from_uri("http://www.w3.org/2001/10/xml-exc-c14n#")
        .expect("exclusive C14N");
    let reparsed = [
        Transform::C14n(exclusive),
        Transform::XPath(XPathExpression::new("true()")),
        either.clone(),
    ];
    let names_conversion = |chain: &[Transform]| {
        transform_algorithms(false, chain, true).any(|uri| uri == DEFAULT_IMPLICIT_C14N_URI)
    };
    assert!(names_conversion(&reparsed));
    // The document's own node set crosses as it is.
    assert!(!names_conversion(core::slice::from_ref(&either)));
    // A fragment of an external resource selects in a parse of it, which a
    // step taking either receives as its implicit C14N: the signing and
    // verification audits name the conversion there.
    let audited = |uri| {
        super::super::reference_transform_algorithms(
            Some(uri),
            core::slice::from_ref(&either),
            true,
        )
        .any(|algorithm| algorithm == DEFAULT_IMPLICIT_C14N_URI)
    };
    assert!(!audited("#target"));
    assert!(audited("doc.xml#target"));
}

/// A fragment of an external resource selects in a parse of that resource,
/// never in the caller's tree, so in a document naming the caller's nodes a
/// step taking and giving either still gives octets there; a same-document
/// URI hands it the caller's node set.
#[cfg(feature = "owned-tree")]
#[test]
fn an_external_fragment_holds_no_node_of_the_callers_tree() {
    use super::super::super::caller::{CallerDataKind, CallerTransformShape};
    use super::super::{
        AdmittedCallers, Transform, XPathSignatureParseBudget, parse_reference_transforms_in,
    };
    let policy = VerificationPolicy::default();
    let either = CallerTransformShape {
        input: CallerDataKind::Either,
        output: CallerDataKind::Either,
    };
    let gives = |uri: &str| {
        let tree = crate::document::owned_tree::OwnedTree::parse_with_policy(
            &alloc::format!(
                r#"<Reference xmlns="http://www.w3.org/2000/09/xmldsig#" URI="{uri}"><Transforms><Transform Algorithm="urn:test:step"/></Transforms></Reference>"#
            ),
            &policy,
        )
        .expect("the document parses");
        let document = crate::XmlDocument::from_external_tree(Box::new(tree), &policy)
            .expect("the tree projects");
        document.with_view(|view| {
            let transforms = view
                .document()
                .root_element()
                .children()
                .find(crate::xml::dom::Node::is_element)
                .expect("Transforms");
            let mut budget = XPathSignatureParseBudget::default();
            budget.admit_callers(AdmittedCallers {
                algorithms: alloc::vec![("urn:test:step".into(), either)],
                elements: Vec::new(),
            });
            let chain = parse_reference_transforms_in(
                transforms,
                crate::xmldsig::parse::XMLDSIG_NS,
                &mut budget,
                &crate::c14n::scratch::Native,
            )
            .expect("the chain parses");
            let [Transform::Caller(step)] = chain.as_slice() else {
                panic!("{chain:?}");
            };
            step.shape().output
        })
    };
    assert_eq!(gives("doc.xml#target"), CallerDataKind::Octets);
    assert_eq!(gives("#target"), CallerDataKind::NodeSet);
}

/// The list of the caller's nodes is held in the operation's scratch storage:
/// a query's memory account admits it, and one too small for it refuses it.
#[test]
fn naming_a_set_for_the_caller_is_held_to_the_memory_account() {
    use super::selected_nodes;
    use structured_asn1::memory::{Memory, MemoryAccount};
    let document =
        crate::XmlDocument::from_external_tree(Box::new(Tree), &VerificationPolicy::default())
            .expect("tree-backed document");
    let materialization = materialization();
    document.with_view(|view| {
        let like = Projection::subtree(view.document().root(), true, &materialization, NativeKeys)
            .expect("projection");
        let ample = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
        assert!(
            selected_nodes(
                &like,
                &self::ample(),
                &crate::c14n::scratch::Accounted(&ample)
            )
            .is_ok()
        );
        let small = Memory::new(std::sync::Arc::new(MemoryAccount::new(8, 1 << 24)));
        assert!(
            selected_nodes(
                &like,
                &self::ample(),
                &crate::c14n::scratch::Accounted(&small)
            )
            .is_err()
        );
    });
}

/// A step taking octets needs the implicit C14N of a node set before the
/// chain runs; one taking either receives a tree-backed node set as it is,
/// so the policy is not asked to admit a conversion that may never run.
#[test]
fn only_an_octet_step_declares_the_implicit_conversion() {
    use super::super::super::caller::{CallerDataKind, CallerTransformShape};
    use super::super::{CallerTransformStep, Transform, transform_chain_uses_implicit_c14n};
    let document = crate::Document::parse("<r/>").expect("document");
    let step = |input| {
        Transform::Caller(CallerTransformStep {
            algorithm: "urn:test:step".into(),
            transform: document.root_element().id(),
            shape: CallerTransformShape {
                input,
                output: CallerDataKind::Octets,
            },
        })
    };
    assert!(transform_chain_uses_implicit_c14n(
        false,
        &[step(CallerDataKind::Octets)]
    ));
    assert!(!transform_chain_uses_implicit_c14n(
        false,
        &[step(CallerDataKind::Either)]
    ));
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
        let empty = SelectedNodeSet::default();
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

/// A step read from a document keeps its algorithm and shape, has no
/// template form a builder could write (its parameters are the element it
/// was read from), and a request binds the caller's resolver by identity.
#[test]
fn a_caller_step_read_from_a_document() {
    use super::super::super::caller::{
        CallerDataKind, CallerElement, CallerTransform, CallerTransformShape, CallerTransforms,
    };
    use super::super::{
        AdmittedCallers, CallerBinding, Transform, XPathSignatureParseBudget,
        parse_transforms_with_budget,
    };
    const SHAPE: CallerTransformShape = CallerTransformShape {
        input: CallerDataKind::Octets,
        output: CallerDataKind::Octets,
    };
    struct Listing;
    impl CallerTransforms for Listing {
        fn algorithms(&self) -> Vec<(alloc::string::String, CallerTransformShape)> {
            alloc::vec![("urn:test:step".into(), SHAPE)]
        }
        fn resolve(&self, _: &str, _: &CallerElement<'_>) -> Option<&dyn CallerTransform> {
            None
        }
    }
    let listing = Listing;
    let mut budget = XPathSignatureParseBudget::default();
    budget.admit_callers(AdmittedCallers::read(&listing));
    let document = crate::Document::parse(
        r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"><Transform Algorithm="urn:test:step"/></Transforms>"#,
    )
    .expect("document");
    let transforms =
        parse_transforms_with_budget(document.root_element(), &mut budget).expect("admitted");
    let [Transform::Caller(step)] = transforms.as_slice() else {
        panic!("{transforms:?}");
    };
    assert_eq!(step.algorithm(), "urn:test:step");
    assert_eq!(step.shape(), SHAPE);
    #[cfg(feature = "xmldsig-sign")]
    {
        use crate::xmldsig::transforms::C14nAlgorithm;
        use crate::xmldsig::{
            DigestAlgorithm, ReferenceBuilder, SignatureAlgorithm, SignatureBuilder,
        };
        let template = SignatureBuilder::new(
            C14nAlgorithm::from_uri("http://www.w3.org/2001/10/xml-exc-c14n#").expect("C14N"),
            SignatureAlgorithm::HmacSha256,
        )
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#d")
                .transform(transforms[0].clone()),
        )
        .build_template();
        assert!(
            format!("{template:?}").contains("has no template form"),
            "{template:?}"
        );
    }
    let bound = CallerBinding(Some(&listing));
    assert_eq!(bound, bound);
    assert_eq!(CallerBinding(None), CallerBinding(None));
    assert_ne!(bound, CallerBinding(None));
    assert_eq!(format!("{bound:?}"), "CallerBinding(Some)");
    assert_eq!(format!("{:?}", CallerBinding(None)), "CallerBinding(None)");
}

/// A step giving the kind it receives gives a node set only where it is
/// handed one: a node-set step always, a step taking either while the chain
/// still holds nodes of the caller's tree, never after octets were parsed
/// again or on a document naming no caller nodes.
#[test]
fn a_step_giving_what_it_receives_resolves_by_position() {
    use super::super::super::caller::{CallerDataKind, CallerTransformShape};
    use super::super::ChainKinds;
    let shape = |input| CallerTransformShape {
        input,
        output: CallerDataKind::Either,
    };
    let gives = |kinds: ChainKinds, input| kinds.resolve(shape(input)).output;
    let nodes = ChainKinds::start(false, true);
    assert_eq!(
        gives(nodes, CallerDataKind::Either),
        CallerDataKind::NodeSet
    );
    assert_eq!(
        gives(nodes, CallerDataKind::NodeSet),
        CallerDataKind::NodeSet
    );
    assert_eq!(gives(nodes, CallerDataKind::Octets), CallerDataKind::Octets);
    let parsed = ChainKinds::start(false, false);
    assert_eq!(
        gives(parsed, CallerDataKind::Either),
        CallerDataKind::Octets
    );
    let mut reparsed = nodes;
    reparsed.advance(true, false);
    reparsed.advance(false, false);
    assert_eq!(
        gives(reparsed, CallerDataKind::Either),
        CallerDataKind::Octets
    );
    // A caller step giving a node set after octets lands on the caller's
    // tree again, which only a chain started on that tree has.
    let mut restored = reparsed;
    restored.advance(false, true);
    assert_eq!(
        gives(restored, CallerDataKind::Either),
        CallerDataKind::NodeSet
    );
    let mut unrestored = parsed;
    unrestored.advance(false, true);
    assert_eq!(
        gives(unrestored, CallerDataKind::Either),
        CallerDataKind::Octets
    );
    // A declared output is kept as it is.
    let fixed = CallerTransformShape {
        input: CallerDataKind::Either,
        output: CallerDataKind::Octets,
    };
    assert_eq!(nodes.resolve(fixed), fixed);
}

/// A caller step out of its allowance spent the cumulative budget the
/// allowance came from: the budget is exhausted, as a built-in step's overrun
/// exhausts it, so a later Reference of the request cannot spend the same
/// remainder again.
#[test]
fn a_caller_overrun_exhausts_the_cumulative_budget() {
    use super::super::super::caller::{CallerLimit, CallerTransformError};
    use super::super::{TransformExecutionBudget, caller_failure};
    for limit in [CallerLimit::Octets, CallerLimit::NodeTests] {
        let budget = TransformExecutionBudget::default();
        let failure = caller_failure(
            CallerTransformError {
                algorithm: "urn:test:step".into(),
                reason: "spent".into(),
                exceeded: Some(limit),
            },
            &budget,
        );
        assert!(
            matches!(failure, super::super::TransformError::Policy(_)),
            "{failure:?}"
        );
        assert_eq!(
            budget.c14n.remaining() == 0,
            limit == CallerLimit::Octets,
            "{limit:?}"
        );
        assert_eq!(
            budget.node_filter.remaining.get() == 0,
            limit == CallerLimit::NodeTests,
            "{limit:?}"
        );
    }
}
