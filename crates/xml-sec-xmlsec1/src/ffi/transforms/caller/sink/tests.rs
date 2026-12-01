use super::super::super::super::nodeset::{
    XmlSecNodeSet, xmlSecNodeSetDestroy, xmlSecNodeSetGetChildren,
};
use super::super::super::super::tree::{XmlDoc, nodes};
use super::super::super::ctx::{xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
use super::super::super::{xmlSecTransformDestroy, xmlSecTransformPushBin, xmlSecTransformPushXml};
use super::{Membership, SinkState, create};
use xml_sec::xmldsig::caller::{CallerAllowance, CallerLimit, CallerNodeSet as _};

const AMPLE: CallerAllowance = CallerAllowance {
    octets: 0,
    nodes: 64,
    node_tests: 64,
};

fn parse(xml: &[u8]) -> *mut XmlDoc {
    // SAFETY: `xml` holds its length in bytes.
    let doc = unsafe { crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0) };
    assert!(!doc.is_null());
    doc
}

/// The subtree of `doc`'s root element, with its attributes.
fn subtree(doc: *mut XmlDoc) -> *mut XmlSecNodeSet {
    // SAFETY: a live document and its element.
    let set = unsafe { xmlSecNodeSetGetChildren(doc, nodes::root_element(doc), 1, 0) };
    assert!(!set.is_null());
    set
}

/// The results of pushing `sets` in turn into a sink for `document`.
fn push_sets(state: &mut SinkState, sets: &[*mut XmlSecNodeSet]) -> Vec<std::ffi::c_int> {
    // SAFETY: a fresh context and sink, destroyed before the state; the sets
    // are live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let sink = create(state);
        assert!(!sink.is_null());
        let pushed = sets
            .iter()
            .map(|&set| xmlSecTransformPushXml(sink, set, ctx))
            .collect();
        xmlSecTransformDestroy(sink);
        xmlSecTransformCtxDestroy(ctx);
        pushed
    }
}

/// A klass's output is held to the operation's allowance as it arrives: the
/// chunk that crosses it is refused and nothing beyond it is kept, rather
/// than the whole output being collected and measured afterwards.
#[test]
fn the_sink_refuses_octets_beyond_its_limit() {
    let mut state = SinkState::new(
        CallerAllowance {
            octets: 4,
            nodes: 0,
            node_tests: 0,
        },
        std::ptr::null_mut(),
    );
    // SAFETY: a fresh context and sink, destroyed before the state.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let sink = create(&mut state);
        assert!(!sink.is_null());
        assert_eq!(xmlSecTransformPushBin(sink, b"abc".as_ptr(), 3, 0, ctx), 0);
        assert!(xmlSecTransformPushBin(sink, b"defgh".as_ptr(), 5, 1, ctx) < 0);
        xmlSecTransformDestroy(sink);
        xmlSecTransformCtxDestroy(ctx);
    }
    assert_eq!(state.exceeded, Some(CallerLimit::Octets));
    assert_eq!(state.bytes, b"abc");
}

/// Reading a pushed node set spends the operation's membership tests and
/// node allowance before each test and each member it keeps: an allowance
/// too small for the document refuses the set instead of reading it whole.
#[test]
fn reading_a_pushed_set_is_held_to_the_allowance() {
    let doc = parse(b"<r a=\"1\"><k/><k/></r>");
    let set = subtree(doc);
    let mut tests = AMPLE.node_tests;
    // SAFETY: a live set of a readable tree.
    let read =
        unsafe { Membership::of(set, doc, &mut tests, AMPLE.nodes) }.expect("ample allowance");
    let root_node = nodes::tree_node(nodes::root_element(doc))
        .map(|(_, node)| xml_sec::document::external::ExternalNode::from(node))
        .expect("tree node");
    assert!(read.contains_node(root_node));
    for (mut tests, held, limit) in [
        (2, AMPLE.nodes, CallerLimit::NodeTests),
        (AMPLE.node_tests, 1, CallerLimit::Nodes),
    ] {
        // SAFETY: as above.
        let read = unsafe { Membership::of(set, doc, &mut tests, held) };
        assert_eq!(read.err(), Some(limit));
    }
    // SAFETY: the set and document this test made.
    unsafe { xmlSecNodeSetDestroy(set) };
    xml_sec_libxml2::document::free(doc);
}

/// Each element's attributes and namespace nodes are answered by name, in any
/// order the document declares them: held ones are found, a name of another
/// namespace or prefix is not, and a default namespace the element does not
/// declare goes with its element.
#[test]
fn membership_answers_each_attribute_and_binding_by_name() {
    let doc =
        parse(b"<r xmlns:z=\"urn:z\" xmlns:a=\"urn:a\" z:m=\"1\" b=\"2\" a:m=\"3\" a=\"4\"/>");
    let set = subtree(doc);
    let mut tests = AMPLE.node_tests;
    // SAFETY: a live set of a readable tree.
    let read =
        unsafe { Membership::of(set, doc, &mut tests, AMPLE.nodes) }.expect("ample allowance");
    let root = nodes::tree_node(nodes::root_element(doc))
        .map(|(_, node)| xml_sec::document::external::ExternalNode::from(node))
        .expect("tree node");
    for (namespace, name) in [
        (Some("urn:z"), "m"),
        (None, "b"),
        (Some("urn:a"), "m"),
        (None, "a"),
    ] {
        assert!(
            read.contains_attribute(root, namespace, name),
            "{namespace:?} {name}"
        );
    }
    assert!(!read.contains_attribute(root, None, "m"));
    assert!(!read.contains_attribute(root, Some("urn:b"), "m"));
    assert!(read.contains_namespace(root, Some("z"), "urn:z"));
    assert!(read.contains_namespace(root, Some("a"), "urn:a"));
    assert!(read.contains_namespace(root, None, ""));
    // SAFETY: the set and document this test made.
    unsafe { xmlSecNodeSetDestroy(set) };
    xml_sec_libxml2::document::free(doc);
}

/// Every push spends the same allowance of membership tests: a klass that
/// pushes a set twice cannot read the document twice on one allowance.
#[test]
fn pushes_share_one_allowance_of_tests() {
    let doc = parse(b"<r a=\"1\"><k/><k/></r>");
    let set = subtree(doc);
    let mut tests = AMPLE.node_tests;
    // SAFETY: a live set of a readable tree.
    unsafe { Membership::of(set, doc, &mut tests, AMPLE.nodes) }.expect("ample allowance");
    let one_read = AMPLE.node_tests - tests;
    let mut state = SinkState::new(
        CallerAllowance {
            node_tests: one_read * 2 - 1,
            ..AMPLE
        },
        doc,
    );
    assert_eq!(push_sets(&mut state, &[set, set]), [0, -1]);
    assert_eq!(state.exceeded, Some(CallerLimit::NodeTests));
    // SAFETY: the set and document this test made.
    unsafe { xmlSecNodeSetDestroy(set) };
    xml_sec_libxml2::document::free(doc);
}

/// A null set holds every node of the document, so it is held to the node
/// allowance as any set is: a document larger than the allowance refuses
/// it, one within the allowance is read whole.
#[test]
fn a_null_set_is_held_to_the_node_allowance() {
    let doc = parse(b"<r a=\"1\"><k/><k/></r>");
    let mut small = SinkState::new(CallerAllowance { nodes: 2, ..AMPLE }, doc);
    assert_eq!(push_sets(&mut small, &[std::ptr::null_mut()]), [-1]);
    assert_eq!(small.exceeded, Some(CallerLimit::Nodes));
    let mut ample = SinkState::new(AMPLE, doc);
    assert_eq!(push_sets(&mut ample, &[std::ptr::null_mut()]), [0]);
    assert!(ample.nodes.is_some());
    xml_sec_libxml2::document::free(doc);
}

/// Nodes of another document have no name in the operation's document, so a
/// set of them is refused rather than read as the colliding nodes there.
#[test]
fn a_set_of_another_document_is_refused() {
    let doc = parse(b"<r><k/></r>");
    let other = parse(b"<r><k/></r>");
    let set = subtree(other);
    let mut state = SinkState::new(AMPLE, doc);
    assert_eq!(push_sets(&mut state, &[set]), [-1]);
    assert!(state.foreign);
    assert!(state.nodes.is_none());
    // SAFETY: the set and documents this test made.
    unsafe { xmlSecNodeSetDestroy(set) };
    xml_sec_libxml2::document::free(other);
    xml_sec_libxml2::document::free(doc);
}
