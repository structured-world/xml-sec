use super::super::super::ctx::{xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
use super::super::super::{xmlSecTransformDestroy, xmlSecTransformPushBin};
use super::{SinkState, create};
use xml_sec::xmldsig::caller::CallerAllowance;

/// A klass's output is held to the operation's allowance as it arrives: the
/// chunk that crosses it is refused and nothing beyond it is kept, rather
/// than the whole output being collected and measured afterwards.
#[test]
fn the_sink_refuses_octets_beyond_its_limit() {
    let mut state = SinkState::new(CallerAllowance {
        octets: 4,
        nodes: 0,
        node_tests: 0,
    });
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
    assert!(state.exceeded);
    assert_eq!(state.bytes, b"abc");
}

/// Reading a pushed node set spends the operation's membership tests and
/// node allowance before each test and each member it keeps: an allowance
/// too small for the document refuses the set instead of reading it whole.
#[test]
fn reading_a_pushed_set_is_held_to_the_allowance() {
    use super::super::super::super::nodeset::{xmlSecNodeSetDestroy, xmlSecNodeSetGetChildren};
    use super::super::super::super::tree::nodes;
    use super::Membership;
    use xml_sec::xmldsig::caller::CallerNodeSet as _;
    let xml = b"<r a=\"1\"><k/><k/></r>";
    // SAFETY: `xml` holds its length in bytes.
    let doc = unsafe { crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0) };
    assert!(!doc.is_null());
    let root = nodes::root_element(doc);
    // SAFETY: a live document and its element.
    let set = unsafe { xmlSecNodeSetGetChildren(doc, root, 1, 0) };
    let ample = CallerAllowance {
        octets: 0,
        nodes: 64,
        node_tests: 64,
    };
    // SAFETY: a live set of a readable tree.
    let read = unsafe { Membership::of(set, ample) }.expect("ample allowance");
    let root_node = nodes::tree_node(root)
        .map(|(_, node)| xml_sec::document::external::ExternalNode::from(node))
        .expect("tree node");
    assert!(read.contains_node(root_node));
    for allowance in [
        CallerAllowance {
            node_tests: 2,
            ..ample
        },
        CallerAllowance { nodes: 1, ..ample },
    ] {
        // SAFETY: as above.
        assert!(unsafe { Membership::of(set, allowance) }.is_none());
    }
    // SAFETY: the set and document this test made.
    unsafe { xmlSecNodeSetDestroy(set) };
    xml_sec_libxml2::document::free(doc);
}
