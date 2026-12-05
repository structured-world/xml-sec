//! Node set algebra and walks over documents the core parsed: a member
//! whose node list is null contains every node, so the operations and types
//! decide membership alone; listed members are read through node handles.

use std::ffi::{c_int, c_void};

use super::{
    INTERSECTION, INVERT, NORMAL, SUBTRACTION, TREE, TREE_WITHOUT_COMMENTS, UNION, XmlSecNodeSet,
    xmlSecNodeSetAdd, xmlSecNodeSetAddList, xmlSecNodeSetContains, xmlSecNodeSetCreate,
    xmlSecNodeSetDestroy, xmlSecNodeSetDocDestroy, xmlSecNodeSetDuplicate,
    xmlSecNodeSetGetChildren,
};
use crate::ffi::tree::{XML_TEXT_NODE, XmlDoc, XmlNode, nodes};

fn parse(xml: &[u8]) -> *mut XmlDoc {
    // SAFETY: `xml` holds its length in bytes.
    let doc = unsafe { crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0) };
    assert!(!doc.is_null(), "the document parses");
    doc
}

fn set(kind: c_int) -> *mut XmlSecNodeSet {
    // SAFETY: a set over no document and no listed nodes.
    let set = unsafe { xmlSecNodeSetCreate(std::ptr::null_mut(), std::ptr::null_mut(), kind) };
    assert!(!set.is_null());
    set
}

/// A node set listing `listed` in that order.
fn listing(listed: &[*mut XmlNode]) -> *mut crate::ffi::tree::XmlNodeSet {
    let set = nodes::node_set(std::ptr::null::<XmlNode>());
    for &node in listed {
        nodes::node_set_add(set, node).expect("a live node is listed");
    }
    set
}

/// A duplicate is a shallow copy: the same members in order with their types
/// and operations, sharing the node lists, and destroying it frees neither
/// those lists nor the document, which the source still owns.
#[test]
fn a_duplicate_shares_the_node_lists_and_frees_none_of_them() {
    let doc = parse(b"<r><a/><b/></r>");
    let root = nodes::root_element(doc);
    let a = nodes::first_child(root);
    // SAFETY: the sets are live until destroyed and the nodes are live.
    unsafe {
        let source = xmlSecNodeSetCreate(doc, listing(&[a]), NORMAL);
        let inverted = xmlSecNodeSetCreate(doc, std::ptr::null_mut(), INVERT);
        assert_eq!(xmlSecNodeSetAdd(source, inverted, UNION), source);
        xmlSecNodeSetDocDestroy(source);
        let copy = xmlSecNodeSetDuplicate(source);
        assert!(!copy.is_null());
        assert_ne!(copy, source);
        assert_eq!((*copy).nodes, (*source).nodes);
        assert_eq!((*copy).kind, NORMAL);
        assert_eq!((*copy).destroy_nodes, 0);
        assert_eq!((*copy).destroy_doc, 0);
        let second = (*copy).next;
        assert_ne!(second, copy);
        assert_eq!((*second).kind, INVERT);
        assert_eq!((*second).op, UNION);
        assert_eq!((*second).next, copy);
        assert_eq!((*copy).prev, second);
        assert_eq!(xmlSecNodeSetContains(copy, a, root), 1);
        xmlSecNodeSetDestroy(copy);
        // The source's list and document are intact after the copy is gone.
        assert_eq!(xmlSecNodeSetContains(source, a, root), 1);
        xmlSecNodeSetDestroy(source);
    }
}

/// The first member is the base set, whatever its operation; each later one
/// combines with the result of those before it: intersection and
/// subtraction can only remove, union can only add back.
#[test]
fn operations_combine_in_list_order() {
    let doc = parse(b"<r/>");
    let element = nodes::root_element(doc);
    // SAFETY: the sets are live until destroyed and the node is live.
    unsafe {
        let all = set(NORMAL);
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 1);
        // The base set's own operation is not applied.
        (*all).op = SUBTRACTION;
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 1);
        let combined = xmlSecNodeSetAdd(all, set(INVERT), INTERSECTION);
        assert_eq!(combined, all);
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 0);
        xmlSecNodeSetAdd(all, set(NORMAL), UNION);
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 1);
        xmlSecNodeSetAdd(all, set(NORMAL), SUBTRACTION);
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 0);
        // An unknown operation of a later member answers no rather than
        // guessing.
        xmlSecNodeSetAdd(all, set(NORMAL), UNION);
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 1);
        (*(*all).prev).op = 9;
        assert_eq!(xmlSecNodeSetContains(all, element, std::ptr::null_mut()), 0);
        xmlSecNodeSetDestroy(all);
    }
    xml_sec_libxml2::document::free(doc);
}

/// Tree types without comments exclude comment nodes even when the list
/// contains everything; a null set contains every node.
#[test]
fn comments_and_null_sets() {
    let doc = parse(b"<r><!--c--></r>");
    let comment = nodes::first_child(nodes::root_element(doc));
    // SAFETY: as above.
    unsafe {
        let tree = set(TREE_WITHOUT_COMMENTS);
        assert_eq!(
            xmlSecNodeSetContains(tree, comment, std::ptr::null_mut()),
            0
        );
        xmlSecNodeSetDestroy(tree);
        assert_eq!(
            xmlSecNodeSetContains(std::ptr::null_mut(), comment, std::ptr::null_mut()),
            1
        );
        assert_eq!(
            xmlSecNodeSetContains(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
    }
    xml_sec_libxml2::document::free(doc);
}

/// Only a single-member set over the same document is appended; the
/// deprecated list form and a missing document are refused.
#[test]
fn refusals() {
    // SAFETY: the sets are live until destroyed.
    unsafe {
        let first = set(NORMAL);
        let second = set(NORMAL);
        xmlSecNodeSetAdd(first, second, UNION);
        // `second` is now a member of a two-member ring.
        let lone = set(NORMAL);
        assert!(xmlSecNodeSetAdd(lone, second, UNION).is_null());
        xmlSecNodeSetDestroy(lone);
        let other_doc = set(NORMAL);
        (*other_doc).doc = std::ptr::without_provenance_mut(8);
        assert!(xmlSecNodeSetAdd(first, other_doc, UNION).is_null());
        (*other_doc).doc = std::ptr::null_mut();
        xmlSecNodeSetDestroy(other_doc);
        assert!(xmlSecNodeSetAddList(first, std::ptr::null_mut(), UNION).is_null());
        assert!(xmlSecNodeSetAdd(first, std::ptr::null_mut(), UNION).is_null());
        assert!(
            xmlSecNodeSetGetChildren(std::ptr::null_mut(), std::ptr::null_mut(), 1, 0).is_null()
        );
        xmlSecNodeSetDestroy(first);
    }
}

/// The children of a node are a set over the node's own document: a parent
/// from another document is refused rather than paired with the wrong one.
#[test]
fn children_of_a_node_from_another_document_are_refused() {
    let doc = parse(b"<a><b/></a>");
    let other = parse(b"<c><d/></c>");
    // SAFETY: the documents and the set are used while live.
    unsafe {
        let root = nodes::root_element(other);
        assert!(xmlSecNodeSetGetChildren(doc, root, 1, 0).is_null());
        let own = xmlSecNodeSetGetChildren(other, root, 1, 0);
        assert!(!own.is_null(), "a node of the set's document is accepted");
        xmlSecNodeSetDestroy(own);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(other);
    }
}

/// Records each visited node's name, or a text node's content.
unsafe extern "C" fn record(
    _set: *mut XmlSecNodeSet,
    node: *mut XmlNode,
    _parent: *mut XmlNode,
    data: *mut c_void,
) -> c_int {
    // SAFETY: `data` is the vector the test owns.
    let seen = unsafe { &mut *data.cast::<Vec<String>>() };
    let text = if nodes::kind(node) == XML_TEXT_NODE {
        nodes::text(node)
    } else {
        nodes::name(node)
    };
    seen.push(text.unwrap_or_default());
    0
}

fn walk(set: *mut XmlSecNodeSet) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let data = (&raw mut seen).cast::<c_void>();
    // SAFETY: a live set; `record` writes to `seen`.
    let status = unsafe { super::xmlSecNodeSetWalk(set, Some(record), data) };
    assert_eq!(status, 0);
    seen
}

/// The walk calls back once per node of the set (the documented contract),
/// also when a listed node lies inside another listed subtree or a later
/// member adds nodes by union; libxmlsec1 walks only the listed subtrees.
#[test]
fn walk_visits_each_member_node_once() {
    let doc = parse(b"<r><a>x</a><b>y</b></r>");
    let a = nodes::first_child(nodes::root_element(doc));
    let b = nodes::next(a);
    // SAFETY: the sets are live until destroyed; each owns its node list.
    unsafe {
        let overlapping = xmlSecNodeSetCreate(doc, listing(&[a, nodes::first_child(a)]), NORMAL);
        assert_eq!(walk(overlapping), ["a", "x"]);
        xmlSecNodeSetDestroy(overlapping);

        let left = xmlSecNodeSetCreate(doc, listing(&[a]), TREE);
        let right = xmlSecNodeSetCreate(doc, listing(&[b]), TREE);
        let union = xmlSecNodeSetAdd(left, right, UNION);
        assert_eq!(walk(union), ["a", "x", "b", "y"]);
        xmlSecNodeSetDestroy(union);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A lone set, whatever its operation (the first member is the base set),
/// and a list of intersections are walked from their listed nodes in list
/// order; any other combination is walked over the whole document, in
/// document order.
#[test]
fn walk_follows_the_list_or_the_document() {
    let doc = parse(b"<r><a>x</a><b>y</b></r>");
    let a = nodes::first_child(nodes::root_element(doc));
    let b = nodes::next(a);
    // SAFETY: as above.
    unsafe {
        let reversed = xmlSecNodeSetCreate(doc, listing(&[b, a]), TREE);
        assert_eq!(walk(reversed), ["b", "y", "a", "x"]);
        xmlSecNodeSetDestroy(reversed);

        let union = xmlSecNodeSetAdd(
            std::ptr::null_mut(),
            xmlSecNodeSetCreate(doc, listing(&[b, a]), TREE),
            UNION,
        );
        assert_eq!(walk(union), ["b", "y", "a", "x"]);
        xmlSecNodeSetDestroy(union);

        let subtraction = xmlSecNodeSetAdd(
            std::ptr::null_mut(),
            xmlSecNodeSetCreate(doc, listing(&[a]), TREE),
            SUBTRACTION,
        );
        assert_eq!(walk(subtraction), ["a", "x"]);
        xmlSecNodeSetDestroy(subtraction);

        let left = xmlSecNodeSetCreate(doc, listing(&[b]), TREE);
        let right = xmlSecNodeSetCreate(doc, listing(&[a]), TREE);
        let joined = xmlSecNodeSetAdd(left, right, UNION);
        assert_eq!(walk(joined), ["a", "x", "b", "y"]);
        xmlSecNodeSetDestroy(joined);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A document a Rust caller parsed with an internal DTD and registered: its
/// entity references stay in the tree, the parsed replacement under each.
fn with_entity(xml: &str) -> *mut XmlDoc {
    let mut policy = xml_sec::policy::VerificationPolicy::default();
    policy.xml.allow_internal_dtd = true;
    let tree = xml_sec::document::owned_tree::OwnedTree::parse_with_policy(xml, &policy)
        .expect("the document parses");
    nodes::pointer_of(xml_sec_libxml2::handles::register(tree).expect("a handle"))
}

/// The replacement of an entity reference is content of the element that
/// holds the reference: a walk reaches it, and a tree set listing that
/// element holds it through the reference.
#[test]
fn entity_replacement_content_is_walked_and_held_by_its_element() {
    let doc = with_entity(r#"<!DOCTYPE r [<!ENTITY e "<b>t</b>">]><r>&e;</r>"#);
    let root = nodes::root_element(doc);
    let reference = nodes::first_child(root);
    let replaced = nodes::first_child(reference);
    // SAFETY: the sets are live until destroyed; each owns its node list.
    unsafe {
        let all = xmlSecNodeSetCreate(doc, std::ptr::null_mut(), TREE);
        assert!(
            walk(all).contains(&String::from("t")),
            "the walk enters the reference"
        );
        xmlSecNodeSetDestroy(all);
        let set = xmlSecNodeSetCreate(doc, listing(&[root]), TREE);
        assert_eq!(xmlSecNodeSetContains(set, replaced, reference), 1);
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A tree set listing the document node holds the whole document, as the
/// subtree of `/` (`XPath` Filter 2.0 section 3.4: nodes with an ancestor in
/// the set); libxmlsec1 stops the ancestor walk at elements.
#[test]
fn a_tree_set_of_the_document_node_holds_the_whole_document() {
    let doc = parse(b"<r><a>x</a></r>");
    let root = nodes::root_element(doc);
    let a = nodes::first_child(root);
    // SAFETY: the set is used while live and owns its node list.
    unsafe {
        let set = xmlSecNodeSetCreate(doc, listing(&[doc.cast()]), TREE);
        assert_eq!(xmlSecNodeSetContains(set, root, doc.cast()), 1);
        assert_eq!(xmlSecNodeSetContains(set, nodes::first_child(a), a), 1);
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A namespace node is in a listed set when the namespace node of the
/// element it is rendered on is listed, as libxmlsec1 compares them; for an
/// attribute parent that is the attribute's element.
#[test]
fn namespace_nodes_are_listed_by_their_element() {
    let doc = parse(br#"<r xmlns:p="urn:p"><c a="1"/></r>"#);
    let root = nodes::root_element(doc);
    let child = nodes::first_child(root);
    let attribute = nodes::attribute(child, "a", None);
    let declared = nodes::namespace_node(root, Some("p"));
    let inherited = nodes::namespace_node(child, Some("p"));
    // SAFETY: the set is used while live and owns its node list.
    unsafe {
        let set = xmlSecNodeSetCreate(doc, listing(&[inherited]), NORMAL);
        assert_eq!(xmlSecNodeSetContains(set, inherited, child), 1);
        assert_eq!(xmlSecNodeSetContains(set, declared, root), 0);
        assert_eq!(
            xmlSecNodeSetContains(set, declared, attribute.cast()),
            1,
            "an attribute parent stands for its element"
        );
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A namespace node has no children: libxmlsec1 refuses it as the parent of
/// a subtree set.
#[test]
fn a_namespace_node_is_not_a_subtree_parent() {
    let doc = parse(br#"<r xmlns:p="urn:p"/>"#);
    let declared = nodes::namespace_node(nodes::root_element(doc), Some("p"));
    // SAFETY: the document is live.
    unsafe {
        assert!(xmlSecNodeSetGetChildren(doc, declared, 1, 0).is_null());
    }
    xml_sec_libxml2::document::free(doc);
}

/// Both parent forms of a namespace node answer alike in a tree set: an
/// attribute parent is its element, so a listed attribute whose element is
/// not listed does not bring in the element's namespace nodes.
#[test]
fn an_attribute_parent_of_a_namespace_node_answers_as_its_element() {
    let doc = parse(br#"<r xmlns:p="urn:p"><c a="1"/></r>"#);
    let root = nodes::root_element(doc);
    let child = nodes::first_child(root);
    let attribute = nodes::attribute(child, "a", None);
    let inherited = nodes::namespace_node(child, Some("p"));
    // SAFETY: the set is used while live and owns its node list.
    unsafe {
        let set = xmlSecNodeSetCreate(doc, listing(&[attribute.cast()]), TREE);
        assert_eq!(xmlSecNodeSetContains(set, inherited, child), 0);
        assert_eq!(
            xmlSecNodeSetContains(set, inherited, attribute.cast()),
            0,
            "the attribute stands for its element"
        );
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}

/// A namespace node rendered on an element where its prefix is rebound to
/// another URI is not that element's namespace node: libxmlsec1 compares the
/// element, the prefix and the URI.
#[test]
fn a_shadowed_prefix_is_not_the_namespace_node_of_the_element() {
    let doc = parse(br#"<r xmlns:p="urn:a"><c xmlns:p="urn:b"/></r>"#);
    let root = nodes::root_element(doc);
    let child = nodes::first_child(root);
    let outer = nodes::namespace_node(root, Some("p"));
    let inner = nodes::namespace_node(child, Some("p"));
    // SAFETY: the set is used while live and owns its node list.
    unsafe {
        let set = xmlSecNodeSetCreate(doc, listing(&[inner]), NORMAL);
        assert_eq!(xmlSecNodeSetContains(set, inner, child), 1);
        assert_eq!(
            xmlSecNodeSetContains(set, outer, child),
            0,
            "urn:a is not what p binds at c"
        );
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}

/// The text of `set` as the dump writes it.
fn dumped(set: *mut XmlSecNodeSet) -> Vec<u8> {
    // SAFETY: a live set; the buffers are used while live.
    unsafe {
        let buffer = crate::ffi::buffer::xmlSecBufferCreate(0);
        let out = crate::ffi::transforms::io::xmlSecBufferCreateOutputBuffer(buffer);
        assert_eq!(super::xmlSecNodeSetDumpTextNodes(set, out), 0);
        assert!(crate::ffi::transforms::io::xmlOutputBufferClose(out) >= 0);
        let written = std::slice::from_raw_parts(
            crate::ffi::buffer::xmlSecBufferGetData(buffer),
            crate::ffi::buffer::xmlSecBufferGetSize(buffer),
        )
        .to_vec();
        crate::ffi::buffer::xmlSecBufferDestroy(buffer);
        written
    }
}

/// The text dump follows the document, not the order the set lists its
/// nodes in, for normal and tree sets alike (libxmlsec1 walks the whole
/// document for it).
#[test]
fn text_dump_keeps_document_order() {
    let doc = parse(b"<r><a>1</a><b>2</b></r>");
    let a = nodes::first_child(nodes::root_element(doc));
    let b = nodes::next(a);
    // SAFETY: the sets are live until destroyed; each owns its node list.
    unsafe {
        let normal = xmlSecNodeSetCreate(
            doc,
            listing(&[nodes::first_child(b), nodes::first_child(a)]),
            NORMAL,
        );
        assert_eq!(dumped(normal), b"12");
        xmlSecNodeSetDestroy(normal);
        let tree = xmlSecNodeSetCreate(doc, listing(&[b, a]), TREE);
        assert_eq!(dumped(tree), b"12");
        xmlSecNodeSetDestroy(tree);
    }
    xml_sec_libxml2::document::free(doc);
}

/// CDATA characters are text (`XPath` 1.0 section 5.7), so the text dump
/// that feeds Base64 writes them like any text node.
#[test]
fn text_dump_includes_cdata() {
    let doc = parse(b"<r>Zm9v<![CDATA[YmFy]]></r>");
    // SAFETY: the set and buffers are used while live.
    unsafe {
        let set = xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 1, 0);
        let buffer = crate::ffi::buffer::xmlSecBufferCreate(0);
        let out = crate::ffi::transforms::io::xmlSecBufferCreateOutputBuffer(buffer);
        assert_eq!(super::xmlSecNodeSetDumpTextNodes(set, out), 0);
        assert!(crate::ffi::transforms::io::xmlOutputBufferClose(out) >= 0);
        let written = std::slice::from_raw_parts(
            crate::ffi::buffer::xmlSecBufferGetData(buffer),
            crate::ffi::buffer::xmlSecBufferGetSize(buffer),
        );
        assert_eq!(written, b"Zm9vYmFy");
        crate::ffi::buffer::xmlSecBufferDestroy(buffer);
        xmlSecNodeSetDestroy(set);
    }
    xml_sec_libxml2::document::free(doc);
}
