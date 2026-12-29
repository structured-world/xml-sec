//! The nodes an edit returns are the ones left in the tree.

use xml_sec_libxml2::ffi::tree::{
    xsDocGetRootElement, xsFreeDoc, xsFreeNode, xsGetID, xsHasProp, xsNewDocNode, xsNewDocText,
    xsNodeGetChildren, xsUnlinkNode,
};

use super::super::{xmlSecCheckNodeName, xmlSecGetNodeNsHref};
use super::{
    xmlSecAddChild, xmlSecAddChildNode, xmlSecAddNextSibling, xmlSecAddPrevSibling,
    xmlSecEnsureEmptyChild, xmlSecReplaceContent, xmlSecReplaceContentAndReturn,
    xmlSecReplaceNodeAndReturn, xmlSecReplaceNodeBufferAndReturn,
};
use crate::ffi::parser::xmlSecParseMemory;
use crate::ffi::tree::{XmlNode, nodes, xmlStrEqual};

#[test]
fn ids_are_registered_from_the_document_node_as_from_null() {
    // libxmlsec1 takes the document node like a null node: every top-level
    // element's subtree is walked, rather than nothing being registered.
    let xml = "<r Id=\"a\"/>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let ids = [c"Id".as_ptr().cast::<u8>(), std::ptr::null()];
        assert_eq!(
            super::xmlSecAddIDsWithNs(doc, doc.cast(), ids.as_ptr(), std::ptr::null()),
            0
        );
        assert_eq!(xsGetID(doc, c"a".as_ptr().cast()), xsDocGetRootElement(doc));
        xsFreeDoc(doc);
    }
}

#[test]
fn only_an_element_takes_the_default_namespace() {
    // An unprefixed attribute, a comment or a text inside an element with a
    // default namespace belongs to no namespace (Namespaces in XML 1.0
    // section 6.2), so none of them matches a qualified name.
    let xml = "<r xmlns=\"urn:d\" a=\"1\">t<!--c--></r>";
    let namespace = c"urn:d".as_ptr().cast::<u8>();
    // SAFETY: handles are validated by each call; the strings are
    // NUL-terminated and the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        assert_eq!(xmlStrEqual(xmlSecGetNodeNsHref(root), namespace), 1);
        let attribute = xsHasProp(root, c"a".as_ptr().cast());
        assert!(!attribute.is_null());
        let text = xsNodeGetChildren(root);
        let comment = nodes::next(text);
        for node in [attribute.cast(), text, comment, doc.cast()] {
            assert!(!node.is_null());
            assert!(
                xmlSecGetNodeNsHref(node).is_null(),
                "{:?}",
                nodes::kind(node)
            );
        }
        let name = nodes::name(comment).expect("a comment's name");
        let name = std::ffi::CString::new(name).expect("a name without NUL");
        assert_eq!(
            xmlSecCheckNodeName(comment, name.as_ptr().cast(), namespace),
            0
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn an_added_text_child_is_returned_linked_under_the_parent() {
    // The returned node must be a child of the parent: a caller links it and
    // keeps using it.
    let xml = "<r/>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let text = xsNewDocText(doc, c"t".as_ptr().cast());
        assert!(!text.is_null());
        let added = xmlSecAddChildNode(root, text);
        assert!(!added.is_null());
        assert_eq!(nodes::parent(added), root);
        assert_eq!(nodes::content(root).as_deref(), Some("\nt\n"));
        xsFreeDoc(doc);
    }
}

#[test]
fn replaced_content_comes_back_as_an_unlinked_run_of_siblings() {
    // Adjacent text children come back as the nodes they were, in order,
    // each without a parent, and the new node is the only content.
    let xml = "<r>x<b/>y</r>";
    // SAFETY: handles are validated by each call; every returned node and
    // the document are freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let element = nodes::next(nodes::first_child(root));
        xsUnlinkNode(element);
        xsFreeNode(element);
        let mut replaced: *mut XmlNode = std::ptr::null_mut();
        let new_node = xsNewDocNode(
            doc,
            std::ptr::null_mut(),
            c"n".as_ptr().cast(),
            std::ptr::null(),
        );
        assert_eq!(
            xmlSecReplaceContentAndReturn(root, new_node, &raw mut replaced),
            0
        );
        assert_eq!(nodes::first_child(root), new_node);
        assert!(nodes::next(new_node).is_null());
        let mut texts = Vec::new();
        let mut cur = replaced;
        while !cur.is_null() {
            let next = nodes::next(cur);
            assert!(nodes::parent(cur).is_null(), "a returned node is detached");
            texts.extend(nodes::content(cur));
            xsFreeNode(cur);
            cur = next;
        }
        assert_eq!(texts, ["x", "y"]);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_descendant_cannot_become_the_content_of_its_ancestor() {
    // A child or a deeper descendant of the element would be freed with the
    // content it is meant to replace: the call fails and the element keeps
    // its content.
    let xml = "<r><a/><n>kept<g/></n><b/></r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let child = nodes::next(nodes::first_child(root));
        let grandchild = nodes::last_child(child);
        for descendant in [child, grandchild] {
            assert_eq!(
                xmlSecReplaceContentAndReturn(root, descendant, std::ptr::null_mut()),
                -1
            );
            assert_eq!(nodes::content(root).as_deref(), Some("kept"));
            assert_eq!(nodes::parent(child), root);
        }
        xsFreeDoc(doc);
    }
}

#[test]
fn a_node_is_not_replaced_by_itself_its_relatives_or_another_kind() {
    // libxmlsec1 refuses a replacement by the node itself, by a node of
    // another kind, and by an ancestor or a descendant of the node: the call
    // fails and the tree keeps its shape.
    let xml = "<r><a/><n>kept<g/></n><b/></r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let n = nodes::next(nodes::first_child(root));
        let text = nodes::first_child(n);
        let g = nodes::last_child(n);
        for (node, new_node) in [(n, n), (n, text), (n, g), (g, n), (root, n)] {
            assert_eq!(
                xmlSecReplaceNodeAndReturn(node, new_node, std::ptr::null_mut()),
                -1
            );
            assert_eq!(nodes::parent(n), root);
            assert_eq!(nodes::parent(g), n);
            assert_eq!(nodes::first_child(n), text);
            assert_eq!(xsDocGetRootElement(doc), root);
        }
        xsFreeDoc(doc);
    }
}

#[test]
fn a_node_that_cannot_be_linked_fails_the_replacement() {
    // A node of another document, the element itself or one of its ancestors
    // cannot become the content: the call fails and the element keeps its
    // content and its place.
    let xml = "<r><e>x</e></r>";
    // SAFETY: handles are validated by each call; both documents are freed
    // once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let other = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null() && !other.is_null(), "the documents parse");
        let root = xsDocGetRootElement(doc);
        let element = nodes::first_child(root);
        let foreign = xsNewDocNode(
            other,
            std::ptr::null_mut(),
            c"n".as_ptr().cast(),
            std::ptr::null(),
        );
        for refused in [foreign, element, root] {
            assert_eq!(
                xmlSecReplaceContentAndReturn(element, refused, std::ptr::null_mut()),
                -1
            );
            assert_eq!(nodes::content(element).as_deref(), Some("x"));
            assert_eq!(nodes::parent(element), root);
            assert_eq!(xsDocGetRootElement(doc), root);
        }
        xsFreeNode(foreign);
        xsFreeDoc(other);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_buffer_replacement_takes_over_the_ids_of_the_node_it_replaces() {
    // The replaced node leaves the document, so the ID it held belongs to
    // the replacement that carries it, whether the old node is freed or
    // returned.
    for keep in [false, true] {
        let xml = r#"<r><old xml:id="x"/></r>"#;
        let buffer = r#"<new xml:id="x"/>"#;
        // SAFETY: handles are validated by each call; the returned node and
        // the document are freed once.
        unsafe {
            let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
            assert!(!doc.is_null(), "the document parses");
            let old = nodes::first_child(xsDocGetRootElement(doc));
            let mut replaced: *mut XmlNode = std::ptr::null_mut();
            let out = if keep {
                &raw mut replaced
            } else {
                std::ptr::null_mut()
            };
            assert_eq!(
                xmlSecReplaceNodeBufferAndReturn(old, buffer.as_ptr(), buffer.len(), out),
                0
            );
            let found = xsGetID(doc, c"x".as_ptr().cast());
            assert!(!found.is_null(), "the ID names an element (keep={keep})");
            assert_eq!(nodes::name(found).as_deref(), Some("new"));
            if keep {
                xsFreeNode(replaced);
            }
            xsFreeDoc(doc);
        }
    }
}

#[test]
fn an_ensured_child_is_a_direct_child() {
    // libxmlsec1 documents the search as one among the direct children: an
    // element of the name deeper down is neither returned nor joined.
    let xml = "<r><wrapper><slot/></wrapper></r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let ensured = xmlSecEnsureEmptyChild(root, c"slot".as_ptr().cast(), std::ptr::null());
        assert!(!ensured.is_null());
        assert_eq!(nodes::parent(ensured), root);
        assert_eq!(
            xmlSecEnsureEmptyChild(root, c"slot".as_ptr().cast(), std::ptr::null()),
            ensured,
            "the direct empty child is found again"
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn a_sibling_of_a_detached_node_fails_instead_of_staying_detached() {
    // A node without a parent has no place for a sibling: the call fails
    // and returns no detached element as if it had been linked.
    let xml = "<r/>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let detached = xsNewDocNode(
            doc,
            std::ptr::null_mut(),
            c"d".as_ptr().cast(),
            std::ptr::null(),
        );
        for side in [xmlSecAddNextSibling, xmlSecAddPrevSibling] {
            assert!(side(detached, c"s".as_ptr().cast(), std::ptr::null()).is_null());
        }
        let root = xsDocGetRootElement(doc);
        assert!(
            nodes::first_child(root).is_null(),
            "the document is unchanged"
        );
        xsFreeNode(detached);
        xsFreeDoc(doc);
    }
}

#[test]
fn a_child_added_without_a_namespace_takes_its_parents() {
    // `xmlNewChild` with no namespace gives the child the parent's, as
    // libxmlsec1 adds it.
    let xml = r#"<p:a xmlns:p="urn:p"/>"#;
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let root = xsDocGetRootElement(doc);
        let child = xmlSecAddChild(root, c"c".as_ptr().cast(), std::ptr::null());
        assert!(!child.is_null());
        assert_ne!(
            xmlSecCheckNodeName(child, c"c".as_ptr().cast(), c"urn:p".as_ptr().cast()),
            0
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn an_element_whose_namespace_cannot_be_declared_is_not_left_linked() {
    // A namespace the tree cannot hold fails the edit: the new element is
    // taken back instead of staying linked without its namespace.
    let xml = "<r><s/></r>";
    let bad = b"\xff\0";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let root = xsDocGetRootElement(doc);
        let sibling = nodes::first_child(root);
        assert!(xmlSecAddChild(root, c"c".as_ptr().cast(), bad.as_ptr()).is_null());
        assert!(xmlSecAddNextSibling(sibling, c"n".as_ptr().cast(), bad.as_ptr()).is_null());
        assert!(xmlSecAddPrevSibling(sibling, c"p".as_ptr().cast(), bad.as_ptr()).is_null());
        let mut child = nodes::first_child(root);
        while !child.is_null() {
            assert!(
                !nodes::is_element(child) || std::ptr::eq(child, sibling),
                "only the original element remains"
            );
            child = nodes::next(child);
        }
        xsFreeDoc(doc);
    }
}

#[test]
fn a_child_whose_line_feed_cannot_follow_it_is_taken_back() {
    // A line feed the tree refuses fails the edit after the element is
    // linked: the call takes the element back, so a null result leaves the
    // parent with exactly the children it had and a caller-owned child
    // detached, as the sibling edits already do.
    let xml = "<r><s/></r>";
    let bad = b"\xff\0";
    // SAFETY: handles are validated by each call; the document is freed once;
    // the default line feed is restored before the strings go.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let root = xsDocGetRootElement(doc);
        let before = nodes::first_child(root);
        let saved = super::xmlSecGetDefaultLineFeed();
        super::xmlSecSetDefaultLineFeed(bad.as_ptr());
        let added = xmlSecAddChild(root, c"c".as_ptr().cast(), std::ptr::null());
        let orphan = xsNewDocNode(
            doc,
            std::ptr::null_mut(),
            c"o".as_ptr().cast(),
            std::ptr::null(),
        );
        let linked = xmlSecAddChildNode(root, orphan);
        super::xmlSecSetDefaultLineFeed(saved);
        assert!(added.is_null() && linked.is_null());
        assert_eq!(nodes::first_child(root), before);
        assert!(nodes::next(before).is_null(), "no child was left behind");
        assert!(
            nodes::parent(orphan).is_null(),
            "the caller's child is detached"
        );
        xsFreeNode(orphan);
        xsFreeDoc(doc);
    }
}

#[test]
fn content_is_kept_when_the_replacement_is_not_a_tree_node() {
    // An attribute cannot become content: the call fails before the old
    // children are released.
    let xml = r#"<r a="1"><b/></r>"#;
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let root = xsDocGetRootElement(doc);
        let attribute = xsHasProp(root, c"a".as_ptr().cast());
        assert!(!attribute.is_null());
        assert_eq!(xmlSecReplaceContent(root, attribute.cast()), -1);
        assert!(
            nodes::is_element(nodes::first_child(root)),
            "b is still there"
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn a_text_node_cannot_receive_content() {
    // A text node holds no children the serialization would write: the
    // replacement fails and the element stays where it was.
    let xml = "<r>t<b/></r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        let root = xsDocGetRootElement(doc);
        let text = nodes::first_child(root);
        let element = nodes::next(text);
        assert_eq!(xmlSecReplaceContent(text, element), -1);
        assert_eq!(nodes::parent(element), root, "b stays a child of r");
        xsFreeDoc(doc);
    }
}

#[test]
fn a_qname_that_is_not_text_fails_the_write_before_a_child_is_added() {
    // A table entry whose local name is not UTF-8 cannot become node
    // content: both QName writers fail and leave no empty child behind.
    use crate::ffi::xmltree::qname::{
        QName2BitMaskInfo, QName2IntegerInfo, xmlSecQName2BitMaskNodesWrite,
        xmlSecQName2IntegerNodeWrite,
    };
    let local = b"\xff\0";
    let integers = [
        QName2IntegerInfo {
            href: std::ptr::null(),
            local: local.as_ptr(),
            value: 1,
        },
        QName2IntegerInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            value: 0,
        },
    ];
    let masks = [
        QName2BitMaskInfo {
            href: std::ptr::null(),
            local: local.as_ptr(),
            mask: 1,
        },
        QName2BitMaskInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            mask: 0,
        },
    ];
    let xml = "<r/>";
    // SAFETY: tables that outlive the calls; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let name = c"q".as_ptr().cast();
        assert_eq!(
            xmlSecQName2IntegerNodeWrite(integers.as_ptr(), root, name, std::ptr::null(), 1),
            -1
        );
        assert_eq!(
            xmlSecQName2BitMaskNodesWrite(masks.as_ptr(), root, name, std::ptr::null(), 1),
            -1
        );
        assert!(nodes::first_child(root).is_null(), "no child was added");
        xsFreeDoc(doc);
    }
}

#[test]
fn a_namespaced_qname_bound_only_by_the_default_namespace_is_refused() {
    // `{urn:a}one` written where only the default namespace binds `urn:a`
    // would be the text `one`, which reads in no namespace (a QName value
    // takes no default namespace, Namespaces in XML 1.0 section 6.2): the
    // writers and the string getter refuse rather than write a name that
    // reads back as another entry.
    use crate::ffi::xmltree::qname::{
        QName2BitMaskInfo, QName2IntegerInfo, xmlSecQName2BitMaskNodesWrite,
        xmlSecQName2IntegerGetStringFromInteger, xmlSecQName2IntegerNodeWrite,
    };
    let (href, local) = (b"urn:a\0", b"one\0");
    let integers = [
        QName2IntegerInfo {
            href: href.as_ptr(),
            local: local.as_ptr(),
            value: 1,
        },
        QName2IntegerInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            value: 0,
        },
    ];
    let masks = [
        QName2BitMaskInfo {
            href: href.as_ptr(),
            local: local.as_ptr(),
            mask: 1,
        },
        QName2BitMaskInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            mask: 0,
        },
    ];
    let xml = r#"<r xmlns="urn:a"/>"#;
    // SAFETY: tables that outlive the calls; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let (name, ns) = (c"c".as_ptr().cast(), c"urn:a".as_ptr().cast());
        assert!(xmlSecQName2IntegerGetStringFromInteger(integers.as_ptr(), root, 1).is_null());
        assert_eq!(
            xmlSecQName2IntegerNodeWrite(integers.as_ptr(), root, name, ns, 1),
            -1
        );
        assert_eq!(
            xmlSecQName2BitMaskNodesWrite(masks.as_ptr(), root, name, ns, 1),
            -1
        );
        assert!(
            crate::ffi::xmltree::xmlSecGetNextElementNode(nodes::first_child(root)).is_null(),
            "no child element is left behind"
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn a_qname_the_child_would_read_as_another_name_is_refused() {
    // The name `one` of `{urn:a}one` is written for the parent's default
    // namespace; the child in `urn:b` declares its own default, under which
    // the same text reads `{urn:b}one`. The writers refuse rather than write
    // a name that reads back as another entry, and take the child back.
    use crate::ffi::xmltree::qname::{
        QName2BitMaskInfo, QName2IntegerInfo, xmlSecQName2BitMaskNodesWrite,
        xmlSecQName2IntegerNodeWrite,
    };
    let (href, local) = (b"urn:a\0", b"one\0");
    let integers = [
        QName2IntegerInfo {
            href: href.as_ptr(),
            local: local.as_ptr(),
            value: 1,
        },
        QName2IntegerInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            value: 0,
        },
    ];
    let masks = [
        QName2BitMaskInfo {
            href: href.as_ptr(),
            local: local.as_ptr(),
            mask: 1,
        },
        QName2BitMaskInfo {
            href: std::ptr::null(),
            local: std::ptr::null(),
            mask: 0,
        },
    ];
    let xml = r#"<r xmlns="urn:a"/>"#;
    // SAFETY: tables that outlive the calls; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let (name, ns) = (c"c".as_ptr().cast(), c"urn:b".as_ptr().cast());
        assert_eq!(
            xmlSecQName2IntegerNodeWrite(integers.as_ptr(), root, name, ns, 1),
            -1
        );
        assert_eq!(
            xmlSecQName2BitMaskNodesWrite(masks.as_ptr(), root, name, ns, 1),
            -1
        );
        assert!(
            crate::ffi::xmltree::xmlSecGetNextElementNode(nodes::first_child(root)).is_null(),
            "no child element is left behind"
        );
        // In the parent's own default namespace the unprefixed name would
        // read in no namespace too, so it is refused as well.
        assert_eq!(
            xmlSecQName2IntegerNodeWrite(integers.as_ptr(), root, name, href.as_ptr(), 1),
            -1
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn a_content_setter_reports_a_node_that_cannot_hold_text() {
    // The document node holds no text: the setters that return a status say
    // so instead of reporting success over unchanged content.
    let xml = "<r/>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let document = doc.cast::<XmlNode>();
        assert_eq!(
            crate::ffi::xmltree::content::xmlSecSetNodeContentAsHex(document, b"\x01".as_ptr(), 1),
            -1
        );
        assert_eq!(
            crate::ffi::xmltree::content::xmlSecNodeEncodeAndSetContent(
                document,
                c"x".as_ptr().cast()
            ),
            -1
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn node_content_is_stored_as_libxml2_stores_it() {
    // xmlSecNodeSetContent hands its content to xmlNodeSetContent, which
    // reads an element's or attribute's content as markup and a leaf's as
    // plain text; null clears the content.
    use crate::ffi::xmltree::content::xmlSecNodeSetContent;
    let xml = "<r a=\"old\">old</r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecNodeSetContent(root, c"x &lt;y&gt; &#65;".as_ptr().cast()),
            0
        );
        assert_eq!(nodes::content(root).as_deref(), Some("x <y> A"));
        let text = nodes::first_child(root);
        assert_eq!(xmlSecNodeSetContent(text, c"a &amp; b".as_ptr().cast()), 0);
        assert_eq!(nodes::content(text).as_deref(), Some("a &amp; b"));
        let attribute = xsHasProp(root, c"a".as_ptr().cast()).cast::<XmlNode>();
        assert!(!attribute.is_null(), "the attribute exists");
        assert_eq!(
            xmlSecNodeSetContent(attribute, c"&quot;q&quot;".as_ptr().cast()),
            0
        );
        assert_eq!(nodes::content(attribute).as_deref(), Some("\"q\""));
        assert_eq!(xmlSecNodeSetContent(root, std::ptr::null()), 0);
        assert!(nodes::content(root).is_none_or(|content| content.is_empty()));
        xsFreeDoc(doc);
    }
}

#[test]
fn node_content_this_tree_cannot_hold_is_refused() {
    // A null node, the document node and a reference to an entity no
    // document declares (libxml2 would keep it as an entity reference node,
    // which this tree has no form for) fail the call, leaving the content.
    use crate::ffi::xmltree::content::xmlSecNodeSetContent;
    let xml = "<r>kept</r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecNodeSetContent(std::ptr::null_mut(), c"x".as_ptr().cast()),
            -1
        );
        assert_eq!(
            xmlSecNodeSetContent(doc.cast::<XmlNode>(), c"x".as_ptr().cast()),
            -1
        );
        assert_eq!(
            xmlSecNodeSetContent(root, c"&undeclared;".as_ptr().cast()),
            -1
        );
        assert_eq!(nodes::content(root).as_deref(), Some("kept"));
        xsFreeDoc(doc);
    }
}

#[test]
fn content_with_a_length_is_read_no_further() {
    // The caller's buffer need not end with NUL: only `len` bytes are read,
    // fewer when a NUL comes first, all of them up to the NUL for a negative
    // length. Within them the content is read as xmlSecNodeSetContent reads it.
    use crate::ffi::xmltree::content::xmlSecNodeSetContentLen;
    let xml = "<r>old</r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let set = |node, content: &[u8], len| xmlSecNodeSetContentLen(node, content.as_ptr(), len);
        let exact = *b"a &lt; b";
        assert_eq!(set(root, &exact, 8), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("a < b"));
        assert_eq!(set(root, b"value and more\0", 5), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("value"));
        assert_eq!(set(root, b"short\0", 64), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("short"));
        assert_eq!(set(root, b"whole\0", -1), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("whole"));
        let text = nodes::first_child(root);
        assert_eq!(set(text, b"&amp;x", 5), 0);
        assert_eq!(nodes::content(text).as_deref(), Some("&amp;"));
        // A length that cuts a reference, or a character, leaves content
        // the tree cannot hold: the call fails and the node keeps its own.
        assert_eq!(set(root, b"&lt;", 3), -1);
        assert_eq!(set(root, "\u{e9}".as_bytes(), 1), -1);
        assert_eq!(set(doc.cast(), b"x", 1), -1);
        assert_eq!(set(std::ptr::null_mut(), b"x", 1), -1);
        assert_eq!(nodes::content(root).as_deref(), Some("&amp;"));
        assert_eq!(set(root, b"x", 0), 0);
        assert!(nodes::content(root).is_none_or(|content| content.is_empty()));
        assert_eq!(set(root, b"x", 1), 0);
        assert_eq!(xmlSecNodeSetContentLen(root, std::ptr::null(), 7), 0);
        assert!(nodes::content(root).is_none_or(|content| content.is_empty()));
        xsFreeDoc(doc);
    }
}

#[test]
fn added_content_extends_the_last_text_as_plain_text() {
    // libxml2 joins added text with the text node that ends the element, so
    // a caller holding that node sees the whole value; after another node
    // the text is a node of its own. References are not expanded.
    use crate::ffi::xmltree::content::xmlSecNodeAddContent;
    let xml = "<r a=\"v\">old</r>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let text = nodes::first_child(root);
        assert_eq!(xmlSecNodeAddContent(root, c" &lt;".as_ptr().cast()), 0);
        assert_eq!(nodes::content(text).as_deref(), Some("old &lt;"));
        assert!(nodes::next(text).is_null(), "no second text node");
        assert_eq!(xmlSecNodeAddContent(text, c"!".as_ptr().cast()), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("old &lt;!"));
        let attribute = xsHasProp(root, c"a".as_ptr().cast()).cast::<XmlNode>();
        assert_eq!(xmlSecNodeAddContent(attribute, c"&w".as_ptr().cast()), 0);
        assert_eq!(nodes::content(attribute).as_deref(), Some("v&w"));

        assert_eq!(xmlSecNodeAddContent(root, std::ptr::null()), 0);
        assert_eq!(xmlSecNodeAddContent(root, c"".as_ptr().cast()), 0);
        assert_eq!(nodes::content(root).as_deref(), Some("old &lt;!"));
        assert_eq!(
            xmlSecNodeAddContent(root, c"\xff".as_ptr().cast()),
            -1,
            "not UTF-8"
        );
        assert_eq!(
            xmlSecNodeAddContent(doc.cast::<XmlNode>(), c"x".as_ptr().cast()),
            -1
        );
        assert_eq!(
            xmlSecNodeAddContent(std::ptr::null_mut(), c"x".as_ptr().cast()),
            -1
        );
        assert_eq!(nodes::content(root).as_deref(), Some("old &lt;!"));
        xsFreeDoc(doc);
    }
}

#[test]
fn a_buffer_replaces_the_document_element() {
    // The document element's parent is the document node, which libxml2
    // accepts as a parsing context: the buffer becomes the new root.
    let xml = "<old/>";
    let buffer = "<replacement>new</replacement>";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let old = xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(
                old,
                buffer.as_ptr(),
                buffer.len(),
                std::ptr::null_mut()
            ),
            0
        );
        let root = xsDocGetRootElement(doc);
        assert_eq!(nodes::name(root).as_deref(), Some("replacement"));
        assert_eq!(nodes::content(root).as_deref(), Some("new"));
        xsFreeDoc(doc);
    }
}

#[test]
fn the_document_element_is_replaced_only_by_one_element() {
    // XML 1.0 section 2.1 gives a document exactly one root element: a
    // buffer of two elements, or of text, cannot take the root's place, and
    // the refused replacement leaves the document as it was.
    let xml = "<?pi a?><old/><!--after-->";
    // SAFETY: handles are validated by each call; the document is freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        for buffer in ["<a/><b/>", "text", "<a/>tail"] {
            let old = xsDocGetRootElement(doc);
            assert_eq!(
                xmlSecReplaceNodeBufferAndReturn(
                    old,
                    buffer.as_ptr(),
                    buffer.len(),
                    std::ptr::null_mut()
                ),
                -1,
                "{buffer}"
            );
            let root = xsDocGetRootElement(doc);
            assert_eq!(root, old, "{buffer}");
            assert!(nodes::next(root).is_null() || nodes::kind(nodes::next(root)) != 1);
        }
        // Comments and processing instructions around the one element keep
        // the document well-formed (`document ::= prolog element Misc*`).
        let old = xsDocGetRootElement(doc);
        let misc = "<?before x?><middle/><!--after-->";
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(old, misc.as_ptr(), misc.len(), std::ptr::null_mut()),
            0
        );
        assert_eq!(
            nodes::name(xsDocGetRootElement(doc)).as_deref(),
            Some("middle")
        );
        // An empty buffer would remove the document element: refused too.
        let old = xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(old, b"".as_ptr(), 0, std::ptr::null_mut()),
            -1
        );
        assert_eq!(xsDocGetRootElement(doc), old);
        let one = "<only/>";
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(old, one.as_ptr(), one.len(), std::ptr::null_mut()),
            0
        );
        assert_eq!(
            nodes::name(xsDocGetRootElement(doc)).as_deref(),
            Some("only")
        );
        xsFreeDoc(doc);
    }
}

/// The messages of the reports received, in order.
static MESSAGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record_message(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    _func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    _subject: *const std::ffi::c_char,
    _reason: std::ffi::c_int,
    message: *const std::ffi::c_char,
) {
    let text = if message.is_null() {
        String::new()
    } else {
        // SAFETY: the library passes a terminated message.
        unsafe { std::ffi::CStr::from_ptr(message) }
            .to_string_lossy()
            .into_owned()
    };
    MESSAGES.lock().expect("messages").push(text);
}

#[test]
fn an_empty_buffer_reports_that_the_document_element_stays() {
    crate::ffi::tests::own_process();
    // libxmlsec1 names the refusal to remove the document element, apart
    // from a fragment that is not one element.
    let xml = "<old/>";
    // SAFETY: handles are validated by each call; the document is freed once
    // and the callback has the callback's signature.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        MESSAGES.lock().expect("messages").clear();
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record_message as crate::ffi::errors::ErrorsCallback,
        ));
        let old = xsDocGetRootElement(doc);
        let removed = xmlSecReplaceNodeBufferAndReturn(old, b"".as_ptr(), 0, std::ptr::null_mut());
        crate::ffi::errors::xmlSecErrorsSetCallback(None);
        assert_eq!(removed, -1);
        let messages = MESSAGES.lock().expect("messages").clone();
        assert!(
            messages
                .iter()
                .any(|message| message.contains("cannot remove the document root element")),
            "{messages:?}"
        );
        xsFreeDoc(doc);
    }
}

#[test]
fn an_ancestor_cannot_become_a_child_of_its_descendant() {
    // Moving an ancestor under its own descendant would detach the subtree
    // holding both: libxmlsec1 names that before it touches the tree.
    crate::ffi::tests::own_process();
    let xml = "<r><a><b/></a></r>";
    // SAFETY: handles are validated by each call; the document is freed once
    // and the callback has the callback's signature.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let a = nodes::first_child(root);
        let b = nodes::first_child(a);
        for (parent, ancestor) in [(b, a), (b, root), (a, root)] {
            MESSAGES.lock().expect("messages").clear();
            crate::ffi::errors::xmlSecErrorsSetCallback(Some(
                record_message as crate::ffi::errors::ErrorsCallback,
            ));
            let added = xmlSecAddChildNode(parent, ancestor);
            crate::ffi::errors::xmlSecErrorsSetCallback(None);
            assert!(added.is_null());
            let messages = MESSAGES.lock().expect("messages").clone();
            assert_eq!(messages, ["child is an ancestor of parent"]);
            assert_eq!(nodes::parent(a), root);
            assert_eq!(nodes::parent(b), a);
            assert!(nodes::first_child(b).is_null());
        }
        xsFreeDoc(doc);
    }
}

#[test]
fn a_buffer_replaces_a_node_in_the_namespaces_of_its_parent() {
    // libxml2 parses the buffer in the context of the node's parent, so a
    // prefix declared there is bound in the replacement.
    let xml = r#"<r xmlns:p="urn:p"><old/></r>"#;
    let buffer = "<p:a>1</p:a><b/>";
    // SAFETY: handles are validated by each call; the replaced node and the
    // document are freed once.
    unsafe {
        let doc = xmlSecParseMemory(xml.as_ptr(), xml.len(), 1);
        assert!(!doc.is_null(), "the document parses");
        let root = xsDocGetRootElement(doc);
        let old = nodes::first_child(root);
        let mut replaced: *mut XmlNode = std::ptr::null_mut();
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(old, buffer.as_ptr(), buffer.len(), &raw mut replaced),
            0
        );
        assert_eq!(replaced, old);
        assert!(nodes::parent(old).is_null());
        let first = nodes::first_child(root);
        assert_eq!(nodes::namespace(first).as_deref(), Some("urn:p"));
        assert_eq!(nodes::name(nodes::next(first)).as_deref(), Some("b"));
        xsFreeNode(old);
        let unbound = "<q:a/>";
        assert_eq!(
            xmlSecReplaceNodeBufferAndReturn(
                first,
                unbound.as_ptr(),
                unbound.len(),
                std::ptr::null_mut()
            ),
            -1,
            "an unbound prefix is refused"
        );
        xsFreeDoc(doc);
    }
}
