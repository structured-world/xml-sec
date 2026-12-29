//! `xmlsec/xmltree.h`: helpers over the document tree.

use std::ffi::{c_char, c_int, c_void};

use super::contain;
use super::errors::{self, check, here};
use super::tree::{XML_DOCUMENT_NODE, XML_ELEMENT_NODE, XmlNode, give, nodes, same_text};

mod content;
mod edit;
mod qname;

pub(crate) use content::{
    xmlSecGetNodeContentAsSize, xmlSecIsEmptyNode, xmlSecNodeEncodeAndSetContent,
    xmlSecPrintXmlString, xmlSecSetNodeContentAsHex,
};
pub(crate) use edit::{
    replace_node_buffer_under, xmlSecAddChild, xmlSecAddIDsWithNs, xmlSecAddNextSibling,
    xmlSecAddPrevSibling, xmlSecEnsureEmptyChild, xmlSecGetDefaultLineFeed, xmlSecReplaceContent,
    xmlSecReplaceContentAndReturn, xmlSecReplaceNodeAndReturn,
};

/// XML white space (XML 1.0 section 2.3 `S`), libxml2's `xmlIsBlank_ch`,
/// which libxmlsec1 trims and tests content with.
pub(crate) const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// The text content of `cur` without leading and trailing XML white space,
/// as libxmlsec1 reads element values.
pub(crate) fn trimmed_content(cur: *const XmlNode) -> Option<String> {
    let content = nodes::content(cur)?;
    Some(
        content
            .trim_matches(|character: char| u8::try_from(character).is_ok_and(is_space))
            .to_owned(),
    )
}

/// The name the key name element `cur` carries under `semantics`, which the
/// caller frees with `xmlFree`; null when `cur` has no content. libxmlsec1
/// always trims it, which only [`xml_sec::policy::KeyNameSemantics::Libxmlsec1`]
/// does.
pub(crate) fn key_name_content(
    cur: *const XmlNode,
    semantics: xml_sec::policy::KeyNameSemantics,
) -> *mut u8 {
    give(
        nodes::content(cur)
            .as_deref()
            .map(|text| semantics.name(text)),
    )
}

/// `xmlSecGetNodeContentAndTrim`: the text content of `cur` without leading
/// and trailing XML white space, which the caller frees with `xmlFree`.
///
/// # Safety
/// Callable with any pointer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecGetNodeContentAndTrim(cur: *mut XmlNode) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        give(trimmed_content(cur).as_deref())
    })
}

/// The namespace of `cur`, or for an unqualified node the default namespace
/// in scope at it, as libxmlsec1 reads names.
pub(crate) fn namespace_of(cur: *const XmlNode) -> Option<String> {
    nodes::namespace(cur).or_else(|| nodes::in_scope(cur, None).filter(|uri| !uri.is_empty()))
}

/// `xmlSecGetNodeNsHref`: the namespace of `cur` as [`namespace_of`] reads
/// it, none for a document node; the string lives as long as the document.
///
/// # Safety
/// Callable with any pointer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecGetNodeNsHref(cur: *mut XmlNode) -> *const u8 {
    contain(std::ptr::null(), || {
        check!(
            !cur.is_null(),
            "xmlSecGetNodeNsHref",
            c"cur != NULL",
            std::ptr::null()
        );
        // A document node has no namespace.
        if nodes::kind(cur) == XML_DOCUMENT_NODE {
            return std::ptr::null();
        }
        match (namespace_of(cur), nodes::document_of(cur)) {
            (Some(uri), Some(document)) => xml_sec_libxml2::handles::intern(document, &uri),
            _ => std::ptr::null(),
        }
    })
}

/// `xmlSecNodeGetName`: the name of `node`, null for none; the string lives as
/// long as the document. The headers also offer it as the macro 1.3 has.
///
/// # Safety
/// `node` is null or a node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecNodeGetName(node: *const XmlNode) -> *const c_char {
    if node.is_null() {
        return std::ptr::null();
    }
    // SAFETY: a node by the caller's contract.
    unsafe { xml_sec_libxml2::ffi::tree::xsNodeName(node) }.cast()
}

/// The value of the unqualified attribute `name` of `node` that the schema
/// requires; `None` when it is missing or empty, which libxmlsec1 reports as
/// "empty or missing". An attribute of that name in a namespace is another
/// attribute.
pub(crate) fn required_attribute(node: *const XmlNode, name: &str) -> Option<std::ffi::CString> {
    unqualified_attribute(node, name).filter(|value| !value.is_empty())
}

/// The value of the unqualified attribute `name` of `node`, empty or not;
/// `None` when it is missing. An empty URI reference is valid (RFC 3986
/// section 4.4), so a URI attribute is read this way and judged by the core.
pub(crate) fn unqualified_attribute(node: *const XmlNode, name: &str) -> Option<std::ffi::CString> {
    nodes::namespaced_property(node, name, None)
        .and_then(|value| std::ffi::CString::new(value).ok())
}

/// Whether `cur` has local name `name` in namespace `ns`, read as by
/// [`namespace_of`].
///
/// # Safety
/// `name` and `ns` are null or NUL-terminated.
pub(crate) unsafe fn has_name(cur: *const XmlNode, name: *const u8, ns: *const u8) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        same_text(nodes::name(cur).as_deref(), name) && same_text(namespace_of(cur).as_deref(), ns)
    }
}

/// `xmlSecCheckNodeName`: 1 when `cur` has local name `name` in namespace
/// `ns` (read as by [`namespace_of`]), otherwise 0.
///
/// # Safety
/// `name` and `ns` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecCheckNodeName(
    cur: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> c_int {
    contain(0, || {
        check!(!cur.is_null(), "xmlSecCheckNodeName", c"cur != NULL", 0);
        // SAFETY: by the caller's contract.
        c_int::from(unsafe { has_name(cur, name, ns) })
    })
}

/// `xmlSecFindSibling`: `cur` or the first following sibling element with
/// the name and namespace.
///
/// # Safety
/// `name` and `ns` as for [`xmlSecCheckNodeName`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecFindSibling(
    cur: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !name.is_null(),
            "xmlSecFindSibling",
            c"name != NULL",
            std::ptr::null_mut()
        );
        let mut node = cur;
        while !node.is_null() {
            // SAFETY: by the caller's contract.
            if nodes::is_element(node) && unsafe { has_name(node, name, ns) } {
                return node;
            }
            node = nodes::next(node);
        }
        std::ptr::null_mut()
    })
}

/// `xmlSecFindChild`: the first child element of `parent` with the name and
/// namespace.
///
/// # Safety
/// As for [`xmlSecFindSibling`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecFindChild(
    parent: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !parent.is_null(),
            "xmlSecFindChild",
            c"parent != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecFindChild",
            c"name != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: by the caller's contract.
        unsafe { xmlSecFindSibling(nodes::first_child(parent), name, ns) }
    })
}

/// `xmlSecFindParent`: `cur` or its nearest ancestor element with the name
/// and namespace.
///
/// # Safety
/// As for [`xmlSecFindSibling`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecFindParent(
    cur: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !cur.is_null(),
            "xmlSecFindParent",
            c"cur != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecFindParent",
            c"name != NULL",
            std::ptr::null_mut()
        );
        let mut node = cur;
        while !node.is_null() {
            // Only an element matches: the walk reaches the document node,
            // which has no name of its own.
            // SAFETY: by the caller's contract.
            if nodes::is_element(node) && unsafe { has_name(node, name, ns) } {
                return node;
            }
            node = nodes::parent(node);
        }
        std::ptr::null_mut()
    })
}

/// `cur` or its first following sibling that is an element.
pub(crate) fn next_element(cur: *const XmlNode) -> *mut XmlNode {
    let mut node = cur.cast_mut();
    while !node.is_null() && !nodes::is_element(node) {
        node = nodes::next(node);
    }
    node
}

/// `xmlSecGetNextElementNode`: `cur` or its first following sibling that is
/// an element.
///
/// # Safety
/// Callable with any pointer.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecGetNextElementNode(cur: *mut XmlNode) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || next_element(cur))
}

/// What [`find_node`] looks for and found.
struct FindNode {
    name: *const u8,
    ns: *const u8,
    result: *mut XmlNode,
}

/// Stops the walk at the first element with the searched name.
unsafe extern "C" fn find_node(cur: *mut XmlNode, data: *mut c_void) -> c_int {
    // SAFETY: `data` is the search the caller set up; its strings are the
    // caller's NUL-terminated ones.
    unsafe {
        let search = &mut *data.cast::<FindNode>();
        if nodes::is_element(cur) && has_name(cur, search.name, search.ns) {
            search.result = cur;
            return 0;
        }
    }
    1
}

/// `xmlSecFindNode`: the first element with the name and namespace in the
/// subtrees of `parent` and of its following siblings, in document order.
///
/// # Safety
/// As for [`xmlSecFindSibling`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecFindNode(
    parent: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !name.is_null(),
            "xmlSecFindNode",
            c"name != NULL",
            std::ptr::null_mut()
        );
        let mut search = FindNode {
            name,
            ns,
            result: std::ptr::null_mut(),
        };
        let data = (&raw mut search).cast::<c_void>();
        let mut node = parent;
        while !node.is_null() {
            // SAFETY: the search outlives the walk.
            if unsafe { xmlSecDepthFirstTreeWalk(node, Some(find_node), data) } < 0 {
                errors::internal(
                    here!("xmlSecFindNode"),
                    std::ptr::null(),
                    c"xmlSecDepthFirstTreeWalk",
                );
                return std::ptr::null_mut();
            }
            if !search.result.is_null() {
                break;
            }
            node = nodes::next(node);
        }
        search.result
    })
}

/// `xmlSecTreeWalkCallback`: 1 continues, 0 stops, negative fails.
pub(crate) type TreeWalkCallback = Option<unsafe extern "C" fn(*mut XmlNode, *mut c_void) -> c_int>;

/// `xmlSecDepthFirstTreeWalk`: calls `callback` for `node` and every node of
/// its subtree in document order, attributes and namespaces excluded.
///
/// # Safety
/// `callback` is callable with `data`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecDepthFirstTreeWalk(
    node: *mut XmlNode,
    callback: TreeWalkCallback,
    data: *mut c_void,
) -> c_int {
    contain(-1, || {
        let Some(callback) = callback else {
            errors::assertion(here!("xmlSecDepthFirstTreeWalk"), c"callback != NULL");
            return -1;
        };
        if node.is_null() {
            return 0;
        }
        // A stack of pending nodes, children pushed last first, as libxmlsec1
        // walks without recursion. A node the callback frees is refused by
        // every later lookup, so its children are not reached.
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            // SAFETY: by the caller's contract.
            let result = unsafe { callback(current, data) };
            if result < 0 {
                errors::internal(
                    here!("xmlSecDepthFirstTreeWalk"),
                    std::ptr::null(),
                    c"callback",
                );
                return -1;
            }
            if result == 0 {
                break;
            }
            // An entity reference a tree kept holds its parsed replacement,
            // which is content (XML 1.0 section 4.4.2), so the walk enters it.
            let kind = nodes::kind(current);
            if matches!(
                kind,
                XML_ELEMENT_NODE | XML_DOCUMENT_NODE | nodes::XML_ENTITY_REF_NODE
            ) {
                let mut child = nodes::last_child(current);
                while !child.is_null() {
                    pending.push(child);
                    child = nodes::prev(child);
                }
            }
        }
        0
    })
}
