//! Tree editing of `xmlsec/xmltree.h`: adding elements with the line feeds
//! libxmlsec1 writes around them, replacing nodes and content, registering
//! IDs and creating a document.

use std::ffi::{CStr, c_int, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};

use xml_sec_libxml2::ffi::tree::{
    Ns, xsAddChild, xsAddID, xsAddNextSibling, xsAddPrevSibling, xsDocSetRootElement, xsFreeDoc,
    xsFreeNode, xsFreeNodeList, xsGetID, xsNewDoc, xsNewDocNode, xsNewDocText, xsNewNs,
    xsParseInNodeContext, xsReplaceNode, xsSearchNs, xsSearchNsByHref, xsSetNs, xsUnlinkNode,
};

use xml_sec::document::owned_tree::TreeError;
use xml_sec_libxml2::handles::HandleError;

use super::super::contain;
use super::super::errors::{self, check, here};
use super::super::parser::xmlSecParserGetDefaultOptions;
use super::super::strings::xmlSecStringCR;
use super::super::tree::{XML_DOCUMENT_NODE, XML_ELEMENT_NODE, XmlDoc, XmlNode, c_text, nodes};
use super::content::xmlSecIsEmptyNode;
use super::{xmlSecDepthFirstTreeWalk, xmlSecFindChild, xmlSecFindSibling};

/// The line feed written around added elements; libxmlsec1 starts with
/// `xmlSecStringCR`, which is a line feed despite its name.
static LINE_FEED: AtomicPtr<u8> =
    AtomicPtr::new((&raw const xmlSecStringCR).cast::<u8>().cast_mut());

/// `xmlSecGetDefaultLineFeed`: the line feed added elements are surrounded
/// with.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn xmlSecGetDefaultLineFeed() -> *const u8 {
    LINE_FEED.load(Ordering::Acquire)
}

/// `xmlSecSetDefaultLineFeed`: replaces the line feed, which must not be
/// null; the caller keeps the string alive until it sets another.
///
/// # Safety
/// `linefeed` is null or NUL-terminated and outlives its use.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecSetDefaultLineFeed(linefeed: *const u8) {
    contain((), || {
        check!(
            !linefeed.is_null(),
            "xmlSecSetDefaultLineFeed",
            c"linefeed != NULL"
        );
        LINE_FEED.store(linefeed.cast_mut(), Ordering::Release);
    });
}

/// A new text node of `node`'s document holding the default line feed; null
/// when it cannot be created, reported at `here`.
fn line_feed(node: *mut XmlNode, here: errors::Here) -> *mut XmlNode {
    // SAFETY: the line feed is NUL-terminated by the setter's contract.
    let text = unsafe { xsNewDocText(nodes::doc(node), xmlSecGetDefaultLineFeed()) };
    if text.is_null() {
        errors::xml_failed(here, std::ptr::null(), c"xmlNewText");
    }
    text
}

/// Appends a text node holding the default line feed to `parent`, as
/// libxmlsec1 does before and after an added child; false when it cannot be
/// created, or when `parent` takes no children, reported at `here` as the
/// failure of `refused`, the libxml2 call libxmlsec1 sees fail then.
fn add_line_feed(parent: *mut XmlNode, here: errors::Here, refused: &CStr) -> bool {
    let text = line_feed(parent, here);
    if text.is_null() {
        return false;
    }
    // SAFETY: both are handles, validated by each call; a refused link
    // leaves the new text detached and ours to free.
    unsafe {
        if xsAddChild(parent, text).is_null() {
            errors::xml_failed(here, std::ptr::null(), refused);
            xsFreeNode(text);
            return false;
        }
    }
    true
}

/// Unlinks and frees `node`, a node an edit added and takes back; nothing
/// for null.
fn take_back(node: *mut XmlNode) {
    if node.is_null() {
        return;
    }
    // SAFETY: a node of the tree the edit linked; unlinked, it is ours.
    unsafe {
        xsUnlinkNode(node);
        xsFreeNode(node);
    }
}

/// The namespace an added element `cur` uses for `ns`: one in scope whose
/// prefix is not redeclared below it, otherwise a new default declaration on
/// `cur`; null when none can be declared.
///
/// # Safety
/// `ns` is NUL-terminated.
unsafe fn namespace_for(cur: *mut XmlNode, ns: *const u8) -> *mut Ns {
    // SAFETY: handles are validated by each call; `ns` is NUL-terminated.
    unsafe {
        let doc = nodes::doc(cur);
        let found = xsSearchNsByHref(doc, cur, ns);
        let rebound = found.is_null() || {
            let prefix = nodes::binding(found).and_then(|(prefix, _)| prefix);
            let prefix = prefix.and_then(|prefix| std::ffi::CString::new(prefix).ok());
            let prefix = prefix
                .as_ref()
                .map_or(std::ptr::null(), |prefix| prefix.as_ptr());
            xsSearchNs(doc, cur, prefix.cast()) != found
        };
        if rebound {
            return xsNewNs(cur, ns, std::ptr::null());
        }
        found
    }
}

/// `xmlSecAddChild`: appends an element `name` in namespace `ns` to
/// `parent`, between line feeds.
///
/// # Safety
/// `name` and `ns` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddChild(
    parent: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        let here = here!("xmlSecAddChild");
        check!(
            !parent.is_null(),
            "xmlSecAddChild",
            c"parent != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecAddChild",
            c"name != NULL",
            std::ptr::null_mut()
        );
        // A parent that takes no children refuses the line feed; libxml2
        // merges it into a text parent and fails at `xmlNewChild` instead.
        let empty = nodes::first_child(parent).is_null();
        if empty && !add_line_feed(parent, here, c"xmlNewChild") {
            return std::ptr::null_mut();
        }
        let leading = if empty {
            nodes::first_child(parent)
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: handles are validated by each call; the names are
        // NUL-terminated by the caller's contract.
        unsafe {
            // `xmlNewChild` without a namespace gives the child its parent's.
            let inherited = if nodes::namespace(parent).is_some() {
                nodes::search_namespace(parent, nodes::prefix(parent).as_deref())
            } else {
                std::ptr::null_mut()
            };
            let created = xsNewDocNode(nodes::doc(parent), inherited, name, std::ptr::null());
            let cur = if created.is_null() {
                std::ptr::null_mut()
            } else {
                xsAddChild(parent, created)
            };
            if cur.is_null() {
                errors::xml_failed(here, std::ptr::null(), c"xmlNewChild");
                // A refused link leaves the new element detached and ours.
                if !created.is_null() {
                    xsFreeNode(created);
                }
                take_back(leading);
                return std::ptr::null_mut();
            }
            if !ns.is_null() {
                let declared = namespace_for(cur, ns);
                if declared.is_null() {
                    // libxmlsec1 takes the element back.
                    errors::xml_failed(here, std::ptr::null(), c"xmlNewNs");
                    take_back(cur);
                    take_back(leading);
                    return std::ptr::null_mut();
                }
                xsSetNs(cur, declared);
            }
            // The edit is taken back whole, as a sibling edit is: a null
            // result leaves `parent` as it was.
            if !add_line_feed(parent, here, c"xmlAddChild") {
                take_back(cur);
                take_back(leading);
                return std::ptr::null_mut();
            }
            cur
        }
    })
}

/// `xmlSecAddChildNode`: appends `child` to `parent`, between line feeds.
/// libxml2 merges a text child into the line feed before it and returns
/// the merged node; this tree keeps adjacent text nodes apart, so the child
/// itself is returned, linked.
///
/// # Safety
/// Callable with any pointers.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddChildNode(
    parent: *mut XmlNode,
    child: *mut XmlNode,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        let here = here!("xmlSecAddChildNode");
        check!(
            !parent.is_null(),
            "xmlSecAddChildNode",
            c"parent != NULL",
            std::ptr::null_mut()
        );
        check!(
            !child.is_null(),
            "xmlSecAddChildNode",
            c"child != NULL",
            std::ptr::null_mut()
        );
        check!(
            child != parent,
            "xmlSecAddChildNode",
            c"child != parent",
            std::ptr::null_mut()
        );
        // Detaching an ancestor would detach the subtree holding `parent`.
        if is_descendant(parent, child) {
            errors::invalid_data(here, std::ptr::null(), "child is an ancestor of parent");
            return std::ptr::null_mut();
        }
        // A child attached elsewhere moves: the tree detaches it from its
        // old parent as it links it here.
        let empty = nodes::first_child(parent).is_null();
        if empty && !add_line_feed(parent, here, c"xmlAddChild") {
            return std::ptr::null_mut();
        }
        let leading = if empty {
            nodes::first_child(parent)
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: handles are validated by the call.
        let added = unsafe { xsAddChild(parent, child) };
        if added.is_null() {
            errors::xml_failed(here, std::ptr::null(), c"xmlAddChild");
            take_back(leading);
            return std::ptr::null_mut();
        }
        if !add_line_feed(parent, here, c"xmlAddChild") {
            // The caller keeps its child, detached again, and `parent` is
            // left as it was.
            // SAFETY: `added` is the caller's child, linked by this call.
            unsafe { xsUnlinkNode(added) };
            take_back(leading);
            return std::ptr::null_mut();
        }
        added
    })
}

/// Which side of a node a sibling is added on.
#[derive(Clone, Copy)]
enum Side {
    Next,
    Prev,
}

/// `xmlSecAddNextSibling` and `xmlSecAddPrevSibling`: a new element beside
/// `node` with a line feed between them. A namespace declaration that
/// cannot be created fails the call and takes the element back, as in
/// libxmlsec1.
///
/// # Safety
/// `name` is NUL-terminated and `ns` null or NUL-terminated.
unsafe fn add_sibling(
    node: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
    side: Side,
    here: errors::Here,
) -> *mut XmlNode {
    let add = match side {
        Side::Next => xsAddNextSibling,
        Side::Prev => xsAddPrevSibling,
    };
    // SAFETY: handles are validated by each call; the names are
    // NUL-terminated by the caller's contract.
    unsafe {
        let cur = xsNewDocNode(
            nodes::doc(node),
            std::ptr::null_mut(),
            name,
            std::ptr::null(),
        );
        if cur.is_null() {
            errors::xml_failed(here, std::ptr::null(), c"xmlNewNode");
            return std::ptr::null_mut();
        }
        // A node without a parent has no place for a sibling in this tree:
        // the new element is freed and the call fails, rather than handing
        // back a detached element as if it were linked.
        if add(node, cur).is_null() {
            xsFreeNode(cur);
            errors::xml_failed(here, std::ptr::null(), c"xmlAddSibling");
            return std::ptr::null_mut();
        }
        if !ns.is_null() {
            let declared = namespace_for(cur, ns);
            if declared.is_null() {
                // libxmlsec1 takes the element back.
                errors::xml_failed(here, std::ptr::null(), c"xmlNewNs");
                xsUnlinkNode(cur);
                xsFreeNode(cur);
                return std::ptr::null_mut();
            }
            xsSetNs(cur, declared);
        }
        // libxmlsec1 puts the line feed after the new element when adding a
        // next sibling (node, element, line feed) and before `node` when
        // adding a previous one (element, line feed, node).
        let anchor = match side {
            Side::Next => cur,
            Side::Prev => node,
        };
        let text = line_feed(node, here);
        if text.is_null() || add(anchor, text).is_null() {
            // The edit is taken back whole: the element leaves with the line
            // feed that could not follow it.
            if !text.is_null() {
                xsFreeNode(text);
                errors::xml_failed(here, std::ptr::null(), c"xmlAddSibling");
            }
            xsUnlinkNode(cur);
            xsFreeNode(cur);
            return std::ptr::null_mut();
        }
        cur
    }
}

/// `xmlSecAddNextSibling`: a new element `name` in namespace `ns` after
/// `node`.
///
/// # Safety
/// `name` and `ns` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddNextSibling(
    node: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !node.is_null(),
            "xmlSecAddNextSibling",
            c"node != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecAddNextSibling",
            c"name != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: by the caller's contract.
        unsafe { add_sibling(node, name, ns, Side::Next, here!("xmlSecAddNextSibling")) }
    })
}

/// `xmlSecAddPrevSibling`: a new element `name` in namespace `ns` before
/// `node`.
///
/// # Safety
/// As for [`xmlSecAddNextSibling`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddPrevSibling(
    node: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !node.is_null(),
            "xmlSecAddPrevSibling",
            c"node != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecAddPrevSibling",
            c"name != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: by the caller's contract.
        unsafe { add_sibling(node, name, ns, Side::Prev, here!("xmlSecAddPrevSibling")) }
    })
}

/// `xmlSecEnsureEmptyChild`: the first empty element `name` in namespace
/// `ns` among the direct children of `parent`, or a new one after the last
/// such child (or at the end of `parent` when there is none).
///
/// # Safety
/// `name` and `ns` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecEnsureEmptyChild(
    parent: *mut XmlNode,
    name: *const u8,
    ns: *const u8,
) -> *mut XmlNode {
    contain(std::ptr::null_mut(), || {
        check!(
            !parent.is_null(),
            "xmlSecEnsureEmptyChild",
            c"parent != NULL",
            std::ptr::null_mut()
        );
        check!(
            !name.is_null(),
            "xmlSecEnsureEmptyChild",
            c"name != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: the names are NUL-terminated by the caller's contract.
        unsafe {
            let mut last = std::ptr::null_mut();
            // libxmlsec1 documents the search as one among the direct
            // children of `parent` (xmltree.h), though its code searches the
            // whole subtree and may return, or add beside, an element deeper
            // down; the documented contract is followed.
            let mut found = xmlSecFindChild(parent, name, ns);
            while !found.is_null() {
                last = found;
                // A failed emptiness check is an error, not a child to skip.
                match xmlSecIsEmptyNode(found) {
                    1 => return found,
                    empty if empty < 0 => {
                        errors::internal(
                            here!("xmlSecEnsureEmptyChild"),
                            std::ptr::null(),
                            c"xmlSecIsEmptyNode",
                        );
                        return std::ptr::null_mut();
                    }
                    _ => {}
                }
                found = xmlSecFindSibling(nodes::next(found), name, ns);
            }
            let cur = if last.is_null() {
                xmlSecAddChild(parent, name, ns)
            } else {
                xmlSecAddNextSibling(last, name, ns)
            };
            if cur.is_null() {
                errors::internal_with(
                    here!("xmlSecEnsureEmptyChild"),
                    std::ptr::null(),
                    c"xmlSecAddChild or xmlSecAddNextSibling",
                    &format!("nodeName={}", CStr::from_ptr(name.cast()).to_string_lossy()),
                );
            }
            cur
        }
    })
}

/// `xmlSecReplaceNode`: puts `new_node` in the place of `node`, which is
/// freed.
///
/// # Safety
/// Callable with any pointers.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceNode(
    node: *mut XmlNode,
    new_node: *mut XmlNode,
) -> c_int {
    // SAFETY: a null destination is never written.
    unsafe { xmlSecReplaceNodeAndReturn(node, new_node, std::ptr::null_mut()) }
}

/// `xmlSecReplaceNodeAndReturn`: puts `new_node` in the place of `node`;
/// the unlinked `node` goes to `replaced`, or is freed when it is null. A
/// replaced document element makes `new_node` the document element.
///
/// # Safety
/// `replaced` is null or writable.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceNodeAndReturn(
    node: *mut XmlNode,
    new_node: *mut XmlNode,
    replaced: *mut *mut XmlNode,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecReplaceNodeAndReturn");
        check!(
            !node.is_null(),
            "xmlSecReplaceNodeAndReturn",
            c"node != NULL",
            -1
        );
        check!(
            !new_node.is_null(),
            "xmlSecReplaceNodeAndReturn",
            c"newNode != NULL",
            -1
        );
        check!(
            !std::ptr::eq(node, new_node),
            "xmlSecReplaceNodeAndReturn",
            c"node != newNode",
            -1
        );
        check!(
            nodes::kind(node) == nodes::kind(new_node),
            "xmlSecReplaceNodeAndReturn",
            c"node->type == newNode->type",
            -1
        );
        // Neither node may be a descendant of the other: a descendant would
        // leave with the node it replaces, and an ancestor cannot take the
        // place of a node inside it.
        if is_descendant(node, new_node) {
            errors::invalid_data(here, std::ptr::null(), "node is a descendant of newNode");
            return -1;
        }
        if is_descendant(new_node, node) {
            errors::invalid_data(here, std::ptr::null(), "newNode is a descendant of node");
            return -1;
        }
        // The tree keeps its document element in its place, so a replaced
        // one needs none of the pointer repair libxmlsec1 does over libxml2.
        // SAFETY: handles are validated by each call; `replaced` is writable
        // by the caller's contract.
        unsafe {
            let old = xsReplaceNode(node, new_node);
            if old.is_null() {
                errors::xml_failed(here, std::ptr::null(), c"xmlReplaceNode");
                return -1;
            }
            if replaced.is_null() {
                xsFreeNode(old);
            } else {
                replaced.write(old);
            }
        }
        0
    })
}

/// `xmlSecReplaceContent`: makes `new_node` the content of `node`, whose
/// previous content is freed.
///
/// # Safety
/// Callable with any pointers.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceContent(
    node: *mut XmlNode,
    new_node: *mut XmlNode,
) -> c_int {
    // SAFETY: a null destination is never written.
    unsafe { xmlSecReplaceContentAndReturn(node, new_node, std::ptr::null_mut()) }
}

/// Whether `ancestor` is a proper ancestor of `node`.
fn is_descendant(node: *const XmlNode, ancestor: *const XmlNode) -> bool {
    let mut current = nodes::parent(node);
    while !current.is_null() {
        if std::ptr::eq(current, ancestor) {
            return true;
        }
        current = nodes::parent(current);
    }
    false
}

/// `xmlSecReplaceContentAndReturn`: makes `new_node` the content of `node`;
/// the previous children go to `replaced` as an unlinked sibling list, which
/// the caller frees with `xmlFreeNodeList`, or are freed when it is null.
///
/// # Safety
/// `replaced` is null or writable.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceContentAndReturn(
    node: *mut XmlNode,
    new_node: *mut XmlNode,
    replaced: *mut *mut XmlNode,
) -> c_int {
    contain(-1, || {
        check!(
            !node.is_null(),
            "xmlSecReplaceContentAndReturn",
            c"node != NULL",
            -1
        );
        check!(
            !new_node.is_null(),
            "xmlSecReplaceContentAndReturn",
            c"newNode != NULL",
            -1
        );
        check!(
            !std::ptr::eq(node, new_node),
            "xmlSecReplaceContentAndReturn",
            c"node != newNode",
            -1
        );
        // Neither node may be a descendant of the other: `new_node` above
        // `node` would move `node` out of its place, and a child of `node`
        // would be freed with the content it is meant to replace.
        if is_descendant(node, new_node) {
            errors::invalid_data(
                here!("xmlSecReplaceContentAndReturn"),
                std::ptr::null(),
                "node is a descendant of newNode",
            );
            return -1;
        }
        if is_descendant(new_node, node) {
            errors::invalid_data(
                here!("xmlSecReplaceContentAndReturn"),
                std::ptr::null(),
                "newNode is a descendant of node",
            );
            return -1;
        }
        // The link must be possible before anything moves: only an element
        // or the document holds children the serialization writes; a node of
        // another document or an attribute, namespace or document node could
        // not become the content, and unlinking it first would lose the old
        // content.
        let destination = nodes::kind(node);
        let linkable = (destination == XML_ELEMENT_NODE || destination == XML_DOCUMENT_NODE)
            && nodes::tree_node(new_node).is_some()
            && nodes::kind(new_node) != XML_DOCUMENT_NODE;
        if !linkable {
            errors::xml_failed(
                here!("xmlSecReplaceContentAndReturn"),
                std::ptr::null(),
                c"xmlAddChild",
            );
            return -1;
        }
        if !std::ptr::eq(nodes::doc(new_node), nodes::doc(node)) {
            errors::xml_failed(
                here!("xmlSecReplaceContentAndReturn"),
                std::ptr::null(),
                c"xmlAddChild",
            );
            return -1;
        }
        // SAFETY: handles are validated by each call; `replaced` is writable
        // by the caller's contract.
        unsafe {
            // libxmlsec1 links `new_node` alone, out of wherever it was.
            xsUnlinkNode(new_node);
            let former = nodes::unlink_children(node);
            if replaced.is_null() {
                xsFreeNodeList(former);
            } else {
                replaced.write(former);
            }
            if xsAddChild(node, new_node).is_null() {
                errors::xml_failed(
                    here!("xmlSecReplaceContentAndReturn"),
                    std::ptr::null(),
                    c"xmlAddChild",
                );
                return -1;
            }
        }
        0
    })
}

/// `xmlSecReplaceNodeBuffer`: replaces `node` with the nodes `buffer`
/// parses to in the context of its parent; `node` is freed.
///
/// # Safety
/// `buffer` is null or holds `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceNodeBuffer(
    node: *mut XmlNode,
    buffer: *const u8,
    size: usize,
) -> c_int {
    // SAFETY: by the caller's contract; a null destination is never written.
    unsafe { xmlSecReplaceNodeBufferAndReturn(node, buffer, size, std::ptr::null_mut()) }
}

/// `xmlSecReplaceNodeBufferAndReturn`: replaces `node` with the nodes
/// `buffer` parses to as UTF-8 in the context of its parent; the unlinked
/// `node` goes to `replaced`, or is freed when it is null.
///
/// # Safety
/// `buffer` is null or holds `size` bytes; `replaced` is null or writable.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecReplaceNodeBufferAndReturn(
    node: *mut XmlNode,
    buffer: *const u8,
    size: usize,
    replaced: *mut *mut XmlNode,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecReplaceNodeBufferAndReturn");
        check!(
            !node.is_null(),
            "xmlSecReplaceNodeBufferAndReturn",
            c"node != NULL",
            -1
        );
        let parent = nodes::parent(node);
        check!(
            !parent.is_null(),
            "xmlSecReplaceNodeBufferAndReturn",
            c"node->parent != NULL",
            -1
        );
        let Ok(len) = c_int::try_from(size) else {
            errors::size_to_int_impossible(here, size);
            return -1;
        };
        // SAFETY: handles are validated by each call; `buffer` holds `len`
        // bytes and `replaced` is writable by the caller's contract.
        unsafe {
            replace_with_parsed(node, replaced, here, |node| {
                let mut results: *mut XmlNode = std::ptr::null_mut();
                let parsed = xsParseInNodeContext(
                    nodes::parent(node),
                    buffer.cast(),
                    len,
                    xmlSecParserGetDefaultOptions(),
                    &raw mut results,
                );
                // XML_ERR_OK.
                (parsed == 0).then_some(results)
            })
        }
    })
}

/// [`xmlSecReplaceNodeBufferAndReturn`] for an operation: `bytes` are
/// parsed under `policy`, the snapshot the operation runs under, rather than
/// the current library policy, within what is left of its
/// `max_xml_parse_work_bytes` after `spent`, to which the parse is added,
/// and refused when the document they would leave in place of `node` passes
/// its `max_xml_nodes`.
///
/// # Safety
/// `node` is a live node with a parent; `replaced` is null or writable.
pub(crate) unsafe fn replace_node_buffer_under(
    node: *mut XmlNode,
    bytes: &[u8],
    replaced: *mut *mut XmlNode,
    policy: &impl xml_sec::XmlDocumentPolicy,
    spent: &mut usize,
) -> c_int {
    let here = here!("xmlSecReplaceNodeBufferAndReturn");
    // SAFETY: by the caller's contract.
    unsafe {
        replace_with_parsed(node, replaced, here, |node| {
            xml_sec_libxml2::nodes::parse_replacing_under(node, bytes, policy, spent)
                .inspect_err(|error| {
                    // A limit refusing the result names that limit, not the
                    // parse that met it.
                    if let xml_sec_libxml2::nodes::FragmentError::Document(
                        xml_sec::XmlDocumentError::Policy(
                            xml_sec::policy::PolicyViolation::ResourceLimit {
                                resource,
                                maximum,
                                ..
                            },
                        ),
                    ) = error
                    {
                        errors::limit_exceeded(here, std::ptr::null(), resource, *maximum);
                    }
                })
                .ok()
        })
    }
}

/// Replaces `node` with the run `parse` gives for it, parsed in the context
/// of its parent, `None` when it refuses the bytes; the unlinked `node` goes
/// to `replaced`, or is freed when it is null.
///
/// # Safety
/// `node` is a live node with a parent; `replaced` is null or writable.
unsafe fn replace_with_parsed(
    node: *mut XmlNode,
    replaced: *mut *mut XmlNode,
    here: errors::Here,
    parse: impl FnOnce(*mut XmlNode) -> Option<*mut XmlNode>,
) -> c_int {
    // SAFETY: handles are validated by each call; by the caller's contract.
    unsafe {
        let Some(results) = parse(node) else {
            errors::xml_failed(here, std::ptr::null(), c"xmlParseInNodeContext");
            return -1;
        };
        // The parsed run takes the place of `node` in one tree edit, which
        // also hands the IDs `node` held to the run; a run the tree refuses
        // to link is freed and `node` stays in place. The tree refuses a run
        // that would leave the document not well-formed in place of its
        // element. libxmlsec1 accepts only a single element there; the
        // comments and processing instructions XML 1.0 allows around it are
        // accepted here too, since the result stays well-formed. A fragment
        // without nodes removes `node`, but never the document element, as
        // libxmlsec1 refuses too.
        if let Err(error) = nodes::replace_with_run(node, results) {
            let empty = results.is_null();
            if !empty {
                xsFreeNodeList(results);
            }
            if matches!(error, HandleError::Tree(TreeError::NotWellFormed)) {
                let name = std::ffi::CString::new(nodes::name(node).unwrap_or_default())
                    .unwrap_or_default();
                errors::invalid_data(
                    here,
                    name.as_ptr(),
                    if empty {
                        "cannot remove the document root element"
                    } else {
                        "cannot replace the document root element with a non element fragment"
                    },
                );
            } else {
                errors::xml_failed(here, std::ptr::null(), c"xmlAddPrevSibling");
            }
            return -1;
        }
        if replaced.is_null() {
            xsFreeNode(node);
        } else {
            replaced.write(node);
        }
    }
    0
}

/// The namespace an ID attribute, or the element holding it, must be in for
/// the attribute to be registered.
enum IdNamespace {
    /// Any namespace or none, as the deprecated `xmlSecAddIDs` registers.
    Any,
    /// Exactly this namespace, `None` for no namespace.
    Exact(Option<String>),
    /// A namespace no tree holds (not UTF-8): nothing qualifies.
    Unmatched,
}

impl IdNamespace {
    /// Whether what stands in `namespace` qualifies.
    fn admits(&self, namespace: impl FnOnce() -> Option<String>) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(wanted) => *wanted == namespace(),
            Self::Unmatched => false,
        }
    }
}

/// The name of the elements whose ID attributes are registered.
struct ElementName {
    /// `None` for a name no tree holds (not UTF-8).
    local: Option<String>,
    namespace: IdNamespace,
}

impl ElementName {
    /// Whether the element `cur` has this name.
    fn names(&self, cur: *const XmlNode) -> bool {
        self.local.is_some()
            && nodes::name(cur) == self.local
            && self.namespace.admits(|| super::namespace_of(cur))
    }
}

/// The document and ID attribute names [`add_ids`] registers.
struct AddIds {
    doc: *mut XmlDoc,
    ids: *const *const u8,
    namespace: IdNamespace,
    /// The elements to look at; `None` for every element.
    elements: Option<ElementName>,
}

/// Registers the ID attributes of the element `cur`; an empty value is
/// skipped, and a value already bound to another element is reported and
/// left as it is.
unsafe extern "C" fn add_ids(cur: *mut XmlNode, data: *mut c_void) -> c_int {
    if nodes::kind(cur) != XML_ELEMENT_NODE {
        return 1;
    }
    // SAFETY: `data` is the walk's `AddIds`; its names list ends in null and
    // each name is NUL-terminated.
    unsafe {
        let walk = &*data.cast::<AddIds>();
        if walk.elements.as_ref().is_some_and(|name| !name.names(cur)) {
            return 1;
        }
        for attr in nodes::attributes(cur) {
            let name = nodes::name(attr);
            let qualifies = walk.namespace.admits(|| nodes::namespace(attr));
            let mut id = walk.ids;
            while !(*id).is_null() {
                if qualifies
                    && c_text(*id).is_some_and(|wanted| name.as_deref() == Some(wanted))
                    && let Some(value) = nodes::content(attr)
                    && !value.is_empty()
                    && let Ok(value) = std::ffi::CString::new(value)
                {
                    let bound = xsGetID(walk.doc, value.as_ptr().cast());
                    if bound.is_null() {
                        // A refusal leaves the attribute unregistered, as
                        // libxml2's failed xmlAddID does.
                        xsAddID(walk.doc, value.as_ptr().cast(), attr);
                    } else if bound != cur {
                        errors::invalid_string_data(
                            here!("xmlSecAddIDsCallback"),
                            std::ptr::null(),
                            "id",
                            value.as_bytes(),
                            "unique id (id already defined)",
                        );
                    }
                }
                id = id.add(1);
            }
        }
    }
    1
}

/// Registers the IDs `walk` names on the elements of `node`'s subtree, or of
/// every top-level element of its document when `node` is null or the
/// document node; a failure is reported at `here`.
fn register_ids(walk: &mut AddIds, node: *mut XmlNode, here: errors::Here) -> c_int {
    let roots: Vec<*mut XmlNode> = if nodes::is_element(node) {
        vec![node]
    } else if node.is_null() || nodes::kind(node) == XML_DOCUMENT_NODE {
        let mut roots = Vec::new();
        let mut cur = nodes::first_child(walk.doc);
        while !cur.is_null() {
            if nodes::is_element(cur) {
                roots.push(cur);
            }
            cur = nodes::next(cur);
        }
        roots
    } else {
        Vec::new()
    };
    let data = std::ptr::from_mut(walk).cast::<c_void>();
    for root in roots {
        // SAFETY: `add_ids` takes the walk's `AddIds`, which outlives it.
        if unsafe { xmlSecDepthFirstTreeWalk(root, Some(add_ids), data) } < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecDepthFirstTreeWalk");
            return -1;
        }
    }
    0
}

/// `xmlSecAddIDs`: registers as IDs of `doc` the attributes named in `ids`
/// (a null-terminated list), whatever their namespace, on the elements of
/// `node`'s subtree, or of every top-level element when `node` is null.
/// Deprecated upstream for [`xmlSecAddIDsWithNs`].
///
/// # Safety
/// `ids` is null or a null-terminated list of NUL-terminated names.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddIDs(
    doc: *mut XmlDoc,
    node: *mut XmlNode,
    ids: *const *const u8,
) {
    contain((), || {
        check!(!doc.is_null(), "xmlSecAddIDs", c"doc != NULL");
        check!(!ids.is_null(), "xmlSecAddIDs", c"ids != NULL");
        let mut walk = AddIds {
            doc,
            ids,
            namespace: IdNamespace::Any,
            elements: None,
        };
        register_ids(&mut walk, node, here!("xmlSecAddIDs"));
    });
}

/// `xmlSecAddIDsWithNs`: [`xmlSecAddIDs`] for the attributes in the
/// namespace `ns_href` only, or in no namespace when it is null; 0 on
/// success, -1 on a failure.
///
/// # Safety
/// `ids` is null or a null-terminated list of NUL-terminated names;
/// `ns_href` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddIDsWithNs(
    doc: *mut XmlDoc,
    node: *mut XmlNode,
    ids: *const *const u8,
    ns_href: *const u8,
) -> c_int {
    contain(-1, || {
        check!(!doc.is_null(), "xmlSecAddIDsWithNs", c"doc != NULL", -1);
        check!(!ids.is_null(), "xmlSecAddIDsWithNs", c"ids != NULL", -1);
        let namespace = if ns_href.is_null() {
            IdNamespace::Exact(None)
        } else {
            // SAFETY: by the caller's contract.
            match unsafe { c_text(ns_href) } {
                Some(text) => IdNamespace::Exact(Some(text.to_owned())),
                None => IdNamespace::Unmatched,
            }
        };
        let mut walk = AddIds {
            doc,
            ids,
            namespace,
            elements: None,
        };
        register_ids(&mut walk, node, here!("xmlSecAddIDsWithNs"))
    })
}

/// `xmlSecAddIDsWithNodeName`: [`xmlSecAddIDs`] on the elements named
/// `node_name` only, in the namespace `node_ns_href`: any when it is null,
/// none when it is empty; 0 on success, -1 on a failure.
///
/// # Safety
/// `ids` is null or a null-terminated list of NUL-terminated names;
/// `node_name` and `node_ns_href` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecAddIDsWithNodeName(
    doc: *mut XmlDoc,
    node: *mut XmlNode,
    ids: *const *const u8,
    node_name: *const u8,
    node_ns_href: *const u8,
) -> c_int {
    contain(-1, || {
        check!(
            !doc.is_null(),
            "xmlSecAddIDsWithNodeName",
            c"doc != NULL",
            -1
        );
        check!(
            !ids.is_null(),
            "xmlSecAddIDsWithNodeName",
            c"ids != NULL",
            -1
        );
        check!(
            !node_name.is_null(),
            "xmlSecAddIDsWithNodeName",
            c"nodeName != NULL",
            -1
        );
        // SAFETY: NUL-terminated by the caller's contract.
        let (name, href) = unsafe { (c_text(node_name), c_text(node_ns_href)) };
        let namespace = match href {
            _ if node_ns_href.is_null() => IdNamespace::Any,
            Some("") => IdNamespace::Exact(None),
            Some(href) => IdNamespace::Exact(Some(href.to_owned())),
            None => IdNamespace::Unmatched,
        };
        let mut walk = AddIds {
            doc,
            ids,
            namespace: IdNamespace::Any,
            elements: Some(ElementName {
                local: name.map(str::to_owned),
                namespace,
            }),
        };
        register_ids(&mut walk, node, here!("xmlSecAddIDsWithNodeName"))
    })
}

/// `xmlSecCreateTree`: a new XML 1.0 document whose root element is
/// `root_node_name` in the default namespace `root_node_ns`.
///
/// # Safety
/// `root_node_name` and `root_node_ns` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecCreateTree(
    root_node_name: *const u8,
    root_node_ns: *const u8,
) -> *mut XmlDoc {
    contain(std::ptr::null_mut(), || {
        check!(
            !root_node_name.is_null(),
            "xmlSecCreateTree",
            c"rootNodeName != NULL",
            std::ptr::null_mut()
        );
        let here = here!("xmlSecCreateTree");
        let text = |value: *const u8| {
            if value.is_null() {
                "NULL".to_owned()
            } else {
                // SAFETY: a non-null argument is NUL-terminated.
                unsafe { CStr::from_ptr(value.cast()) }
                    .to_string_lossy()
                    .into_owned()
            }
        };
        // SAFETY: handles are validated by each call; the names are
        // NUL-terminated by the caller's contract; the document is freed on
        // failure.
        unsafe {
            let doc = xsNewDoc(c"1.0".as_ptr().cast());
            if doc.is_null() {
                errors::xml_failed(here, std::ptr::null(), c"xmlNewDoc");
                return std::ptr::null_mut();
            }
            let root = xsNewDocNode(doc, std::ptr::null_mut(), root_node_name, std::ptr::null());
            if root.is_null() {
                errors::xml_failed_with(
                    here,
                    std::ptr::null(),
                    c"xmlNewDocNode",
                    &format!("node={}", text(root_node_name)),
                );
                xsFreeDoc(doc);
                return std::ptr::null_mut();
            }
            xsDocSetRootElement(doc, root);
            // libxml2 declares a null URI as a namespace with no URI, which
            // it never writes and which puts the element in no namespace:
            // the element as it is.
            if root_node_ns.is_null() {
                return doc;
            }
            let ns = xsNewNs(root, root_node_ns, std::ptr::null());
            if ns.is_null() {
                errors::xml_failed_with(
                    here,
                    std::ptr::null(),
                    c"xmlNewNs",
                    &format!("ns={}", text(root_node_ns)),
                );
                xsFreeDoc(doc);
                return std::ptr::null_mut();
            }
            xsSetNs(root, ns);
            doc
        }
    })
}

#[cfg(test)]
mod tests;
