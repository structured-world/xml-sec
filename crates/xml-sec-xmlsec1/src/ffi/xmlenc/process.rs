//! Decryption with an encryption context.
//!
//! The `EncryptedData` element is read as libxmlsec1 reads it: its method
//! through the registered klasses, its cipher data, its key through the read
//! `KeyInfo` context. The core then decrypts exactly that element of the
//! caller's tree under the library policy; the plaintext becomes the
//! context's result and, when the element's `Type` asks, replaces it.

use std::ffi::c_int;
use std::sync::Arc;

use xml_sec::document::external::ExternalNode;
use xml_sec::xmlenc::{
    DataEncryptionAlgorithm, DecryptContext, DecryptedContent, DecryptionKeyResolver,
    SymmetricKeyDecryptor,
};
use zeroize::Zeroizing;

use super::super::buffer::{
    XmlSecBuffer, xmlSecBufferGetData, xmlSecBufferGetSize, xmlSecBufferSetData,
};
use super::super::errors::{self, here};
use super::super::keyinfo::xmlSecKeyInfoNodeWrite;
use super::super::keys::xmlSecKeyMatch;
use super::super::policy::{Pinned, Side, SlotPin};
use super::super::strings;
use super::super::transforms::builtin::xmlSecTransformBase64GetKlass;
use super::super::transforms::caller::KlassTransforms;
use super::super::transforms::ctx::{
    ReadResources, ResourceScope, charge_key_info, external_spent, leave_unspent, operation_side,
    read_resource, resource_keys, run_budget, run_policy, run_pre_execute, run_spent, serve_side,
    xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxExecute,
};
use super::super::transforms::ctx::{
    ctx_node_read_for, xmlSecTransformCtxCreateAndAppend, xmlSecTransformCtxCreateAndPrepend,
    xmlSecTransformCtxNodesListRead, xmlSecTransformCtxSetUri,
};
use super::super::transforms::{
    OPERATION_DECRYPT, OPERATION_ENCRYPT, USAGE_DSIG_TRANSFORM, USAGE_ENCRYPTION_METHOD,
    xmlSecTransformSetKey, xmlSecTransformSetKeyReq,
};
use super::super::tree::{XmlNode, c_text, give, nodes};
use super::super::xmltree::{
    key_name_content, replace_node_buffer_under, xmlSecAddIDsWithNs, xmlSecCheckNodeName,
    xmlSecGetNextElementNode, xmlSecGetNodeContentAndTrim, xmlSecReplaceContentAndReturn,
    xmlSecReplaceNodeAndReturn,
};
use super::key_source::Descriptor;
use super::{
    FAILURE_KEY_NOT_FOUND, FAILURE_UNKNOWN, FLAGS_RETURN_REPLACED_NODE, MODE_ENCRYPTED_DATA,
    MODE_ENCRYPTED_KEY, XmlSecEncCtx,
};
use xml_sec_libxml2::ffi::tree::{
    xsAddChild, xsDocCopyNode, xsFreeNode, xsNodeGetChildren, xsNodeGetDoc, xsUnlinkNode,
};

/// A name of libxmlsec1's strings.
macro_rules! name {
    ($name:ident) => {
        strings::$name.as_ptr()
    };
}

/// Whether `node` is the element `name` of the namespace `ns`.
///
/// # Safety
/// `node` is null or a live node.
pub(super) unsafe fn is(node: *mut XmlNode, name: *const u8, ns: *const u8) -> bool {
    // SAFETY: by the caller's contract.
    !node.is_null() && unsafe { xmlSecCheckNodeName(node, name, ns) } != 0
}

/// The first element child of `node`.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn first_element(node: *mut XmlNode) -> *mut XmlNode {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecGetNextElementNode(xsNodeGetChildren(node)) }
}

/// The next element sibling of `node`.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn next_element(node: *mut XmlNode) -> *mut XmlNode {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecGetNextElementNode(nodes::next(node)) }
}

/// The C copy of the attribute `name` of `node`, null when absent.
fn attribute(node: *mut XmlNode, name: &str) -> *mut u8 {
    give(nodes::property(node, name).as_deref())
}

/// Registers the unqualified `Id` attributes of `node`'s subtree as IDs, as
/// libxmlsec1 registers those of an encryption element; negative after a
/// report at `here`.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn add_ids(node: *mut XmlNode, here: errors::Here) -> c_int {
    let ids = [name!(xmlSecAttrId), std::ptr::null()];
    // SAFETY: a live node of its document and a null-terminated list.
    if unsafe { xmlSecAddIDsWithNs(xsNodeGetDoc(node), node, ids.as_ptr(), std::ptr::null()) } < 0 {
        errors::internal(here, std::ptr::null(), c"xmlSecAddIDsWithNs");
        return -1;
    }
    0
}

/// The template `tmpl` read for an encryption, its `Id` attributes
/// registered, after libxmlsec1's preconditions at `here`; negative after a
/// report.
///
/// # Safety
/// `tmpl` is null or a live node.
unsafe fn begin_encryption(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    here: errors::Here,
) -> c_int {
    if !ctx.result.is_null() {
        errors::assertion(here, c"encCtx->result == NULL");
        return -1;
    }
    if tmpl.is_null() {
        errors::assertion(here, c"tmpl != NULL");
        return -1;
    }
    ctx.operation = OPERATION_ENCRYPT;
    // SAFETY: a live node.
    unsafe {
        if add_ids(tmpl, here) < 0 {
            return -1;
        }
        if read_enc_data(ctx, tmpl, true) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeRead");
            return -1;
        }
    }
    0
}

/// Whether the encryption policy lets the content key keep the template's
/// cipher: a key an ML-KEM `EncryptedKey` encapsulated (it carries the KEM
/// ciphertext) keys only the ciphers the policy lets a KEM secret key, as the
/// decryption policy decides on the way in; `false` after a report.
///
/// # Safety
/// The context's template was read.
unsafe fn admit_kem_content(ctx: &mut XmlSecEncCtx, here: errors::Here) -> bool {
    use super::super::transforms::kem::kem_klass_id;
    // SAFETY: by the caller's contract; the context's key and method.
    unsafe {
        let key = ctx.enc_key;
        if key.is_null()
            || super::super::keys::xmlSecKeyGetData(key, kem_klass_id()).is_null()
            || ctx.enc_method.is_null()
        {
            return true;
        }
        let Some(algorithm) = c_text((*(*ctx.enc_method).id).href)
            .and_then(|href| xml_sec::xmlenc::DataEncryptionAlgorithm::from_uri(href).ok())
        else {
            return true;
        };
        let Some(pinned) = run_policy(&raw mut ctx.transform_ctx, here) else {
            return false;
        };
        match pinned
            .encryption
            .key_establishment
            .check_kem_content(algorithm)
        {
            Ok(()) => true,
            Err(violation) => {
                errors::report(
                    here,
                    std::ptr::null(),
                    std::ptr::null(),
                    errors::R_TRANSFORM_DISABLED,
                    &violation.to_string(),
                );
                false
            }
        }
    }
}

/// Runs `encrypt`, which writes an encryption into the template `tmpl` and
/// may put it in the caller's tree, and puts the template back as it was
/// when it fails, as when the document it would leave passes a limit: a
/// refused encryption leaves the caller's template unchanged, and every
/// node of it the caller holds a handle to still in its place.
///
/// # Safety
/// `tmpl` is null or a live node; `encrypt` writes only inside it, or moves
/// it whole.
unsafe fn restoring_template(
    tmpl: *mut XmlNode,
    here: errors::Here,
    encrypt: impl FnOnce() -> c_int,
) -> c_int {
    if tmpl.is_null() {
        return encrypt();
    }
    // SAFETY: a live node of its document.
    let copy = unsafe { xsDocCopyNode(tmpl, xsNodeGetDoc(tmpl), 1) };
    if copy.is_null() {
        errors::internal(here, std::ptr::null(), c"xmlDocCopyNode");
        return -1;
    }
    let pairs = paired_children(tmpl, copy);
    let done = encrypt();
    // SAFETY: the template and its unlinked copy, both live.
    unsafe {
        if done < 0 {
            restore(&pairs);
            // The operation has failed already; a registration that fails
            // too has reported itself and changes nothing of the outcome.
            add_ids(tmpl, here);
        }
        xsFreeNode(copy);
    }
    done
}

/// Each element of a template with its children, each child paired with
/// the node in its place in the template's copy.
type ChildPairs = Vec<(*mut XmlNode, Vec<(*mut XmlNode, *mut XmlNode)>)>;

/// The children of each element of `original`'s subtree, each paired with
/// the node of `copy` in its place, a parent before its children.
fn paired_children(original: *mut XmlNode, copy: *mut XmlNode) -> ChildPairs {
    let mut pairs = Vec::new();
    let mut pending = vec![(original, copy)];
    while let Some((parent, copied_parent)) = pending.pop() {
        let mut children = Vec::new();
        let (mut child, mut copied) = (
            nodes::first_child(parent),
            nodes::first_child(copied_parent),
        );
        while !child.is_null() && !copied.is_null() {
            if nodes::is_element(child) {
                pending.push((child, copied));
            }
            children.push((child, copied));
            child = nodes::next(child);
            copied = nodes::next(copied);
        }
        pairs.push((parent, children));
    }
    pairs
}

/// Puts each recorded parent's children back as [`paired_children`] found
/// them: a node still in its place and as it was stays, so a handle to it
/// keeps reaching it; one freed, moved or changed by the encryption gives
/// way to its copy; a node the encryption added is freed.
///
/// # Safety
/// The copied nodes are live and unlinked from the template.
unsafe fn restore(pairs: &ChildPairs) {
    for (parent, children) in pairs {
        // A freed parent gave way to its copy, whose subtree came with it.
        if nodes::tree_node(*parent).is_none() {
            continue;
        }
        let kept: Vec<bool> = children
            .iter()
            .map(|&(child, copied)| nodes::parent(child) == *parent && unchanged(child, copied))
            .collect();
        // SAFETY: live nodes of the template's document.
        unsafe {
            let mut current = Vec::new();
            let mut child = nodes::first_child(*parent);
            while !child.is_null() {
                current.push(child);
                child = nodes::next(child);
            }
            for &child in &current {
                xsUnlinkNode(child);
            }
            for (&(child, copied), &kept) in children.iter().zip(&kept) {
                let node = if kept {
                    child
                } else {
                    xsUnlinkNode(copied);
                    copied
                };
                xsAddChild(*parent, node);
            }
            for child in current {
                if nodes::parent(child).is_null() {
                    xsFreeNode(child);
                }
            }
        }
    }
}

/// Whether `node` is as its copy `copied` was taken: of its kind, an
/// element with its name, attributes and namespace declarations, any other
/// node with its text. An element's children are compared on their own.
fn unchanged(node: *mut XmlNode, copied: *mut XmlNode) -> bool {
    if nodes::kind(node) != nodes::kind(copied) {
        return false;
    }
    if !nodes::is_element(node) {
        return nodes::text(node) == nodes::text(copied);
    }
    let attributes = |element: *mut XmlNode| {
        nodes::attributes(element)
            .into_iter()
            .map(|attribute| {
                (
                    nodes::name(attribute),
                    nodes::namespace(attribute),
                    nodes::content(attribute),
                )
            })
            .collect::<Vec<_>>()
    };
    let declarations = |element: *mut XmlNode| {
        nodes::declarations(element)
            .into_iter()
            .map(|declaration| nodes::binding(declaration))
            .collect::<Vec<_>>()
    };
    nodes::name(node) == nodes::name(copied)
        && nodes::namespace(node) == nodes::namespace(copied)
        && nodes::prefix(node) == nodes::prefix(copied)
        && attributes(node) == attributes(copied)
        && declarations(node) == declarations(copied)
}

/// Encrypts `data` through the context's chain and writes the template.
///
/// # Safety
/// The template was read.
unsafe fn encrypt_bytes(ctx: &mut XmlSecEncCtx, data: &[u8], here: errors::Here) -> c_int {
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: the context's own transform context and the caller's bytes.
    unsafe {
        if xmlSecTransformCtxBinaryExecute(transforms, data.as_ptr(), data.len()) < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformCtxBinaryExecute",
                &format!("dataSize={}", data.len()),
            );
            return -1;
        }
        ctx.result = ctx.transform_ctx.result;
        if ctx.result.is_null() {
            errors::assertion(here, c"encCtx->result != NULL");
            return -1;
        }
        if write_enc_data(ctx) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeWrite");
            return -1;
        }
    }
    0
}

/// What an XML encryption's template takes the place of: the element itself,
/// or its content.
#[derive(Clone, Copy)]
enum Replaced {
    Element(*mut XmlNode),
    Content(*mut XmlNode),
}

/// The octets `replaced` takes in its document's own dump, character
/// references included, measured as the document stands, the written
/// template included. `None` for a node that cannot be written.
///
/// # Safety
/// The node is live.
unsafe fn replaced_octets(replaced: Replaced) -> Option<usize> {
    let node = match replaced {
        Replaced::Element(node) => return nodes::dump_in_document(node).map(|xml| xml.len()),
        Replaced::Content(node) => node,
    };
    let mut total = 0_usize;
    // SAFETY: by the caller's contract.
    let mut child = unsafe { xsNodeGetChildren(node) };
    while !child.is_null() {
        // At most the document's length.
        total += nodes::dump_in_document(child)?.len();
        child = nodes::next(child);
    }
    Some(total)
}

/// Whether the document an encryption leaves fits the operation's
/// `max_xml_document_bytes`, `max_xml_nodes` and `max_xml_depth`, as the
/// core admits the document it writes, after a report at `here`. The
/// written template is that document when it stands alone, or a part of its
/// document when linked into it. When it is to take the place of
/// `replacing`, the document left is that node's: the replaced octets leave
/// it and the template's enter it, unless the template is already a part of
/// its text. A template inside what it replaces is not measured apart: the
/// replacement refuses it, as libxmlsec1 refuses it.
///
/// # Safety
/// `tmpl` is a live node written by the context's encryption; a replaced
/// node is live.
unsafe fn admit_document(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    replacing: Option<Replaced>,
    here: errors::Here,
) -> bool {
    // SAFETY: the context's own transform context and live nodes.
    let (pinned, linked, doc) = unsafe {
        let Some(pinned) = run_policy(&raw mut ctx.transform_ctx, here) else {
            return false;
        };
        (pinned, !nodes::parent(tmpl).is_null(), xsNodeGetDoc(tmpl))
    };
    // Every term is measured as a document's own dump writes it, character
    // references included, so a template's octets are those it adds there.
    let length = |node: *const XmlNode| nodes::dump_in_document(node).map(|xml| xml.len());
    let size = match replacing {
        None if linked => length(doc.cast()),
        None => length(tmpl),
        Some(replaced) => {
            let (Replaced::Element(node) | Replaced::Content(node)) = replaced;
            // SAFETY: live nodes.
            let (destination, measured) =
                unsafe { (xsNodeGetDoc(node), replaced_octets(replaced)) };
            // A written node is a part of its document's text, so its octets
            // never exceed the document's.
            let rest = length(destination.cast())
                .zip(measured)
                .and_then(|(document, octets)| document.checked_sub(octets));
            if linked && doc == destination {
                rest
            } else {
                rest.zip(length(tmpl))
                    .and_then(|(rest, template)| rest.checked_add(template))
            }
        }
    };
    let Some(size) = size else {
        errors::xml_failed(here, std::ptr::null(), c"xmlNodeDumpOutput");
        return false;
    };
    let resources = &pinned.encryption.resources;
    let maximum = resources.max_xml_document_bytes;
    if size > maximum {
        errors::limit_exceeded(here, std::ptr::null(), "max_xml_document_bytes", maximum);
        return false;
    }
    // The nodes and depth of the document left are held to the same policy:
    // the written template's own, or those of the document it is linked
    // into; when it replaces, the replaced node's document without the
    // replaced nodes and wherever the template stood, the template then at
    // the replaced position.
    let (nodes_left, depth) = match replacing {
        None if linked => shape_skipping(doc.cast(), |_| false),
        None => subtree_shape(tmpl),
        Some(replaced) => {
            let (position, skipped) = match replaced {
                Replaced::Element(node) => (nodes::parent(node), node),
                Replaced::Content(node) => (node, node),
            };
            // SAFETY: a live node.
            let destination = unsafe { xsNodeGetDoc(skipped) };
            let element = matches!(replaced, Replaced::Element(_));
            let (rest, _) = shape_skipping(destination.cast(), |node| {
                node == tmpl
                    || if element {
                        node == skipped
                    } else {
                        nodes::parent(node) == skipped
                    }
            });
            let (template_nodes, template_height) = subtree_shape(tmpl);
            // The rest of that document was validated with the source, so
            // only the template at its new position can pass the depth.
            // Within the nodes and depths of two validated trees.
            (
                rest + template_nodes,
                element_depth(position) + template_height,
            )
        }
    };
    if nodes_left > resources.max_xml_nodes {
        errors::limit_exceeded(
            here,
            std::ptr::null(),
            "max_xml_nodes",
            resources.max_xml_nodes,
        );
        return false;
    }
    if depth > resources.max_xml_depth {
        errors::limit_exceeded(
            here,
            std::ptr::null(),
            "max_xml_depth",
            resources.max_xml_depth,
        );
        return false;
    }
    true
}

/// The nodes of `node`'s subtree, `node` included, and the elements on its
/// deepest path, `node` counted when it is one: as the core counts a
/// document's nodes and depth.
pub(super) fn subtree_shape(node: *const XmlNode) -> (usize, usize) {
    shape_skipping(node, |_| false)
}

/// [`subtree_shape`] without the nodes `skip` names, each with its subtree.
fn shape_skipping(node: *const XmlNode, skip: impl Fn(*mut XmlNode) -> bool) -> (usize, usize) {
    let (mut count, mut deepest) = (0_usize, 0_usize);
    let mut pending = vec![(node.cast_mut(), usize::from(nodes::is_element(node)))];
    while let Some((current, depth)) = pending.pop() {
        // At most the nodes and depth of a validated tree.
        count += 1;
        deepest = deepest.max(depth);
        let mut child = nodes::first_child(current);
        while !child.is_null() {
            if !skip(child) {
                pending.push((child, depth + usize::from(nodes::is_element(child))));
            }
            child = nodes::next(child);
        }
    }
    (count, deepest)
}

/// The elements on the path from `node` up to its document, `node` included
/// when it is one.
fn element_depth(node: *const XmlNode) -> usize {
    let mut depth = 0_usize;
    let mut current = node.cast_mut();
    while !current.is_null() {
        // At most the depth of a validated tree.
        depth += usize::from(nodes::is_element(current));
        current = nodes::parent(current);
    }
    depth
}

/// `xmlSecEncCtxBinaryEncrypt` past its first precondition.
///
/// # Safety
/// `tmpl` is null or a live node; `data` holds `size` bytes or is null.
pub(super) unsafe fn binary_encrypt(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    data: *const u8,
    size: usize,
) -> c_int {
    let here = here!("xmlSecEncCtxBinaryEncrypt");
    if data.is_null() && size != 0 {
        errors::assertion(here, c"(data != NULL) || (dataSize == 0)");
        return -1;
    }
    // SAFETY: by the caller's contract.
    unsafe {
        restoring_template(tmpl, here, || {
            if begin_encryption(ctx, tmpl, here) < 0 {
                return -1;
            }
            let data = if data.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(data, size)
            };
            if encrypt_bytes(ctx, data, here) < 0 || !admit_document(ctx, tmpl, None, here) {
                return -1;
            }
            0
        })
    }
}

/// `xmlSecEncCtxXmlEncrypt` past its first precondition: `node` (an
/// `Element` template) or its content (a `Content` one) as libxml2 writes
/// it, encrypted into the template, which then takes its place.
///
/// # Safety
/// `tmpl` and `node` are null or live nodes.
pub(super) unsafe fn xml_encrypt(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    node: *mut XmlNode,
) -> c_int {
    let here = here!("xmlSecEncCtxXmlEncrypt");
    if node.is_null() {
        errors::assertion(here, c"node != NULL");
        return -1;
    }
    // The replacement is a part of what a failure undoes: one it refuses,
    // such as a template inside the element or content it would replace,
    // leaves the template unwritten. It checks before it moves anything.
    // SAFETY: by the caller's contract.
    unsafe {
        restoring_template(tmpl, here, || {
            let mut element = false;
            if encrypt_node(ctx, tmpl, node, &mut element) < 0 {
                return -1;
            }
            let returned = if ctx.flags & FLAGS_RETURN_REPLACED_NODE != 0 {
                &raw mut ctx.replaced_node_list
            } else {
                std::ptr::null_mut()
            };
            let replaced = if element {
                xmlSecReplaceNodeAndReturn(node, tmpl, returned)
            } else {
                xmlSecReplaceContentAndReturn(node, tmpl, returned)
            };
            if replaced < 0 {
                let object = super::super::tree::name_for_report(node);
                errors::internal(here, object.as_ptr(), c"xmlSecReplaceNode");
                return -1;
            }
            ctx.result_replaced = 1;
            0
        })
    }
}

/// [`xml_encrypt`] up to the replacement: `node` (an `Element` template,
/// `element` set) or its content written and encrypted into the template,
/// once the document the replacement leaves is admitted.
///
/// # Safety
/// As for [`xml_encrypt`], with both nodes live.
unsafe fn encrypt_node(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    node: *mut XmlNode,
    element: &mut bool,
) -> c_int {
    let here = here!("xmlSecEncCtxXmlEncrypt");
    // SAFETY: by the caller's contract.
    unsafe {
        if begin_encryption(ctx, tmpl, here) < 0 {
            return -1;
        }
        // libxmlsec1 requires the Type: without it the decryptor could not
        // restore the document (XMLEnc 1.1 section 3.1).
        *element = match c_text(ctx.type_) {
            Some("http://www.w3.org/2001/04/xmlenc#Element") => true,
            Some("http://www.w3.org/2001/04/xmlenc#Content") => false,
            other => {
                // libxmlsec1's xmlSecInvalidStringTypeError.
                errors::report(
                    here,
                    std::ptr::null(),
                    std::ptr::null(),
                    errors::R_INVALID_TYPE,
                    &format!(
                        "invalid type for 'encryption type': actual={}; expected=supported encryption type",
                        other.unwrap_or("NULL")
                    ),
                );
                return -1;
            }
        };
        // The source is held to the encryption policy's XML rules (its DTD,
        // nodes and depth), whatever policy it was parsed under, as the core
        // validates a document it encrypts before reading it.
        let Some(pinned) = run_policy(&raw mut ctx.transform_ctx, here) else {
            return -1;
        };
        if let Err(error) = xml_sec_libxml2::document::snapshot(node, &*pinned.encryption) {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xmlSecEncCtxXmlEncrypt",
                &error.to_string(),
            );
            return -1;
        }
        let text = if *element {
            nodes::dump(node)
        } else {
            // A child that cannot be written fails the whole content, never
            // a prefix of it.
            let mut text = Some(String::new());
            let mut child = xsNodeGetChildren(node);
            while !child.is_null()
                && let Some(written) = text.as_mut()
            {
                match nodes::dump(child) {
                    Some(dumped) => written.push_str(&dumped),
                    None => text = None,
                }
                child = nodes::next(child);
            }
            text
        };
        // The plaintext is UTF-8, as xmlNodeDumpOutput writes it with no
        // encoding named; what leaves the document is measured once the
        // template is written, as the document's own dump writes it.
        let Some(text) = text else {
            errors::xml_failed(here, std::ptr::null(), c"xmlNodeDumpOutput");
            return -1;
        };
        let replaced = if *element {
            Replaced::Element(node)
        } else {
            Replaced::Content(node)
        };
        if encrypt_bytes(ctx, text.as_bytes(), here) < 0
            || !admit_document(ctx, tmpl, Some(replaced), here)
        {
            return -1;
        }
    }
    0
}

/// `xmlSecTransformUriTypeLocal | xmlSecTransformUriTypeRemote`.
const URI_TYPES_EXTERNAL: std::ffi::c_uint = 0x0004 | 0x0008;

/// `xmlSecEncCtxUriEncrypt` past its first precondition: the resource `uri`
/// names, read through the caller's input callbacks, encrypted into the
/// template `tmpl`.
///
/// # Safety
/// `tmpl` is null or a live node; `uri` null or NUL-terminated.
pub(super) unsafe fn uri_encrypt(
    ctx: &mut XmlSecEncCtx,
    tmpl: *mut XmlNode,
    uri: *const u8,
) -> c_int {
    let here = here!("xmlSecEncCtxUriEncrypt");
    for (holds, expression) in [
        (ctx.result.is_null(), c"encCtx->result == NULL"),
        (!tmpl.is_null(), c"tmpl != NULL"),
        (!uri.is_null(), c"uri != NULL"),
    ] {
        if !holds {
            errors::assertion(here, expression);
            return -1;
        }
    }
    ctx.operation = OPERATION_ENCRYPT;
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: a live node, the caller's string and the context's own
    // transform context.
    unsafe {
        if add_ids(tmpl, here) < 0 {
            return -1;
        }
        // The caller names the resource, so local and remote URIs are
        // enabled for it; the encryption policy, which the chain's cipher
        // selects, bounds what is read.
        let saved = ctx.transform_ctx.enabled_uris;
        ctx.transform_ctx.enabled_uris |= URI_TYPES_EXTERNAL;
        let set = xmlSecTransformCtxSetUri(transforms, uri, tmpl);
        ctx.transform_ctx.enabled_uris = saved;
        if set < 0 {
            let text = c_text(uri).unwrap_or("NULL");
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformCtxSetUri",
                &format!("uri={text}"),
            );
            return -1;
        }
        restoring_template(tmpl, here, || {
            if read_enc_data(ctx, tmpl, true) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeRead");
                return -1;
            }
            if xmlSecTransformCtxExecute(transforms, xsNodeGetDoc(tmpl)) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxExecute");
                return -1;
            }
            ctx.result = ctx.transform_ctx.result;
            if ctx.result.is_null() {
                errors::assertion(here, c"encCtx->result != NULL");
                return -1;
            }
            if write_enc_data(ctx) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeWrite");
                return -1;
            }
            if !admit_document(ctx, tmpl, None, here) {
                return -1;
            }
            0
        })
    }
}

/// libxmlsec1's `xmlSecEncCtxEncDataNodeWrite`: the method's parameters,
/// the `KeyInfo` and the cipher value of the template.
///
/// # Safety
/// The template was read and its result computed.
unsafe fn write_enc_data(ctx: &mut XmlSecEncCtx) -> c_int {
    let here = here!("xmlSecEncCtxEncDataNodeWrite");
    // SAFETY: the context's method, nodes and result.
    unsafe {
        if !ctx.enc_method_node.is_null()
            && let Some(write) = (*(*ctx.enc_method).id).write_node
            && write(
                ctx.enc_method,
                ctx.enc_method_node,
                &raw mut ctx.transform_ctx,
            ) < 0
        {
            let object = super::super::tree::name_for_report(ctx.enc_method_node);
            errors::internal(here, object.as_ptr(), c"writeNode");
            return -1;
        }
        // Before the cipher value, so a key no recipient can be given leaves
        // the result out of the document.
        if !ctx.key_info_node.is_null() && write_key_info(ctx, here) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecKeyInfoNodeWrite");
            return -1;
        }
        if !ctx.cipher_value_node.is_null() {
            let data = xmlSecBufferGetData(ctx.result);
            let size = xmlSecBufferGetSize(ctx.result);
            let text = if data.is_null() {
                String::new()
            } else {
                String::from_utf8_lossy(std::slice::from_raw_parts(data, size)).into_owned()
            };
            if nodes::set_content(ctx.cipher_value_node, &text).is_err() {
                errors::xml_failed_at(here, ctx.cipher_value_node, c"xmlNodeSetContentLen");
                return -1;
            }
            ctx.result_replaced = 1;
        }
    }
    0
}

/// Writes the context's key into its `KeyInfo` as a part of the operation:
/// under its revision, counting on from what it spent, and within its
/// limits, as its key read runs.
///
/// # Safety
/// The context's `KeyInfo` node and key are set.
unsafe fn write_key_info(ctx: &mut XmlSecEncCtx, here: errors::Here) -> c_int {
    let transforms = &raw mut ctx.transform_ctx;
    let write = &raw mut ctx.key_info_write_ctx;
    // SAFETY: the context's own transform and write contexts and nodes.
    unsafe {
        let Some(pinned) = run_policy(transforms, here) else {
            return -1;
        };
        let side = operation_side(ctx.operation).unwrap_or(Side::Encrypt);
        // Each EncryptedKey of the KeyInfo wraps the content key for one
        // recipient; more than the policy admits are refused before any is
        // wrapped, as the core refuses such an envelope.
        if side == Side::Encrypt {
            let maximum = pinned.encryption.resources.max_encryption_recipients;
            let mut recipients = 0_usize;
            let mut child = first_element(ctx.key_info_node);
            while !child.is_null() {
                if is(child, name!(xmlSecNodeEncryptedKey), name!(xmlSecEncNs)) {
                    // At most the children of one element.
                    recipients += 1;
                }
                child = next_element(child);
            }
            if recipients > maximum {
                errors::limit_exceeded(
                    here,
                    std::ptr::null(),
                    "max_encryption_recipients",
                    maximum,
                );
                return -1;
            }
        }
        let _write_pin = SlotPin::hold_pinned(
            &raw mut (*write).reserved0,
            pinned.clone(),
            run_spent(transforms),
            run_budget(transforms)
                .key_candidates
                .within(pinned.of(side).resources().max_key_candidates),
        );
        if xmlSecKeyInfoNodeWrite(ctx.key_info_node, ctx.enc_key, write) < 0
            || !charge_key_info(
                transforms,
                (*write).reserved0,
                pinned.of(side).resources(),
                here,
            )
        {
            return -1;
        }
    }
    0
}

/// `xmlSecEncCtxDecrypt` past its preconditions.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn decrypt(ctx: &mut XmlSecEncCtx, node: *mut XmlNode) -> c_int {
    let here = here!("xmlSecEncCtxDecrypt");
    ctx.operation = OPERATION_DECRYPT;
    // SAFETY: a live node.
    let buffer = unsafe { decrypt_to_buffer(ctx, node) };
    if buffer.is_null() {
        errors::internal(here, std::ptr::null(), c"xmlSecEncCtxDecryptToBuffer");
        return -1;
    }
    // SAFETY: the context's result buffer.
    let (data, size) = unsafe { (xmlSecBufferGetData(buffer), xmlSecBufferGetSize(buffer)) };
    let empty = [0_u8; 1];
    let (data, size) = if data.is_null() {
        (empty.as_ptr(), 0)
    } else {
        (data.cast_const(), size)
    };
    // An EncryptedData without a Type stays for the caller, who reads the
    // result as bytes.
    // SAFETY: the context's attribute string.
    let replace = matches!(
        unsafe { c_text(ctx.type_) },
        Some(
            "http://www.w3.org/2001/04/xmlenc#Element" | "http://www.w3.org/2001/04/xmlenc#Content"
        )
    );
    if !replace {
        return 0;
    }
    // The plaintext is parsed as a part of the decryption: under its
    // revision's decryption policy, its work counted on from the parse work
    // the operation spent and added to it. The other budgets bound no parse.
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: the context's own transform context.
    let Some(pinned) = (unsafe { run_policy(transforms, here) }) else {
        return -1;
    };
    let destination = if ctx.flags & FLAGS_RETURN_REPLACED_NODE != 0 {
        &raw mut ctx.replaced_node_list
    } else {
        std::ptr::null_mut()
    };
    // SAFETY: the node, the result's bytes, the context's replaced list and
    // its own transform context.
    let replaced = unsafe {
        replace_node_buffer_under(
            node,
            std::slice::from_raw_parts(data, size),
            destination,
            &*pinned.decryption,
            &mut run_budget(transforms).xml_parse,
        )
    };
    if replaced < 0 {
        let object = super::super::tree::name_for_report(node);
        errors::internal(here, object.as_ptr(), c"xmlSecReplaceNodeBuffer");
        return -1;
    }
    ctx.result_replaced = 1;
    0
}

/// `xmlSecEncCtxDecryptToBuffer` past its first precondition.
///
/// # Safety
/// `node` is null or a live node.
pub(super) unsafe fn decrypt_to_buffer(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
) -> *mut XmlSecBuffer {
    let here = here!("xmlSecEncCtxDecryptToBuffer");
    ctx.operation = OPERATION_DECRYPT;
    if !ctx.result.is_null() {
        errors::assertion(here, c"encCtx->result == NULL");
        return std::ptr::null_mut();
    }
    if node.is_null() {
        errors::assertion(here, c"node != NULL");
        return std::ptr::null_mut();
    }
    // SAFETY: a live node.
    unsafe {
        // The bytes the caller added are read for the whole decryption, an
        // EncryptedKey decrypted on its own included, and its KeyInfo work
        // (an EncryptedKey's CipherReference) takes them in place of the
        // callbacks.
        let _handed =
            super::super::resources::hand_to_run(&mut ctx.reserved1, &raw mut ctx.transform_ctx);
        if ctx.mode == MODE_ENCRYPTED_KEY {
            return encrypt_or_decrypt_to_buffer(ctx, node);
        }
        // libxmlsec1 registers them in the xmlSecEncCtxEncryptOrDecryptToBuffer
        // this decryption runs.
        if add_ids(node, here!("xmlSecEncCtxEncryptOrDecryptToBuffer")) < 0 {
            return std::ptr::null_mut();
        }
        if read_enc_data(ctx, node, false) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeRead");
            return std::ptr::null_mut();
        }
        // libxmlsec1 runs the callback when it prepares the decryption chain:
        // before any resource is read or anything decrypted, a negative
        // return, or a change to the chain the core does not run, refuses
        // the operation.
        if !run_pre_execute(
            &raw mut ctx.transform_ctx,
            here!("xmlSecTransformCtxPrepare"),
        ) {
            return std::ptr::null_mut();
        }
        run_decryption(ctx, node)
    }
}

/// libxmlsec1's `xmlSecEncCtxEncryptOrDecryptToBuffer` for an
/// `EncryptedKey`: the element read, then its chain run over the cipher
/// value or the data its `CipherReference` names, in the context's
/// operation. The key's own transport or wrap klass admits the method and
/// the key under the library policy, as a standalone chain does.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn encrypt_or_decrypt_to_buffer(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
) -> *mut XmlSecBuffer {
    let here = here!("xmlSecEncCtxEncryptOrDecryptToBuffer");
    if !ctx.result.is_null() {
        errors::assertion(here, c"encCtx->result == NULL");
        return std::ptr::null_mut();
    }
    if node.is_null() {
        errors::assertion(here, c"node != NULL");
        return std::ptr::null_mut();
    }
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: a live node, the context's own members and the trimmed copy
    // freed here.
    unsafe {
        if add_ids(node, here) < 0 {
            return std::ptr::null_mut();
        }
        if read_enc_data(ctx, node, false) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeRead");
            return std::ptr::null_mut();
        }
        if ctx.cipher_value_node.is_null() {
            // The chain reads a CipherReference itself, after its
            // pre-execute callback, as libxmlsec1 does.
            if xmlSecTransformCtxExecute(transforms, xsNodeGetDoc(node)) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxExecute");
                return std::ptr::null_mut();
            }
        } else {
            let data = xmlSecGetNodeContentAndTrim(ctx.cipher_value_node);
            if data.is_null() {
                errors::internal(
                    here,
                    xml_sec_libxml2::ffi::tree::xsNodeName(ctx.cipher_value_node).cast(),
                    c"xmlSecGetNodeContentAndTrim",
                );
                return std::ptr::null_mut();
            }
            let size = std::ffi::CStr::from_ptr(data.cast()).count_bytes();
            let executed = xmlSecTransformCtxBinaryExecute(transforms, data, size);
            super::super::free(data.cast());
            if executed < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxBinaryExecute");
                return std::ptr::null_mut();
            }
        }
        ctx.result = ctx.transform_ctx.result;
        if ctx.result.is_null() {
            errors::assertion(here, c"encCtx->result != NULL");
        } else if ctx.operation == OPERATION_DECRYPT {
            // A decrypted key is wiped when its buffer goes, as libxmlsec1
            // marks a decryption's result.
            super::super::buffer::xmlSecBufferMakeSecure(ctx.result);
        }
        ctx.result
    }
}

/// libxmlsec1's `xmlSecEncCtxEncryptedKeyXmlWrite` past its preconditions:
/// the `EncryptedKey` template `node` read for an encryption, the key's
/// binary value encrypted through its chain and written into it.
///
/// # Safety
/// `node` is a live node; `key` a valid key; `key_info` the writing
/// `KeyInfo` context.
pub(super) unsafe fn encrypted_key_write(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
    key: *mut super::super::keys::XmlSecKey,
    key_info: *mut super::super::keyinfo::XmlSecKeyInfoCtx,
) -> c_int {
    let here = here!("xmlSecEncCtxEncryptedKeyXmlWrite");
    // SAFETY: by the caller's contract.
    unsafe {
        ctx.operation = super::encrypted_key::map_operation((*key_info).operation);
        if ctx.operation == 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"invalid operation",
                &format!("operation={}", (*key_info).operation),
            );
            return -1;
        }
        if add_ids(node, here) < 0 {
            return -1;
        }
        if read_enc_data(ctx, node, true) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxEncDataNodeRead");
            return -1;
        }
        if !super::encrypted_key::kem_data_to_context(ctx, key, here) {
            errors::internal(
                here,
                std::ptr::null(),
                c"xmlSecEncCtxEncryptedKeyAppendKemDataIfPresentToTransformCtx",
            );
            return -1;
        }
        let Some(value) = super::encrypted_key::key_binary(key, key_info) else {
            errors::internal(
                here,
                std::ptr::null(),
                c"xmlSecEncCtxEncryptedKeyWriteKeyToBinary",
            );
            return -1;
        };
        let written = encrypt_bytes(ctx, &value, here);
        ctx.result = std::ptr::null_mut();
        written
    }
}

/// libxmlsec1's `xmlSecEncCtxEncDataNodeRead`: the attributes, the method,
/// the cipher data and the key of the `EncryptedData` or `EncryptedKey`
/// element `node`, with a Base64 encoder after the method when an
/// encryption writes a `CipherValue` and `add_base64` asks.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_enc_data(ctx: &mut XmlSecEncCtx, node: *mut XmlNode, add_base64: bool) -> c_int {
    let here = here!("xmlSecEncCtxEncDataNodeRead");
    let enc_ns = name!(xmlSecEncNs);
    for (holds, expression) in [
        (
            ctx.operation == OPERATION_ENCRYPT || ctx.operation == OPERATION_DECRYPT,
            c"(encCtx->operation == xmlSecTransformOperationEncrypt) || (encCtx->operation == xmlSecTransformOperationDecrypt)",
        ),
        // A context is reset before a new operation.
        (ctx.enc_method.is_null(), c"encCtx->encMethod == NULL"),
        (ctx.enc_data_node.is_null(), c"encCtx->encDataNode == NULL"),
        (ctx.id.is_null(), c"encCtx->id == NULL"),
        (ctx.type_.is_null(), c"encCtx->type == NULL"),
        (ctx.enc_method_node.is_null(), c"encCtx->encMethodNode == NULL"),
        (ctx.key_info_node.is_null(), c"encCtx->keyInfoNode == NULL"),
    ] {
        if !holds {
            errors::assertion(here, expression);
            return -1;
        }
    }
    ctx.enc_data_node = node;
    // SAFETY: live nodes of the caller's tree and the context's own members.
    unsafe {
        let (expected, label) = match ctx.mode {
            MODE_ENCRYPTED_KEY => (name!(xmlSecNodeEncryptedKey), "EncryptedKey"),
            _ => (name!(xmlSecNodeEncryptedData), "EncryptedData"),
        };
        // An unknown mode must not skip the element name check.
        if ctx.mode != MODE_ENCRYPTED_DATA && ctx.mode != MODE_ENCRYPTED_KEY {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_DATA,
                &format!("invalid encryption context mode={}", ctx.mode),
            );
            return -1;
        }
        if !is(node, expected, enc_ns) {
            errors::invalid_node(here, node, label, std::ptr::null());
            return -1;
        }
        ctx.id = attribute(node, "Id");
        ctx.type_ = attribute(node, "Type");
        ctx.mime_type = attribute(node, "MimeType");
        ctx.encoding = attribute(node, "Encoding");
        if ctx.mode == MODE_ENCRYPTED_KEY {
            ctx.recipient = attribute(node, "Recipient");
        }
        let mut cur = first_element(node);
        if is(cur, name!(xmlSecNodeEncryptionMethod), enc_ns) {
            ctx.enc_method_node = cur;
            cur = next_element(cur);
        }
        if is(cur, name!(xmlSecNodeKeyInfo), name!(xmlSecDSigNs)) {
            ctx.key_info_node = cur;
            cur = next_element(cur);
        }
        if !is(cur, name!(xmlSecNodeCipherData), enc_ns) {
            errors::invalid_node(here, cur, "CipherData", std::ptr::null());
            return -1;
        }
        if read_cipher_data(ctx, cur) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecEncCtxCipherDataNodeRead");
            return -1;
        }
        cur = next_element(cur);
        if is(cur, name!(xmlSecNodeEncryptionProperties), enc_ns) {
            cur = next_element(cur);
        }
        if ctx.mode == MODE_ENCRYPTED_KEY {
            if is(cur, name!(xmlSecNodeReferenceList), enc_ns) {
                cur = next_element(cur);
            }
            if is(cur, name!(xmlSecNodeCarriedKeyName), enc_ns) {
                let Some(pinned) = run_policy(&raw mut ctx.transform_ctx, here) else {
                    return -1;
                };
                let side = operation_side(ctx.operation).unwrap_or(Side::Decrypt);
                ctx.carried_key_name = key_name_content(cur, pinned.of(side).key_names());
                if ctx.carried_key_name.is_null() {
                    errors::internal(here, std::ptr::null(), c"xmlSecGetNodeContentAndTrim");
                    return -1;
                }
                cur = next_element(cur);
            }
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return -1;
        }
        read_method_and_key(ctx, add_base64)
    }
}

/// Reads the context's key through its read `KeyInfo` context unless the
/// caller set one: under the revision the operation runs under, the one its
/// chain and its core decryption use, counting on from what the operation
/// spent; `false` after a report at `here`.
///
/// # Safety
/// The context's element nodes were read and its method set.
unsafe fn read_key(ctx: &mut XmlSecEncCtx, here: errors::Here) -> bool {
    // SAFETY: the context's nodes and its own members.
    unsafe {
        let transforms = &raw mut ctx.transform_ctx;
        let read = &raw mut ctx.key_info_read_ctx;
        // Only the read below names the DerivedKey or AgreementMethod the
        // key came from.
        super::key_source::forget(read);
        if !ctx.enc_key.is_null() {
            return true;
        }
        let Some(pinned) = run_policy(transforms, here) else {
            return false;
        };
        let side = operation_side(ctx.operation).unwrap_or(Side::Decrypt);
        let _read_pin = SlotPin::hold_pinned(
            &raw mut (*read).reserved0,
            pinned.clone(),
            run_spent(transforms),
            run_budget(transforms)
                .key_candidates
                .within(pinned.of(side).resources().max_key_candidates),
        );
        let mngr = (*read).keys_mngr;
        if let Some(get_key) = mngr.as_ref().and_then(|mngr| mngr.get_key) {
            ctx.enc_key = get_key(ctx.key_info_node, read);
        }
        charge_key_info(
            transforms,
            (*read).reserved0,
            pinned.of(side).resources(),
            here,
        )
    }
}

/// Whether the key read for a decryption may open the context's element, an
/// `EncryptedData` or a wrapped `EncryptedKey`, by the `ReferenceList` of the
/// key source that yielded it.
///
/// # Safety
/// The context's element nodes were read and its key set.
unsafe fn key_opens_element(ctx: &mut XmlSecEncCtx, here: errors::Here) -> bool {
    if ctx.operation != OPERATION_DECRYPT {
        return true;
    }
    // SAFETY: the context's nodes and its own members.
    unsafe {
        run_policy(&raw mut ctx.transform_ctx, here).is_some_and(|pinned| {
            super::key_source::admits(
                &raw const ctx.key_info_read_ctx,
                ctx.enc_key,
                ctx.enc_data_node,
                &pinned.decryption,
            )
        })
    }
}

/// The method and key half of libxmlsec1's `xmlSecEncCtxEncDataNodeRead`:
/// the method from `EncryptionMethod` or the context's default, the key it
/// requires through the read `KeyInfo` context, and the Base64 encoder of
/// an encryption that writes a `CipherValue`.
///
/// # Safety
/// The context's element nodes were read.
unsafe fn read_method_and_key(ctx: &mut XmlSecEncCtx, add_base64: bool) -> c_int {
    let here = here!("xmlSecEncCtxEncDataNodeRead");
    // SAFETY: the context's nodes and its own members.
    unsafe {
        let transforms = &raw mut ctx.transform_ctx;
        if !ctx.enc_method_node.is_null() {
            // The operation is known before the method is read, so a klass
            // reads its parameters under that operation's policy.
            ctx.enc_method = ctx_node_read_for(
                transforms,
                ctx.enc_method_node,
                USAGE_ENCRYPTION_METHOD,
                ctx.operation,
            );
            if ctx.enc_method.is_null() {
                errors::internal(
                    here,
                    c"EncryptionMethod".as_ptr(),
                    c"xmlSecTransformCtxNodeRead",
                );
                return -1;
            }
        } else if !ctx.def_enc_method_id.is_null() {
            // A method that writes parameters (a ChaCha nonce) writes them
            // into the EncryptionMethod; without one the decryptor could not
            // recover them, so the encryption is refused before it runs.
            if ctx.operation == OPERATION_ENCRYPT && (*ctx.def_enc_method_id).write_node.is_some() {
                let method = c_text((*ctx.def_enc_method_id).name).unwrap_or("NULL");
                errors::invalid_data(
                    here,
                    std::ptr::null(),
                    &format!(
                        "the method {method} writes parameters into an EncryptionMethod the template does not have"
                    ),
                );
                return -1;
            }
            ctx.enc_method = xmlSecTransformCtxCreateAndAppend(transforms, ctx.def_enc_method_id);
            if ctx.enc_method.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCreateAndAppend");
                return -1;
            }
        } else {
            errors::invalid_data(here, std::ptr::null(), "encryption method not specified");
            return -1;
        }
        (*ctx.enc_method).operation = ctx.operation;
        ctx.key_info_read_ctx.operation = ctx.operation;
        ctx.key_info_write_ctx.operation = ctx.operation;
        let method_name = (*(*ctx.enc_method).id).name.cast();
        if ctx.mode == MODE_ENCRYPTED_KEY {
            if !admit_key_method(ctx, here) {
                return -1;
            }
            // The method's cipher is admitted again where it runs, under the
            // same key-wrap permission.
            run_budget(transforms).wraps_key = true;
        }
        if xmlSecTransformSetKeyReq(ctx.enc_method, &raw mut ctx.key_info_read_ctx.key_req) < 0 {
            errors::internal(here, method_name, c"xmlSecTransformSetKeyReq");
            return -1;
        }
        // A read for a KeyInfo, encrypting or decrypting, expects the key
        // width that KeyInfo requires (0 leaves the output alone); a key
        // transport (ML-KEM) cuts its secret to it.
        let parent = ctx
            .transform_ctx
            .parent_key_info_ctx
            .cast::<super::super::keyinfo::XmlSecKeyInfoCtx>();
        if !parent.is_null() {
            // Rounded up, as libxmlsec1's XMLSEC_BITS_TO_BYTES does.
            (*ctx.enc_method).expected_output_size = (*parent).key_req.key_bits_size.div_ceil(8);
        }
        let read = &raw mut ctx.key_info_read_ctx;
        if !read_key(ctx, here) {
            return -1;
        }
        // `xmlSecKeyMatch` is tri-state: only 1 is a match, an error is not.
        if ctx.enc_key.is_null()
            || xmlSecKeyMatch(ctx.enc_key, std::ptr::null(), &raw mut (*read).key_req) != 1
            || !key_opens_element(ctx, here)
        {
            let method = c_text((*(*ctx.enc_method).id).name).unwrap_or("NULL");
            errors::other(
                here,
                errors::R_KEY_NOT_FOUND,
                std::ptr::null(),
                Some(&format!("encMethod={method}")),
            );
            if ctx.failure_reason == FAILURE_UNKNOWN {
                ctx.failure_reason = FAILURE_KEY_NOT_FOUND;
            }
            return -1;
        }
        // Every encryption entry (template, buffer, URI) reads its key here,
        // so the KEM content rule is enforced once for all of them.
        if ctx.operation == OPERATION_ENCRYPT && !admit_kem_content(ctx, here) {
            return -1;
        }
        if xmlSecTransformSetKey(ctx.enc_method, ctx.enc_key.cast()) < 0 {
            errors::internal(here, method_name, c"xmlSecTransformSetKey");
            return -1;
        }
        if add_base64 && ctx.operation == OPERATION_ENCRYPT && !ctx.cipher_value_node.is_null() {
            let encode =
                xmlSecTransformCtxCreateAndAppend(transforms, xmlSecTransformBase64GetKlass());
            if encode.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCreateAndAppend");
                return -1;
            }
            (*encode).operation = super::super::transforms::OPERATION_ENCODE;
            ctx.result_base64_encoded = 1;
        }
    }
    0
}

/// Whether the operation's policy admits the method of the context's
/// `EncryptedKey` as what it is there, a key transport or a key wrap (XML
/// Encryption 1.1 sections 5.4 and 5.6), as the core admits an
/// `EncryptedKey`'s method: a block cipher wraps a key only as far as the
/// key-wrap permissions allow, whatever content it may decrypt. Refused
/// after a report at `here`.
///
/// # Safety
/// The context's method was read.
unsafe fn admit_key_method(ctx: &mut XmlSecEncCtx, here: errors::Here) -> bool {
    use xml_sec::xmlenc::{KeyTransportAlgorithm, KeyWrapAlgorithm};
    // SAFETY: the method's klass and the context's own transform context.
    let (href, name, pinned) = unsafe {
        let klass = (*ctx.enc_method).id;
        let Some(pinned) = run_policy(&raw mut ctx.transform_ctx, here) else {
            return false;
        };
        (
            c_text((*klass).href).unwrap_or(""),
            (*klass).name.cast(),
            pinned,
        )
    };
    let encrypting = ctx.operation == OPERATION_ENCRYPT;
    let admitted = if let Ok(transport) = KeyTransportAlgorithm::from_uri(href) {
        if encrypting {
            pinned.encryption.check_key_transport_algorithm(transport)
        } else {
            pinned.decryption.check_key_transport_algorithm(transport)
        }
    } else if let Ok(wrap) = KeyWrapAlgorithm::from_uri(href) {
        if encrypting {
            pinned.encryption.check_key_wrap_algorithm(wrap)
        } else {
            pinned.decryption.check_key_wrap_algorithm(wrap)
        }
    } else if let Some(kem) = xml_sec::provider::KeyEncapsulationAlgorithm::from_uri(href) {
        // An ML-KEM EncryptedKey transports its key by encapsulation, which
        // the key establishment policy of the operation the key serves
        // admits: a signature's HMAC key is the verification's or signing's,
        // whatever direction the nested EncryptedKey runs in, as its
        // transport's allowance is.
        let direction = if encrypting {
            Side::Encrypt
        } else {
            Side::Decrypt
        };
        // SAFETY: the context's own transform context.
        let side = unsafe { run_budget(&raw mut ctx.transform_ctx) }
            .serves
            .unwrap_or(direction);
        pinned.of(side).key_establishment().check_encapsulation(kem)
    } else {
        errors::invalid_data(
            here,
            name,
            "an EncryptedKey's method is neither a key transport nor a key wrap",
        );
        return false;
    };
    if let Err(violation) = admitted {
        errors::report(
            here,
            name,
            std::ptr::null(),
            errors::R_TRANSFORM_DISABLED,
            &violation.to_string(),
        );
        return false;
    }
    // An RSAES-PKCS1-v1_5 recovery serves every use libxmlsec1 makes of it:
    // a rejected padding yields a substitute derived from the private key and
    // the ciphertext, and no operation, decryption included, consults the
    // padding, so a signature, an encryption, an unwrapped key or a decryption
    // made with the key behaves the same on every replay whether the padding
    // was accepted or not (draft-irtf-cfrg-rsa-guidance-10 section 7.3).
    // Consulting it after decryption's content work would tell the two apart
    // for content encrypted under the same key.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-bleichenbacher-attack
    true
}

/// libxmlsec1's `xmlSecEncCtxCipherDataNodeRead`: a `CipherValue`, decoded
/// from Base64 when decrypting, or a `CipherReference` read when decrypting.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_cipher_data(ctx: &mut XmlSecEncCtx, node: *mut XmlNode) -> c_int {
    let here = here!("xmlSecEncCtxCipherDataNodeRead");
    let enc_ns = name!(xmlSecEncNs);
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: live nodes and the context's own transform context.
    unsafe {
        let mut cur = first_element(node);
        if is(cur, name!(xmlSecNodeCipherValue), enc_ns) {
            if ctx.operation == OPERATION_DECRYPT
                && xmlSecTransformCtxCreateAndPrepend(transforms, xmlSecTransformBase64GetKlass())
                    .is_null()
            {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCreateAndPrepend",
                );
                return -1;
            }
            ctx.cipher_value_node = cur;
            cur = next_element(cur);
        } else if is(cur, name!(xmlSecNodeCipherReference), enc_ns) {
            if ctx.operation == OPERATION_DECRYPT && read_cipher_reference(ctx, cur) < 0 {
                errors::internal(
                    here,
                    c"CipherReference".as_ptr(),
                    c"xmlSecEncCtxCipherReferenceNodeRead",
                );
                return -1;
            }
            cur = next_element(cur);
        } else if cur.is_null() {
            errors::invalid_data(
                here,
                std::ptr::null(),
                "CipherData node must contain either a CipherValue or a CipherReference node",
            );
            return -1;
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return -1;
        }
    }
    0
}

/// libxmlsec1's `xmlSecEncCtxCipherReferenceNodeRead`: the start URI and
/// the transforms of a `CipherReference`.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_cipher_reference(ctx: &mut XmlSecEncCtx, node: *mut XmlNode) -> c_int {
    // SAFETY: by the caller's contract; the context's own transform context.
    unsafe { read_cipher_reference_into(&raw mut ctx.transform_ctx, node) }
}

/// [`read_cipher_reference`] into the chain context `transforms`.
///
/// # Safety
/// `node` is a live node; `transforms` an initialized context.
unsafe fn read_cipher_reference_into(
    transforms: *mut super::super::transforms::ctx::XmlSecTransformCtx,
    node: *mut XmlNode,
) -> c_int {
    let here = here!("xmlSecEncCtxCipherReferenceNodeRead");
    let uri = attribute(node, "URI");
    // SAFETY: live nodes, the context's own transform context and the
    // copy freed here.
    unsafe {
        // Only decryption reads a CipherReference: its transforms are read
        // under decryption's limits, not under verification's, which a chain
        // naming no operation yet would serve.
        serve_side(transforms, Side::Decrypt);
        let set = xmlSecTransformCtxSetUri(transforms, uri, node);
        let text = c_text(uri).unwrap_or("NULL").to_owned();
        super::super::free(uri.cast());
        if set < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformCtxSetUri",
                &format!("uri={text}"),
            );
            return -1;
        }
        let mut cur = first_element(node);
        if is(cur, name!(xmlSecNodeTransforms), name!(xmlSecEncNs)) {
            if xmlSecTransformCtxNodesListRead(transforms, cur, USAGE_DSIG_TRANSFORM) < 0 {
                errors::internal(
                    here,
                    c"Transforms".as_ptr(),
                    c"xmlSecTransformCtxNodesListRead",
                );
                return -1;
            }
            cur = next_element(cur);
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return -1;
        }
    }
    0
}

/// The key a decryption hands the core.
struct ContentKey {
    /// The algorithm the core runs it under.
    algorithm: DataEncryptionAlgorithm,
    /// The octets, the object the method holds.
    octets: Arc<Zeroizing<Vec<u8>>>,
    /// The `KeyInfo` child that yielded this very key, if one did.
    source: Option<Descriptor>,
}

/// The content key the context's method holds, the very object it was given:
/// libxmlsec1 decrypts with the method's key, whatever a callback did to the
/// context's since. A klass of the caller's own keeps its key where only it
/// can read it, so the context's key stands for that one. The key and its
/// source are taken together, once the callbacks ran.
///
/// # Safety
/// The context's method and key are set.
unsafe fn content_key(ctx: &mut XmlSecEncCtx) -> Option<ContentKey> {
    use super::super::transforms::ciphers::{HeldKey, held_key};
    // SAFETY: the method, its klass and the key's value outlive the call.
    unsafe {
        let source = super::key_source::take(&raw mut ctx.key_info_read_ctx);
        let href = c_text((*(*ctx.enc_method).id).href)?;
        let algorithm = DataEncryptionAlgorithm::from_uri(href).ok()?;
        let of_context;
        let held = if let Some(held) = held_key(ctx.enc_method) {
            held
        } else {
            let key = super::key_source::octets(ctx.enc_key)?;
            of_context = HeldKey::of(key, algorithm.key_len())?;
            &of_context
        };
        Some(ContentKey {
            algorithm,
            octets: Arc::clone(&held.cipher),
            source: source
                .filter(|source| source.yielded_held(held))
                .map(|source| source.descriptor)
                // The core declares no key establishment for a transported
                // key: it takes one directly, admitted when it was read.
                .filter(|descriptor| !matches!(descriptor, Descriptor::Transported(_))),
        })
    }
}

/// The octets of the external resource an `EncryptedData`'s
/// `CipherReference` names, read through the caller's input callbacks under
/// the decryption policy of the revision `pinned`; empty for a cipher value,
/// a same-document reference or a resource the caller `supplied`, whose key
/// is resolved in `document`, the snapshot of `node`'s tree. `None` after a
/// report. `transferred` receives the octets the callbacks transferred and
/// the limit that refused the read, whether it succeeded or not.
///
/// # Safety
/// `node` is the read, live `EncryptedData` element of the context.
unsafe fn cipher_reference_resources(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
    pinned: &Pinned,
    (document, supplied): (
        &xml_sec::document::XmlDocument,
        Option<&super::super::resources::Supplied>,
    ),
    transferred: &mut (usize, Option<super::super::transforms::ctx::Limit>),
) -> Option<ReadResources> {
    let mut resources = ReadResources::default();
    // SAFETY: live nodes and the context's own transform context.
    unsafe {
        let mut cur = first_element(node);
        while !cur.is_null() && !is(cur, name!(xmlSecNodeCipherData), name!(xmlSecEncNs)) {
            cur = next_element(cur);
        }
        let reference = if cur.is_null() {
            cur
        } else {
            first_element(cur)
        };
        if !is(
            reference,
            name!(xmlSecNodeCipherReference),
            name!(xmlSecEncNs),
        ) {
            return Some(resources);
        }
        let Some(uri) = nodes::property(reference, "URI") else {
            return Some(resources);
        };
        if uri.is_empty() || uri.starts_with('#') {
            return Some(resources);
        }
        let Some(origin) = nodes::tree_node(reference).map(|(_, tree)| ExternalNode::from(tree))
        else {
            errors::internal(
                here!("xmlSecTransformCtxUriExecute"),
                std::ptr::null(),
                c"node identity",
            );
            return None;
        };
        // Bytes the caller supplied stand in for the input callbacks.
        if let Some(supplied) = supplied {
            let key = match resource_keys(
                document,
                std::iter::once((origin, uri.as_str())),
                &pinned.decryption.resources,
            ) {
                Ok(mut keys) => keys.pop(),
                Err(error) => {
                    errors::invalid_data(
                        here!("xmlSecTransformCtxUriExecute"),
                        std::ptr::null(),
                        &error,
                    );
                    return None;
                }
            };
            // Its URI type passed the context's enabled types when the
            // element was read (`read_cipher_reference`), so supplied bytes
            // are held to the gate a read through the callbacks is.
            if key.is_some_and(|key| supplied.contains_key(&key)) {
                return Some(resources);
            }
        }
        // Counted on from what the key's read spent: one allowance.
        let mut scope = ResourceScope::new(
            pinned,
            Side::Decrypt,
            external_spent(&raw mut ctx.transform_ctx),
        );
        let start = scope.spent.external_resources;
        let bytes = read_resource(
            &raw mut ctx.transform_ctx,
            uri.as_bytes(),
            reference,
            xsNodeGetDoc(node),
            &mut scope,
        );
        // The read only adds to the count it started from; a chunk that
        // crossed a limit was transferred all the same and is charged with
        // the refusal, as a Reference's read charges it. A successful read
        // rejected nothing.
        *transferred = (
            scope.spent.external_resources - start + scope.rejected,
            scope.refused_by,
        );
        resources.push(origin, uri, bytes?);
    }
    Some(resources)
}

/// Runs `context`'s counted decryption of `target` in `document` and settles
/// what it spent into the operation whose chain is `transforms`, the
/// `prefetched` reads of `transferred` octets it never dereferenced included.
/// It continues the reservation of the operation's supplied resources, if
/// the operation holds one, and the resources of `keys` it read leave it.
///
/// # Safety
/// `transforms` is an initialized context whose operation holds the reading
/// of the supplied resources while the decryption runs.
unsafe fn decrypt_settled<'k>(
    transforms: *mut super::super::transforms::ctx::XmlSecTransformCtx,
    context: DecryptContext<'_>,
    (document, target): (&xml_sec::XmlDocument, xml_sec::NodeIdentity),
    (prefetched, transferred): (&[String], usize),
    keys: impl IntoIterator<Item = &'k str>,
) -> Result<xml_sec::policy::Audited<DecryptedContent>, xml_sec::xmlenc::XmlEncError> {
    // SAFETY: by the caller's contract.
    let earlier = unsafe { crate::ffi::transforms::ctx::earlier_supplied_reservation(transforms) };
    // The decryption's stylesheets count on from the XSLT work the
    // operation's key read spent, kind by kind; its report leaves that out.
    // SAFETY: by the caller's contract.
    let xslt = unsafe { crate::ffi::transforms::ctx::run_spent(transforms) }.xslt;
    let (decrypted, spent, unread) = counted_decryption(
        context,
        (document, target),
        (earlier, xslt),
        (prefetched, transferred),
        keys,
    );
    // SAFETY: by the caller's contract.
    unsafe { settle_decryption(transforms, &spent, unread) };
    decrypted
}

/// `context`'s counted decryption of `target` in `document`, continuing an
/// operation that holds the reservation `earlier`, if any, and spent `xslt`
/// already: what it gives, what it spent, and the octets of the
/// `prefetched` reads (`transferred` together) it never dereferenced. The
/// supplied resources of `keys` it read leave `earlier` as the operation's.
pub(super) fn counted_decryption<'c, 'k>(
    mut context: DecryptContext<'c>,
    (document, target): (&xml_sec::XmlDocument, xml_sec::NodeIdentity),
    (earlier, xslt): (
        Option<&'c xml_sec::xmldsig::SuppliedReservation>,
        xml_sec::xmldsig::XsltUsage,
    ),
    (prefetched, transferred): (&[String], usize),
    keys: impl IntoIterator<Item = &'k str>,
) -> (
    Result<xml_sec::policy::Audited<DecryptedContent>, xml_sec::xmlenc::XmlEncError>,
    xml_sec::xmldsig::ChainUsage,
    usize,
) {
    if let Some(earlier) = earlier {
        context = context.supplied_read_in(earlier);
    }
    // The core records this call's own reads apart, in a reservation of its
    // own: the operation's records reads of earlier parts too, a stylesheet's
    // read of the same URI among them.
    let mut spent = xml_sec::xmldsig::ChainUsage {
        xslt,
        supplied_reservation: xml_sec::xmldsig::SuppliedReservation::reserving(
            &std::collections::BTreeMap::new(),
        ),
        ..xml_sec::xmldsig::ChainUsage::default()
    };
    let decrypted = context.decrypt_in_document_counting(document, target, &mut spent);
    let read_here = &spent.supplied_reservation;
    // The core charges a prefetched read when it dereferences its
    // CipherReference; one it never reached is left to add, as the callbacks
    // transferred it all the same.
    let unread = if prefetched.iter().all(|key| read_here.was_read(key)) {
        0
    } else {
        transferred
    };
    if let Some(earlier) = earlier {
        for key in keys {
            if read_here.was_read(key) {
                earlier.release(key);
            }
        }
    }
    (decrypted, spent, unread)
}

/// Takes what the core's decryption `spent` into the operation whose chain
/// is `transforms`, whether it succeeded or not: its parse work (a
/// `CipherReference`'s transforms parsing a resource) and the external octets
/// its reads transferred (the `CipherReference` and its stylesheets' reads)
/// join the operation's, so a plaintext parse and a later read count on from
/// them, and a limit refusal it reported ends the operation's reads. The core
/// ran within what the operation left, so each sum stays within the policy's
/// maximum. `unread` are the octets the callbacks transferred for the
/// `CipherReference` before the core ran that its count leaves out, as it
/// failed before it dereferenced the reference; the transfers are disjoint.
///
/// # Safety
/// `transforms` is an initialized context.
#[expect(
    clippy::expect_used,
    reason = "the core ran within what the operation left, so the XSLT sums stay within its policy"
)]
unsafe fn settle_decryption(
    transforms: *mut super::super::transforms::ctx::XmlSecTransformCtx,
    spent: &xml_sec::xmldsig::ChainUsage,
    unread: usize,
) {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(transforms) };
    run.xml_parse += spent.xml_parse_work_bytes;
    // Each ran within what the operation left of its limit, so the sums stay
    // within the address space.
    run.external_resources += spent.external_resource_bytes + unread;
    run.xml_base += spent.xml_base_bytes;
    // Each count ran within what the operation left of its limit, so the
    // sums stay within the address space.
    run.xslt = run
        .xslt
        .checked_add(&spent.xslt)
        .expect("the core ran within what the operation left");
    run.reads_ended = spent.reads_ended;
    if let Some((resource, maximum)) = spent.reads_ended.limit() {
        run.refused_by = run
            .refused_by
            .or(Some(super::super::transforms::ctx::Limit {
                name: resource,
                max: maximum,
            }));
    }
}

/// The content key the context's key gives the core, offered once, for the
/// source of the element's `KeyInfo` it came from.
///
/// The `KeyInfo` read is this library's, as libxmlsec1's is its own: it
/// took the key from the first child that yields one, a `DerivedKey`
/// derived, an `AgreementMethod` agreed or an ML-KEM `EncryptedKey`
/// decapsulated by its klass under the library policy included (as an
/// `EncryptedKey` recovered by its nested context is). Such a key is offered
/// for its own element alone, so the core applies the policy's reading of
/// that `DerivedKey`'s `ReferenceList` to a derived key and repeats no
/// derivation, agreement or decapsulation; any other key, the caller's own
/// included, is offered only where the core takes a key directly, so it never
/// stands for a key establishment the `KeyInfo` declares. The `ReferenceList`
/// of the `EncryptedKey` a recovered key came from was applied where the key
/// was read (`key_opens_element`).
///
/// A later child whose `ReferenceList` names the data is not read once an
/// earlier one yielded a key: libxmlsec1 stops there too, and reading the
/// listed child first would refuse content encrypted under the first key,
/// which libxmlsec1 decrypts.
struct KeyInfoKey {
    key: SymmetricKeyDecryptor,
    source: Option<Descriptor>,
    offered: std::cell::Cell<bool>,
}

impl KeyInfoKey {
    fn new(key: SymmetricKeyDecryptor, source: Option<Descriptor>) -> Self {
        Self {
            key,
            source,
            offered: std::cell::Cell::new(false),
        }
    }

    /// The key as the one candidate of the operation; later asks find none.
    fn offer(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        policy: &xml_sec::policy::DecryptionPolicy,
        budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, xml_sec::xmlenc::XmlEncError> {
        if self.offered.replace(true) {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.key
            .resolve_content_keys_with_policy(provider, algorithm, None, policy, budget)
    }
}

impl xml_sec::xmlenc::DecryptionKeyResolver for KeyInfoKey {
    fn consults_encrypted_keys(&self) -> bool {
        false
    }

    fn resolve_content_keys_with_policy(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&xml_sec::xmlenc::EncryptedKey>,
        policy: &xml_sec::policy::DecryptionPolicy,
        budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, xml_sec::xmlenc::XmlEncError> {
        if encrypted_key.is_some() || self.source.is_some() {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.offer(provider, algorithm, policy, budget)
    }

    fn resolve_derived_content_keys_with_policy(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        descriptor: &xml_sec::xmlenc::DerivedKey,
        policy: &xml_sec::policy::DecryptionPolicy,
        budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, xml_sec::xmlenc::XmlEncError> {
        // An element equal to the one derived from, ReferenceList included,
        // derives the same key for the same data.
        if !matches!(&self.source, Some(Descriptor::Derived(derived)) if derived == descriptor) {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.offer(provider, algorithm, policy, budget)
    }

    fn resolve_agreement_content_keys_with_policy(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        descriptor: &xml_sec::xmlenc::AgreementMethod,
        policy: &xml_sec::policy::DecryptionPolicy,
        budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, xml_sec::xmlenc::XmlEncError> {
        // An element equal to the one agreed by, both roles included, names
        // the same parties and derivation.
        if !matches!(&self.source, Some(Descriptor::Agreement(agreed)) if agreed == descriptor) {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.offer(provider, algorithm, policy, budget)
    }

    fn resolve_encapsulation_content_keys_with_policy(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        descriptor: &xml_sec::key_establishment::EncapsulationMechanism,
        policy: &xml_sec::policy::DecryptionPolicy,
        budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, xml_sec::xmlenc::XmlEncError> {
        // An ML-KEM EncryptedKey of the same ciphertext decapsulates to the
        // same secret; the core admitted the parameter set and the content
        // cipher before asking.
        if !self
            .source
            .as_ref()
            .is_some_and(|source| source.is_encapsulation(descriptor))
        {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.offer(provider, algorithm, policy, budget)
    }

    fn resolve_key(
        &self,
        provider: &dyn xml_sec::provider::CryptoProvider,
        algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&xml_sec::xmlenc::EncryptedKey>,
    ) -> Result<Vec<u8>, xml_sec::xmlenc::XmlEncError> {
        if self.source.is_some() {
            return Err(xml_sec::xmlenc::XmlEncError::KeyNotFound);
        }
        self.key.resolve_key(provider, algorithm, None)
    }
}

/// Reports the core's decryption `error`: libxmlsec1 checks the padding
/// itself and reports it as invalid data; the crypto library reports the rest.
fn report_decryption_failure(here: errors::Here, error: &xml_sec::xmlenc::XmlEncError) {
    let reason = if matches!(error, xml_sec::xmlenc::XmlEncError::InvalidPadding) {
        errors::R_INVALID_DATA
    } else {
        errors::R_CRYPTO_FAILED
    };
    errors::report(
        here,
        std::ptr::null(),
        std::ptr::null(),
        reason,
        &error.to_string(),
    );
}

/// The resolver of a listing, which resolves no key: the context's `KeyInfo`
/// context finds the key itself, reading the `EncryptedKey`s of the element
/// when the caller set none, so the listing names theirs exactly then.
struct ContentKeyOffered {
    /// The `KeyInfo` context reads the `EncryptedKey`s of the element, as it
    /// does unless the caller set the context's key.
    consults: bool,
}

impl DecryptionKeyResolver for ContentKeyOffered {
    fn consults_encrypted_keys(&self) -> bool {
        self.consults
    }

    fn resolve_key(
        &self,
        _provider: &dyn xml_sec::provider::CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&xml_sec::xmlenc::EncryptedKey>,
    ) -> Result<Vec<u8>, xml_sec::xmlenc::XmlEncError> {
        Err(xml_sec::xmlenc::XmlEncError::KeyNotFound)
    }
}

/// The external resources decrypting the `EncryptedData` element `node`
/// with `ctx` reads and the context has no bytes for, listed by the core
/// under the current decryption policy: its `CipherReference`, read as
/// decryption reads it (the context's enabled URI types, its registered
/// klasses), and the `CipherReference`s of the `EncryptedKey`s its `KeyInfo`
/// context reads when the caller set no key; `None` after a report.
///
/// # Safety
/// `node` is a live node.
pub(crate) unsafe fn decryption_resources(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
) -> Option<Vec<super::super::resources::Listed>> {
    let here = here!("xsEncCtxListResources");
    let pinned = Pinned::current(here)?;
    // SAFETY: a live node.
    let reference = unsafe { cipher_reference_of(node) };
    // SAFETY: creates a context the listing owns.
    let chain = unsafe { super::super::transforms::ctx::xmlSecTransformCtxCreate() };
    if chain.is_null() {
        errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCreate");
        return None;
    }
    // The reference is read into a chain of its own as decryption reads it
    // into the context's: under the context's preferences, so its URI type
    // and its transforms (the fragment's implied XPointer included) meet the
    // enabled types and klasses, and its klasses are the registered ones.
    // SAFETY: a fresh chain context and live nodes.
    let listed = unsafe {
        if super::super::transforms::ctx::xmlSecTransformCtxCopyUserPref(
            chain,
            &raw mut ctx.transform_ctx,
        ) < 0
        {
            errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCopyUserPref");
            super::super::transforms::ctx::xmlSecTransformCtxDestroy(chain);
            return None;
        }
        super::super::transforms::ctx::pin_run(chain, &pinned);
        if reference.is_null() || read_cipher_reference_into(chain, reference) == 0 {
            list_decryption(ctx, node, &pinned, chain)
        } else {
            None
        }
    };
    // SAFETY: the chain created above, read by nothing after the listing.
    unsafe { super::super::transforms::ctx::xmlSecTransformCtxDestroy(chain) };
    listed
}

/// The `CipherReference` of the `EncryptedData` element `node`, or null.
///
/// # Safety
/// `node` is a live node.
unsafe fn cipher_reference_of(node: *mut XmlNode) -> *mut XmlNode {
    // SAFETY: by the caller's contract.
    unsafe {
        let mut cur = first_element(node);
        while !cur.is_null() && !is(cur, name!(xmlSecNodeCipherData), name!(xmlSecEncNs)) {
            cur = next_element(cur);
        }
        let reference = if cur.is_null() {
            cur
        } else {
            first_element(cur)
        };
        if is(
            reference,
            name!(xmlSecNodeCipherReference),
            name!(xmlSecEncNs),
        ) {
            reference
        } else {
            std::ptr::null_mut()
        }
    }
}

/// The flags and `max_depth` of `ctx`'s transform context, which its
/// `CipherReference` transforms read.
fn transform_context(ctx: &XmlSecEncCtx) -> (std::ffi::c_uint, std::ffi::c_uint) {
    (ctx.transform_ctx.flags, ctx.transform_ctx.max_depth)
}

/// Selects the historical Relationship output in `policy` when `flags`, the
/// encryption context's transform flags, carry
/// `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY`, which libxmlsec1's
/// `CipherReference` transforms read from that context, and narrows its
/// relationship depth to that context's `max_depth`. `false` after a report
/// at `here`, when the policy does not list the selection.
fn select_relationship_edition(
    policy: &mut std::sync::Arc<xml_sec::policy::DecryptionPolicy>,
    (flags, max_depth): (std::ffi::c_uint, std::ffi::c_uint),
    here: errors::Here,
) -> bool {
    if let Some(depth) = super::super::transforms::relationship::narrowed_depth(
        max_depth,
        policy.resources.max_relationship_depth,
    ) {
        std::sync::Arc::make_mut(policy)
            .resources
            .max_relationship_depth = depth;
    }
    if flags & super::super::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY == 0 {
        return true;
    }
    match std::sync::Arc::make_mut(policy)
        .select_opc_relationship_edition(xml_sec::policy::OpcRelationshipEdition::XmlSecHistorical)
    {
        Ok(()) => true,
        Err(violation) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_TRANSFORM_DISABLED,
                &violation.to_string(),
            );
            false
        }
    }
}

/// The core's listing of the `EncryptedData` element `node`, whose
/// `CipherReference` `chain` read.
///
/// # Safety
/// `node` is a live node; `chain` a chain context read from its tree.
unsafe fn list_decryption(
    ctx: &mut XmlSecEncCtx,
    node: *mut XmlNode,
    pinned: &Pinned,
    chain: *mut super::super::transforms::ctx::XmlSecTransformCtx,
) -> Option<Vec<super::super::resources::Listed>> {
    let here = here!("xsEncCtxListResources");
    let mut policy = std::sync::Arc::clone(&pinned.decryption);
    if !select_relationship_edition(&mut policy, transform_context(ctx), here) {
        return None;
    }
    let (Some((slot, tree_node)), true) = (
        nodes::tree_node(node),
        // SAFETY: a live node.
        unsafe { is(node, name!(xmlSecNodeEncryptedData), name!(xmlSecEncNs)) },
    ) else {
        // SAFETY: a live node.
        unsafe { errors::invalid_node(here, node, "EncryptedData", std::ptr::null()) };
        return None;
    };
    let external = ExternalNode::from(tree_node);
    let (document, _) = match xml_sec_libxml2::document::snapshot(node, &*policy) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xsEncCtxListResources",
                &error.to_string(),
            );
            return None;
        }
    };
    let Some(target) = document.with_view(|view| {
        let found = view.node_of_external(external)?;
        view.identity_of(found).ok()
    }) else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return None;
    };
    let empty = super::super::resources::Supplied::new();
    // SAFETY: the context's own supplied slot.
    let reading = unsafe { super::super::resources::supplied(ctx.reserved1) };
    let supplied = reading
        .as_ref()
        .map_or(&empty, super::super::resources::Reading::map);
    let resolver = ContentKeyOffered {
        consults: ctx.enc_key.is_null(),
    };
    // The snapshot leaves the tree readable for the klasses' objects.
    // SAFETY: the chain read from this tree.
    let callers = unsafe { KlassTransforms::reading(std::iter::once(chain)) };
    // A supplied key document is read as decryption reads it, its
    // transforms' stylesheets through the same source, so the listing does
    // not fail where the decryption would find a module.
    // SAFETY: used by this listing alone, which holds `reading`.
    let stylesheets =
        unsafe { crate::ffi::transforms::xslt::resources::source_reading(reading.as_ref()) };
    let mut context = DecryptContext::new(&resolver)
        .shared_policy(policy)
        .external_resources(supplied)
        .stylesheet_resources(&stylesheets);
    if !callers.is_empty() {
        context = context.caller_transforms(&callers);
    }
    // An EncryptedData without EncryptionMethod is decrypted with the
    // context's default method, as `read_method_and_key` reads it.
    // SAFETY: a live node.
    let named = unsafe {
        is(
            first_element(node),
            name!(xmlSecNodeEncryptionMethod),
            name!(xmlSecEncNs),
        )
    };
    // SAFETY: null or the context's default klass, whose href is null or
    // NUL-terminated.
    let default_href = unsafe {
        ctx.def_enc_method_id
            .as_ref()
            .and_then(|klass| c_text(klass.href))
    };
    if !named
        && let Some(href) = default_href
        && let Ok(algorithm) = DataEncryptionAlgorithm::from_uri(href)
    {
        context = context.default_encryption_method(algorithm);
    }
    let listed = match context.needed_resources(&document, target) {
        Ok(listed) => listed,
        Err(error) => {
            report_decryption_failure(here, &error);
            return None;
        }
    };
    document
        .with_view(|view| super::super::resources::listed_in(view, slot, listed))
        .map_err(|error| errors::internal_with(here, std::ptr::null(), c"listed resources", &error))
        .ok()
}

/// The decryption policy of the revision `pinned` for the rest of the
/// operation the key read began: the context's relationship edition, and
/// only what the operation left unspent of its budgets; `None` once that
/// failed, reported.
///
/// # Safety
/// The context's transform context is initialized.
unsafe fn remaining_decryption_policy(
    ctx: &mut XmlSecEncCtx,
    pinned: &crate::ffi::policy::Pinned,
    here: errors::Here,
) -> Option<std::sync::Arc<xml_sec::policy::DecryptionPolicy>> {
    let mut policy = std::sync::Arc::clone(&pinned.decryption);
    if !select_relationship_edition(&mut policy, transform_context(ctx), here) {
        return None;
    }
    // SAFETY: by the caller's contract.
    let left = unsafe {
        leave_unspent(
            &raw mut ctx.transform_ctx,
            &mut std::sync::Arc::make_mut(&mut policy).resources,
            // The counted decryption is handed the run's XSLT usage.
            crate::ffi::transforms::ctx::XsltCarry::ResumedByKind,
            here,
        )
    };
    left.then_some(policy)
}

/// Keeps a failed `CipherReference` read charged: the octets it
/// `transferred` join the run's, and a limit that refused it ends the
/// operation's reads.
///
/// # Safety
/// `transforms` is an initialized context.
unsafe fn charge_failed_read(
    transforms: *mut crate::ffi::transforms::XmlSecTransformCtx,
    (octets, refused_by): (usize, Option<crate::ffi::transforms::ctx::Limit>),
) {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(transforms) };
    run.external_resources += octets;
    run.refused_by = run.refused_by.or(refused_by);
}

/// Runs the core decryption of the `EncryptedData` element `node` and makes
/// the plaintext the context's result, a buffer of its method.
///
/// # Safety
/// `node` is a live node; the context's method and key are set.
unsafe fn run_decryption(ctx: &mut XmlSecEncCtx, node: *mut XmlNode) -> *mut XmlSecBuffer {
    let here = here!("xmlSecEncCtxDecryptToBuffer");
    // The revision the key was read under (`read_method_and_key`).
    // SAFETY: the context's own transform context.
    let Some(pinned) = (unsafe { run_policy(&raw mut ctx.transform_ctx, here) }) else {
        return std::ptr::null_mut();
    };
    // SAFETY: the method and key were read.
    let Some(ContentKey {
        algorithm,
        octets,
        source,
    }) = (unsafe { content_key(ctx) })
    else {
        errors::internal(here, std::ptr::null(), c"xmlSecKeyGetValue");
        return std::ptr::null_mut();
    };
    let Some(external) = nodes::tree_node(node).map(|(_, tree_node)| ExternalNode::from(tree_node))
    else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return std::ptr::null_mut();
    };
    // SAFETY: the context's own transform context.
    let Some(policy) = (unsafe { remaining_decryption_policy(ctx, &pinned, here) }) else {
        return std::ptr::null_mut();
    };
    let (document, _) = match xml_sec_libxml2::document::snapshot(node, &*policy) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xmlSecEncCtxDecryptToBuffer",
                &error.to_string(),
            );
            return std::ptr::null_mut();
        }
    };
    let Some(target) = document.with_view(|view| {
        let found = view.node_of_external(external)?;
        view.identity_of(found).ok()
    }) else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return std::ptr::null_mut();
    };
    // SAFETY: the context's own supplied slot, untouched while it decrypts.
    let reading = unsafe { super::super::resources::supplied(ctx.reserved1) };
    let supplied = reading.as_ref().map(super::super::resources::Reading::map);
    // The snapshot leaves the tree readable for the input callbacks.
    let mut transferred = (0, None);
    // SAFETY: the context's read nodes.
    let Some(read) = (unsafe {
        cipher_reference_resources(ctx, node, &pinned, (&document, supplied), &mut transferred)
    }) else {
        // SAFETY: the context's own transform context.
        unsafe { charge_failed_read(&raw mut ctx.transform_ctx, transferred) };
        errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxUriExecute");
        return std::ptr::null_mut();
    };
    let read = match read.into_keyed(&document, &policy.resources) {
        Ok(keyed) => keyed,
        Err(error) => {
            // The read transferred its octets before keying failed.
            // SAFETY: the context's own transform context.
            unsafe { charge_failed_read(&raw mut ctx.transform_ctx, transferred) };
            errors::invalid_data(here, std::ptr::null(), &error);
            return std::ptr::null_mut();
        }
    };
    // Asked after once the core ran: one key per CipherReference read, if any.
    let prefetched: Vec<String> = read.by_key.keys().cloned().collect();
    let resources = super::super::resources::with_supplied(read.by_key, supplied);
    let resolver = KeyInfoKey::new(
        SymmetricKeyDecryptor::shared(octets, algorithm.key_kind()),
        source,
    );
    // The klasses a CipherReference's chain read run from the snapshot's
    // tree, which stays readable.
    // SAFETY: the context's own transform context, read from this tree.
    let callers = unsafe { KlassTransforms::reading(std::iter::once(&raw mut ctx.transform_ctx)) };
    // SAFETY: used by this decryption alone, which holds `reading`. The core
    // charges the CipherReference read above when it dereferences it, before
    // the stylesheets of its transforms run, so its `most` bounds them.
    let stylesheets =
        unsafe { crate::ffi::transforms::xslt::resources::source_reading(reading.as_ref()) };
    // How the operation's nested key reads ended its reads carries on here.
    // SAFETY: the context's own transform context.
    let ended = unsafe { external_spent(&raw mut ctx.transform_ctx) }.reads_ended;
    let mut context = DecryptContext::new(&resolver)
        .shared_policy(policy)
        .external_resources(&resources)
        .stylesheet_resources(&stylesheets)
        .reads_ended(ended);
    if !callers.is_empty() {
        context = context.caller_transforms(&callers);
    }
    // An EncryptedData without EncryptionMethod uses the context's default
    // method, which the method was read from (`read_method_and_key`).
    if ctx.enc_method_node.is_null() {
        context = context.default_encryption_method(algorithm);
    }
    let prefetched = (prefetched.as_slice(), transferred.0);
    // SAFETY: the context's own transform context, whose operation holds the
    // reading while it runs.
    let decrypted = unsafe {
        decrypt_settled(
            &raw mut ctx.transform_ctx,
            context,
            (&document, target),
            prefetched,
            resources.keys().map(String::as_str),
        )
    };
    let plaintext = match decrypted.map(|audited| audited.output) {
        Ok(DecryptedContent::Xml(text)) => Zeroizing::new(text.into_bytes()),
        Ok(DecryptedContent::Bytes(bytes)) => Zeroizing::new(bytes),
        Err(error) => {
            report_decryption_failure(here, &error);
            return std::ptr::null_mut();
        }
    };
    // SAFETY: the context's method is set.
    unsafe { publish_plaintext(ctx, &plaintext, here) }
}

/// Makes `plaintext` the context's result: the method's output buffer holds
/// it, owned by the chain as libxmlsec1's result is owned by the chain's last
/// transform. Null when the buffer cannot take it.
///
/// # Safety
/// The context's method is set.
unsafe fn publish_plaintext(
    ctx: &mut XmlSecEncCtx,
    plaintext: &[u8],
    here: errors::Here,
) -> *mut XmlSecBuffer {
    // SAFETY: the context's method.
    unsafe {
        let buffer = &raw mut (*ctx.enc_method).out_buf;
        // The decrypted data is wiped when the buffer goes, as libxmlsec1
        // marks a decryption's result; marked before it holds the plaintext.
        super::super::buffer::xmlSecBufferMakeSecure(buffer);
        if xmlSecBufferSetData(buffer, plaintext.as_ptr(), plaintext.len()) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecBufferSetData");
            return std::ptr::null_mut();
        }
        // libxmlsec1 publishes the chain's result in both contexts.
        ctx.transform_ctx.result = buffer;
        ctx.result = buffer;
        buffer
    }
}
