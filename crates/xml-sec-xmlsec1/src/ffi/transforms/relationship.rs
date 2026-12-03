//! The OPC Relationship klass (ISO/IEC 29500-2 section 13.2.4.24).
//!
//! The transform element's `RelationshipReference` and
//! `RelationshipsGroupReference` children select relationships by `SourceId`
//! and `SourceType`; the output is the core's relationship transform of the
//! input node set followed by its canonicalization, as the core produces it
//! for a reference.

use std::ffi::{CStr, c_char, c_int};

use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::xmldsig::transforms::{
    RelationshipSelector, Transform, TransformChainPolicy, execute_transforms_with_policy,
};
use xml_sec::xmldsig::types::TransformData;

use super::super::errors::{self, check, here};
use super::super::nodeset::XmlSecNodeSet;
use super::super::policy;
use super::super::strings::{
    xmlSecHrefRelationship, xmlSecNameRelationship, xmlSecNodeRelationshipReference,
    xmlSecRelationshipAttrSourceId, xmlSecRelationshipReferenceNs,
};
use super::super::tree::{XmlNode, c_text, nodes};
use super::super::xmltree::xmlSecCheckNodeName;
use super::builtin::{
    PopTarget, RepeatedPush, klass, pop_rendered, push_rendered, selected_octets,
};
use super::ctx::run_scope;
use super::io::{OutputBuffer, xmlOutputBufferWrite};
use super::{
    USAGE_DSIG_TRANSFORM, WithContext, XmlSecTransform, XmlSecTransformCtx, XmlSecTransformKlass,
    context_or,
};

/// The selectors of one transform, owned through the object's tail.
type Selectors = Vec<RelationshipSelector>;

static RELATIONSHIP: XmlSecTransformKlass = XmlSecTransformKlass {
    initialize: Some(initialize),
    finalize: Some(finalize),
    read_node: Some(read_node),
    push_xml: Some(push_xml),
    pop_bin: Some(pop_bin),
    ..klass(
        size_of::<WithContext<*mut Selectors>>(),
        xmlSecNameRelationship.as_ptr(),
        xmlSecHrefRelationship.as_ptr(),
        USAGE_DSIG_TRANSFORM,
    )
};

/// The Relationship klass.
pub(crate) fn relationship() -> *const XmlSecTransformKlass {
    &raw const RELATIONSHIP
}

/// The name of the Relationship klass for a report.
fn name() -> *const c_char {
    xmlSecNameRelationship.as_ptr().cast()
}

/// The selectors of the Relationship transform `$transform`, after
/// libxmlsec1's assertion inside the entry point `$func`, or `$ret`.
macro_rules! selectors_or {
    ($transform:expr, $func:literal $(, $ret:expr)?) => {
        context_or!(
            $transform,
            *mut Selectors,
            relationship(),
            $func,
            c"xmlSecTransformCheckId(transform, xmlSecTransformRelationshipId)"
            $(, $ret)?
        )
    };
}

unsafe extern "C" fn initialize(transform: *mut XmlSecTransform) -> c_int {
    let slot = selectors_or!(transform, "xmlSecRelationshipInitialize", -1);
    *slot = Box::into_raw(Box::default());
    0
}

unsafe extern "C" fn finalize(transform: *mut XmlSecTransform) {
    let slot = selectors_or!(transform, "xmlSecRelationshipFinalize");
    if !slot.is_null() {
        // SAFETY: the selectors `initialize` leaked.
        drop(unsafe { Box::from_raw(*slot) });
    }
    *slot = std::ptr::null_mut();
}

/// The value of attribute `name` of `node`, or why it has none.
///
/// # Safety
/// `name` is NUL-terminated.
unsafe fn attribute(node: *mut XmlNode, name: *const u8) -> Result<String, &'static str> {
    // SAFETY: by the caller's contract.
    unsafe { c_text(name) }
        .and_then(|name| nodes::property(node, name))
        .ok_or("empty")
}

/// Reads the selectors: every `RelationshipReference` needs its `SourceId`,
/// every `RelationshipsGroupReference` its `SourceType`; other children are
/// skipped.
unsafe extern "C" fn read_node(
    transform: *mut XmlSecTransform,
    node: *mut XmlNode,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let slot = selectors_or!(transform, "xmlSecRelationshipReadNode", -1);
    check!(
        !node.is_null(),
        "xmlSecRelationshipReadNode",
        c"node != NULL",
        -1
    );
    check!(
        !ctx.is_null(),
        "xmlSecRelationshipReadNode",
        c"transformCtx != NULL",
        -1
    );
    check!(
        !slot.is_null(),
        "xmlSecRelationshipReadNode",
        c"ctx != NULL",
        -1
    );
    let here = here!("xmlSecRelationshipReadNode");
    // SAFETY: a Relationship transform and a live element of its document.
    unsafe {
        let list = &mut **slot;
        let mut current = nodes::first_child(node);
        while !current.is_null() {
            let ns = xmlSecRelationshipReferenceNs.as_ptr();
            if xmlSecCheckNodeName(current, xmlSecNodeRelationshipReference.as_ptr(), ns) != 0 {
                let name = xmlSecRelationshipAttrSourceId.as_ptr();
                match attribute(current, name) {
                    Ok(id) => list.push(RelationshipSelector::SourceId(id)),
                    Err(reason) => {
                        let name = CStr::from_ptr(name.cast());
                        errors::invalid_node_attribute(
                            here,
                            current,
                            name,
                            std::ptr::null(),
                            reason,
                        );
                        return -1;
                    }
                }
            } else if xmlSecCheckNodeName(
                current,
                c"RelationshipsGroupReference".as_ptr().cast(),
                ns,
            ) != 0
            {
                match attribute(current, c"SourceType".as_ptr().cast()) {
                    Ok(kind) => list.push(RelationshipSelector::SourceType(kind)),
                    Err(reason) => {
                        errors::invalid_node_attribute(
                            here,
                            current,
                            c"SourceType",
                            std::ptr::null(),
                            reason,
                        );
                        return -1;
                    }
                }
            }
            current = nodes::next(current);
        }
        0
    }
}

/// Writes the transform's output for the document of `selected` to the
/// output buffer `out`, under the policy of the run of `ctx`.
///
/// # Safety
/// `selected` is a live node set; `out`'s callbacks are callable; `ctx` is
/// null or an initialized context.
unsafe fn render(
    selectors: &Selectors,
    selected: *mut XmlSecNodeSet,
    out: *mut OutputBuffer,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let here = here!("xmlSecTransformRelationshipExecute");
    // Without a context no operation is known, and the work is a verifier's.
    let scope = if ctx.is_null() {
        policy::Pinned::current(here).map(|pinned| (pinned, policy::Side::Verify))
    } else {
        // SAFETY: by the caller's contract.
        unsafe { run_scope(ctx, here) }
    };
    let Some((pinned, side)) = scope else {
        return -1;
    };
    match pinned.of(side) {
        policy::OperationPolicy::Verify(policy) => {
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, selected, out, policy, here) }
        }
        policy::OperationPolicy::Sign(policy) => {
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, selected, out, policy, here) }
        }
        policy::OperationPolicy::Decrypt(policy) => {
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, selected, out, policy, here) }
        }
        // Relationship is an XML Signature transform (libxmlsec1 marks it
        // xmlSecTransformUsageDSigTransform) and an encryption transforms no
        // document, so its policy permits none. A chain only learns that it
        // encrypts when it runs, so this is the first point to refuse it.
        policy::OperationPolicy::Encrypt(_) => {
            errors::not_implemented(
                here,
                "the Relationship transform in an encryption chain: an encryption \
                 transforms no document",
            );
            -1
        }
    }
}

/// [`render`] under the operation policy `policy`.
///
/// # Safety
/// As for [`render`].
unsafe fn render_under(
    selectors: &Selectors,
    selected: *mut XmlSecNodeSet,
    out: *mut OutputBuffer,
    policy: &(impl xml_sec::document::XmlDocumentPolicy + TransformChainPolicy),
    here: errors::Here,
) -> c_int {
    // SAFETY: by the caller's contract.
    let doc = unsafe { (*selected).doc };
    // The core runs the transform in place of libxmlsec1's node-list walk;
    // its error is the cause.
    let failed = |error: &str| {
        errors::internal_with(
            here,
            name(),
            c"xmlSecTransformRelationshipProcessNodeList",
            error,
        );
    };
    let (document, slot) = match xml_sec_libxml2::document::snapshot(doc, policy) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            failed(&error.to_string());
            return -1;
        }
    };
    // ISO/IEC 29500-2 section 13.2.4.24 follows the transform with
    // canonicalization; the core requires it in the same chain.
    let transforms = [
        Transform::Relationship(selectors.clone()),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    // The input is the node set received, converted to octets as the core
    // converts a relationship transform's node-set input, so what a
    // preceding filter removed stays removed.
    let bytes = document.with_view(|view| {
        // SAFETY: `selected` is over the document `view` reads.
        let Some(input) =
            (unsafe { selected_octets(view, slot, selected, policy.resource_policy()) })
        else {
            return Err("the input node set cannot be canonicalized".to_owned());
        };
        execute_transforms_with_policy(
            view.document().root(),
            TransformData::Binary(input),
            &transforms,
            policy,
        )
        .map_err(|error| error.to_string())
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(error) => {
            failed(&error);
            return -1;
        }
    };
    for chunk in bytes.chunks(c_int::MAX.unsigned_abs() as usize) {
        let len = c_int::try_from(chunk.len()).expect("a chunk is at most c_int::MAX bytes");
        // SAFETY: a live output buffer by the caller's contract.
        if unsafe { xmlOutputBufferWrite(out, len, chunk.as_ptr().cast()) } < 0 {
            errors::xml_failed(here, name(), c"xmlOutputBufferWriteString");
            return -1;
        }
    }
    0
}

unsafe extern "C" fn push_xml(
    transform: *mut XmlSecTransform,
    nodes: *mut XmlSecNodeSet,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let slot = selectors_or!(transform, "xmlSecTransformRelationshipPushXml", -1);
    // SAFETY: the selectors `initialize` created, or null.
    let Some(list) = (unsafe { slot.as_ref() }) else {
        errors::assertion(here!("xmlSecTransformRelationshipPushXml"), c"ctx != NULL");
        return -1;
    };
    let render = |nodes, out| {
        // SAFETY: the node set, the output buffer and the context are live
        // for the call.
        unsafe { render(list, nodes, out, ctx) }
    };
    // SAFETY: a Relationship transform, its chain and context.
    unsafe {
        push_rendered(
            transform,
            nodes,
            ctx,
            (render, c"xmlSecTransformRelationshipExecute"),
            RepeatedPush::Ignored,
            here!("xmlSecTransformRelationshipPushXml"),
        )
    }
}

unsafe extern "C" fn pop_bin(
    transform: *mut XmlSecTransform,
    data: *mut u8,
    max_size: usize,
    size: *mut usize,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let slot = selectors_or!(transform, "xmlSecTransformRelationshipPopBin", -1);
    // SAFETY: the selectors `initialize` created, or null.
    let Some(list) = (unsafe { slot.as_ref() }) else {
        errors::assertion(here!("xmlSecTransformRelationshipPopBin"), c"ctx != NULL");
        return -1;
    };
    let render = |nodes, out| {
        // SAFETY: the node set, the output buffer and the context are live
        // for the call.
        unsafe { render(list, nodes, out, ctx) }
    };
    let target = PopTarget {
        data,
        max_size,
        size,
    };
    // SAFETY: a Relationship transform, its chain and context. libxmlsec1
    // names this rendering step `xmlC14NExecute` in its report.
    unsafe {
        pop_rendered(
            transform,
            target,
            ctx,
            (render, c"xmlC14NExecute"),
            here!("xmlSecTransformRelationshipPopBin"),
        )
    }
}
