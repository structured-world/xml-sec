//! The OPC Relationship klass (ISO/IEC 29500-2 section 13.2.4.24).
//!
//! The transform element's `RelationshipReference` and
//! `RelationshipsGroupReference` children select relationships by `SourceId`
//! and `SourceType`; the output is the core's relationship transform of the
//! input node set followed by its canonicalization, as the core produces it
//! for a reference.

use std::ffi::{CStr, c_char, c_int, c_uint};

use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::OpcRelationshipEdition;
use xml_sec::xmldsig::transforms::{
    RelationshipSelector, Transform, TransformChainPolicy, execute_transforms_with_policy,
};
use xml_sec::xmldsig::types::TransformData;

use super::super::errors::{self, check, here};
use super::super::nodeset::{NORMAL, TREE, TREE_WITHOUT_COMMENTS, XmlSecNodeSet};
use super::super::policy;
use super::super::strings::{
    xmlSecHrefRelationship, xmlSecNameRelationship, xmlSecNodeRelationshipReference,
    xmlSecRelationshipAttrSourceId, xmlSecRelationshipReferenceNs,
};
use super::super::tree::{XmlNode, c_text, nodes};
use super::super::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
use super::super::xmltree::xmlSecCheckNodeName;
use super::builtin::{PopTarget, klass, pop_rendered, push_rendered, selected_octets};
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
        .ok_or("missing")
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
        let object = (*(*transform).id).name.cast();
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
                        errors::invalid_node_attribute(here, current, name, object, reason);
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
                            object,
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
/// output buffer `out`, under the policy of the run of `ctx`; `next` is the
/// canonicalization the chain runs right after the transform, if any.
///
/// # Safety
/// `selected` is a live node set; `out`'s callbacks are callable; `ctx` is
/// null or an initialized context.
unsafe fn render(
    selectors: &Selectors,
    selected: *mut XmlSecNodeSet,
    out: *mut OutputBuffer,
    ctx: *mut XmlSecTransformCtx,
    next: Option<C14nAlgorithm>,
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
    // libxmlsec1 reads XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY from the
    // context the transform runs in; here it is a request for the historical
    // output, which the operation's policy must list.
    // SAFETY: `ctx` is null or initialized, by the caller's contract.
    let historical = unsafe { ctx.as_ref() }
        .is_some_and(|ctx| ctx.flags & TRANSFORMCTX_RELATIONSHIP_LEGACY != 0);
    // SAFETY: as above.
    let max_depth = unsafe { ctx.as_ref() }.map_or(0, |ctx| ctx.max_depth);
    // The policy of the run with the historical edition selected when the
    // context asks for it; the transform's policy error is the cause.
    macro_rules! with_edition {
        ($policy:expr) => {{
            let mut policy = std::borrow::Cow::Borrowed($policy);
            if historical
                && policy.transforms.opc_relationship_edition
                    != OpcRelationshipEdition::XmlSecHistorical
            {
                if let Err(violation) = policy
                    .to_mut()
                    .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
                {
                    errors::report(
                        here,
                        name(),
                        std::ptr::null(),
                        errors::R_TRANSFORM_DISABLED,
                        &violation.to_string(),
                    );
                    return -1;
                }
            }
            if let Some(depth) = narrowed_depth(max_depth, policy.resources.max_relationship_depth)
            {
                policy.to_mut().resources.max_relationship_depth = depth;
            }
            policy
        }};
    }
    match pinned.of(side) {
        policy::OperationPolicy::Verify(policy) => {
            let policy = with_edition!(policy);
            let historical = policy.transforms.opc_relationship_edition
                == OpcRelationshipEdition::XmlSecHistorical;
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, (selected, next), out, &*policy, historical, here) }
        }
        policy::OperationPolicy::Sign(policy) => {
            let policy = with_edition!(policy);
            let historical = policy.transforms.opc_relationship_edition
                == OpcRelationshipEdition::XmlSecHistorical;
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, (selected, next), out, &*policy, historical, here) }
        }
        policy::OperationPolicy::Decrypt(policy) => {
            let policy = with_edition!(policy);
            let historical = policy.transforms.opc_relationship_edition
                == OpcRelationshipEdition::XmlSecHistorical;
            // SAFETY: by the caller's contract.
            unsafe { render_under(selectors, (selected, next), out, &*policy, historical, here) }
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

/// The relationship depth a transform context's `maxDepth` sets where it
/// narrows the policy's `current` one; `None` otherwise. libxmlsec1 copies
/// that value into every reference's context, where its Relationship
/// transform reads it, and 0 disables its check, adding no limit.
pub(crate) fn narrowed_depth(max_depth: c_uint, current: usize) -> Option<usize> {
    let depth = usize::try_from(max_depth).ok()?;
    (depth != 0 && depth < current).then_some(depth)
}

/// Whether `nodes` stands for its whole document, comments included or not,
/// as libxmlsec1's `xmlSecTransformRelationshipIsFullDocument` decides: one
/// set with no node list, of the normal or a tree kind.
///
/// # Safety
/// `nodes` is a live node set.
unsafe fn is_full_document(nodes: *mut XmlSecNodeSet) -> bool {
    // SAFETY: by the caller's contract.
    let set = unsafe { &*nodes };
    !set.doc.is_null()
        && set.nodes.is_null()
        && std::ptr::eq(set.next, nodes)
        && matches!(set.kind, NORMAL | TREE | TREE_WITHOUT_COMMENTS)
}

/// [`render`] under the operation policy `policy`, which selects the
/// historical output when `historical`.
///
/// # Safety
/// As for [`render`].
unsafe fn render_under(
    selectors: &Selectors,
    (selected, next): (*mut XmlSecNodeSet, Option<C14nAlgorithm>),
    out: *mut OutputBuffer,
    policy: &(impl xml_sec::document::XmlDocumentPolicy + TransformChainPolicy),
    historical: bool,
    here: errors::Here,
) -> c_int {
    // libxmlsec1 writes the historical output from the whole document it
    // serializes, so it takes only a node set standing for that document.
    // SAFETY: by the caller's contract.
    if historical && !unsafe { is_full_document(selected) } {
        // SAFETY: no node is named.
        unsafe {
            errors::invalid_node_content(
                here,
                std::ptr::null(),
                name(),
                "the input node set does not cover the whole document",
            );
        }
        return -1;
    }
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
    // canonicalization, and section 13.2.4.4 admits only inclusive C14N 1.0
    // there: the core receives the canonicalization the C chain runs next,
    // or none, and refuses a chain that breaks either rule, as it refuses
    // one read from XML. libxmlsec1 writes its output on without that check.
    let canonicalized = next.is_some();
    let transforms = [
        Transform::Relationship(selectors.clone()),
        Transform::C14n(next.unwrap_or(C14nAlgorithm::new(C14nMode::Inclusive1_0, false))),
    ];
    let transforms = if canonicalized {
        &transforms[..]
    } else {
        &transforms[..1]
    };
    // The historical output reads the document as written (its comments,
    // CDATA sections and first declarations), which canonicalization would
    // lose, so its input is the document's dump. Otherwise the input is the
    // node set received, converted to octets as the core converts a
    // relationship transform's node-set input, so what a preceding filter
    // removed stays removed.
    // Escaping can make the dump several times the document's size, so it is
    // held to the document limit the core then parses it under while it is
    // written, never kept whole past it.
    let dumped = if historical {
        let limit = policy.resource_policy().max_xml_document_bytes;
        match xml_sec_libxml2::document::dump_within(doc, limit) {
            Ok(Some(text)) => Some(text.into_bytes()),
            Ok(None) => {
                errors::limit_exceeded(here, name(), "max_xml_document_bytes", limit);
                return -1;
            }
            Err(error) => {
                failed(&error.to_string());
                return -1;
            }
        }
    } else {
        None
    };
    let bytes = document.with_view(|view| {
        let input = if let Some(input) = dumped {
            input
        } else {
            // SAFETY: `selected` is over the document `view` reads.
            let octets = unsafe { selected_octets(view, slot, selected, policy.resource_policy()) };
            octets.ok_or_else(|| "the input node set cannot be canonicalized".to_owned())?
        };
        execute_transforms_with_policy(
            view.document().root(),
            TransformData::Binary(input),
            transforms,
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
    // SAFETY: a Relationship transform of its chain.
    let next = unsafe { next_canonicalization(transform) };
    let render = |nodes, out| {
        // SAFETY: the node set, the output buffer and the context are live
        // for the call.
        unsafe { render(list, nodes, out, ctx, next) }
    };
    // SAFETY: a Relationship transform, its chain and context.
    unsafe {
        let through = if historical(ctx) {
            canonicalization_after(transform)
        } else {
            std::ptr::null_mut()
        };
        push_rendered(
            transform,
            nodes,
            ctx,
            (render, c"xmlSecTransformRelationshipExecute"),
            through,
            here!("xmlSecTransformRelationshipPushXml"),
        )
    }
}

/// Whether the run of `ctx` writes the historical output: the context asks
/// for it, or the policy of its operation selects it. A run whose policy
/// cannot be read is not, and its rendering reports why.
///
/// # Safety
/// `ctx` is null or an initialized context.
unsafe fn historical(ctx: *mut XmlSecTransformCtx) -> bool {
    // SAFETY: by the caller's contract.
    let Some(context) = (unsafe { ctx.as_ref() }) else {
        return false;
    };
    if context.flags & TRANSFORMCTX_RELATIONSHIP_LEGACY != 0 {
        return true;
    }
    // SAFETY: by the caller's contract; the run keeps the revision it pins.
    let Some((pinned, side)) =
        (unsafe { run_scope(ctx, here!("xmlSecTransformRelationshipPushXml")) })
    else {
        return false;
    };
    let edition = match pinned.of(side) {
        policy::OperationPolicy::Verify(policy) => policy.transforms.opc_relationship_edition,
        policy::OperationPolicy::Sign(policy) => policy.transforms.opc_relationship_edition,
        policy::OperationPolicy::Decrypt(policy) => policy.transforms.opc_relationship_edition,
        policy::OperationPolicy::Encrypt(_) => return false,
    };
    edition == OpcRelationshipEdition::XmlSecHistorical
}

/// The Relationship transform before the canonicalization `transform`, past
/// the parser adapters the chain put between them, when its run writes the
/// historical output; null otherwise. That output already is the
/// canonicalization's, so a pull takes it from there (see
/// [`canonicalization_after`] for the push).
///
/// # Safety
/// `transform` is a valid transform of its chain; `ctx` is null or its
/// initialized context.
pub(crate) unsafe fn historical_source(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> *mut XmlSecTransform {
    // SAFETY: the chain's links are live, by the caller's contract.
    unsafe {
        let mut prev = (*transform).prev;
        while !prev.is_null() && std::ptr::eq((*prev).id, super::parser::xml_parser()) {
            prev = (*prev).prev;
        }
        // A Relationship transform with nothing before it never receives a
        // part; its empty output is the plain chain's, whose parser refuses
        // the empty stream, so the pull is not fused.
        if !prev.is_null()
            && !(*prev).prev.is_null()
            && std::ptr::eq((*prev).id, relationship())
            && historical(ctx)
        {
            prev
        } else {
            std::ptr::null_mut()
        }
    }
}

/// The canonicalization right after `transform`, past the parser adapters
/// the chain put before it, or null. The historical output is already the
/// canonical form of libxml2's reading of what libxmlsec1 serializes, which
/// keeps an attribute prefix the output never declares: the library's parser
/// would refuse that prefix, and the canonicalization would give the same
/// octets, so they go past it.
///
/// # Safety
/// `transform` is a valid transform of its chain.
unsafe fn canonicalization_after(transform: *mut XmlSecTransform) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    let next = unsafe { after_adapters(transform) };
    // SAFETY: a live transform of the chain.
    if !next.is_null() && super::builtin::fuses_historical_relationship(unsafe { (*next).id }) {
        next
    } else {
        std::ptr::null_mut()
    }
}

/// The canonicalization the chain runs right after `transform`, past the
/// parser adapters it put before it; `None` when the next transform is not
/// one.
///
/// # Safety
/// `transform` is a valid transform of its chain.
unsafe fn next_canonicalization(transform: *mut XmlSecTransform) -> Option<C14nAlgorithm> {
    // SAFETY: by the caller's contract.
    let next = unsafe { after_adapters(transform) };
    // SAFETY: a live transform of the chain.
    (!next.is_null())
        .then(|| super::builtin::canonicalization_of(unsafe { (*next).id }))
        .flatten()
}

/// The transform right after `transform`, past the parser adapters the chain
/// put before it, or null.
///
/// # Safety
/// `transform` is a valid transform of its chain.
unsafe fn after_adapters(transform: *mut XmlSecTransform) -> *mut XmlSecTransform {
    // SAFETY: the chain's links are live, by the caller's contract.
    unsafe {
        let mut next = (*transform).next;
        while !next.is_null() && std::ptr::eq((*next).id, super::parser::xml_parser()) {
            next = (*next).next;
        }
        next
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
    // SAFETY: a Relationship transform of its chain.
    let next = unsafe { next_canonicalization(transform) };
    let render = |nodes, out| {
        // SAFETY: the node set, the output buffer and the context are live
        // for the call.
        unsafe { render(list, nodes, out, ctx, next) }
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
