//! Signing and verification with a signature context.
//!
//! The `Signature` element is read as libxmlsec1 reads it: its methods into
//! the context's transform context and each `Reference` into a reference
//! context, through the registered klasses, the context's enabled
//! transforms and URIs. The key comes from the read `KeyInfo` context. The
//! core then signs or verifies exactly that element on the caller's tree
//! under the library policy, and its outcome becomes the contexts' status,
//! failure reason, reference statuses and kept buffers.

use std::ffi::{c_int, c_void};
use std::sync::Arc;

use xml_sec::XmlDocument;
use xml_sec::document::external::ExternalNode;
use xml_sec::key_establishment::EstablishedEncapsulation;
use xml_sec::policy::{
    EcdsaSignatureValueEncoding, EmptyDigestInput, ManifestProcessing, PolicyViolation,
    ResourcePolicy, RsaPkcs1DigestInfo, SameDocumentIdSemantics, SigningPolicy, VerificationPolicy,
};
use xml_sec::xmldsig::{
    DsigStatus, FailureReason, HmacSigningKey, HmacVerificationKey, KeptInputs, ReferenceResult,
    SignContext, SignatureAlgorithm, SignatureTemplateSelection, SigningInputs, SigningKey,
    VerificationKey, VerifyContext, VerifyResult, VerifyingKey, uri::LazyExternalResources,
};
use xml_sec_libxml2::ffi::tree::{xsNodeGetChildren, xsNodeGetDoc};

use super::super::app::public_spki;
use super::super::buffer::{
    XmlSecBuffer, xmlSecBufferCreate, xmlSecBufferDestroy, xmlSecBufferGetData,
    xmlSecBufferGetSize, xmlSecBufferSetData,
};
use super::super::errors::{self, here};
use super::super::keyinfo::xmlSecKeyInfoNodeWrite;
use super::super::keys::{XmlSecKey, xmlSecKeyGetValue, xmlSecKeyMatch};
use super::super::keysdata::xmlSecKeyDataBinaryValueGetBuffer;
use super::super::list::{xmlSecPtrListAdd, xmlSecPtrListGetItem, xmlSecPtrListGetSize};
use super::super::policy::{Pinned, Side, SlotPin, Spent};
use super::super::strings;
use super::super::transforms::builtin::{
    xmlSecTransformBase64GetKlass, xmlSecTransformMemBufGetBuffer, xmlSecTransformMemBufGetKlass,
};
use super::super::transforms::caller::KlassTransforms;
use super::super::transforms::ctx::{
    ReadResources, ResourceScope, XmlSecTransformCtx, charge_key_info, external_spent,
    leave_unspent, operation_side, read_resource, resource_keys, run_budget, run_pre_executes,
    run_spent, serve_side, xmlSecTransformCtxCreateAndAppend, xmlSecTransformCtxExecute,
    xmlSecTransformCtxNodeRead, xmlSecTransformCtxNodesListRead, xmlSecTransformCtxSetUri,
};
use super::super::transforms::signatures::{private_pkcs8, signing_key};
use super::super::transforms::{
    OPERATION_ENCODE, OPERATION_SIGN, OPERATION_VERIFY, STATUS_OK, USAGE_C14N_METHOD,
    USAGE_DIGEST_METHOD, USAGE_DSIG_TRANSFORM, USAGE_SIGNATURE_METHOD, xmlSecTransformSetKey,
    xmlSecTransformSetKeyReq, xmlSecTransformVerifyNodeContent,
};
use super::super::tree::{XmlDoc, XmlNode, give, nodes};
use super::super::xmlenc::key_source::take_encapsulation;
use super::super::xmltree::{
    xmlSecAddIDsWithNs, xmlSecCheckNodeName, xmlSecFindChild, xmlSecGetNextElementNode,
};
use super::{
    FAILURE_KEY_NOT_FOUND, FAILURE_REFERENCE, FAILURE_SIGNATURE, FAILURE_UNKNOWN,
    FLAGS_ALLOW_EMPTY_INPUT_DSIG, FLAGS_IGNORE_MANIFESTS,
    FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS, FLAGS_STORE_MANIFEST_REFERENCES,
    FLAGS_STORE_SIGNATURE, FLAGS_STORE_SIGNEDINFO_REFERENCES, FLAGS_USE_ASN1_SIGNATURE_VALUES,
    FLAGS_USE_VISA3D_HACK, ORIGIN_MANIFEST, ORIGIN_SIGNED_INFO, STATUS_INVALID, STATUS_SUCCEEDED,
    STATUS_UNKNOWN, TRANSFORMCTX_ASN1_SIGNATURE_VALUES,
    TRANSFORMCTX_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS, XmlSecDSigCtx, XmlSecDSigReferenceCtx,
    xmlSecDSigReferenceCtxCreate, xmlSecDSigReferenceCtxDestroy,
};

/// The element names of a signature, in libxmlsec1's strings.
macro_rules! name {
    ($name:ident) => {
        strings::$name.as_ptr()
    };
}

/// Whether `node` is the element `name` of the `XMLDSig` namespace.
///
/// # Safety
/// `node` is null or a live node.
unsafe fn is(node: *mut XmlNode, name: *const u8) -> bool {
    // SAFETY: by the caller's contract.
    !node.is_null() && unsafe { xmlSecCheckNodeName(node, name, name!(xmlSecDSigNs)) } != 0
}

/// The first element child of `node`.
///
/// # Safety
/// `node` is a live node.
unsafe fn first_element(node: *mut XmlNode) -> *mut XmlNode {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecGetNextElementNode(xsNodeGetChildren(node)) }
}

/// The next element sibling of `node`.
///
/// # Safety
/// `node` is a live node.
unsafe fn next_element(node: *mut XmlNode) -> *mut XmlNode {
    // SAFETY: by the caller's contract.
    unsafe { xmlSecGetNextElementNode(nodes::next(node)) }
}

/// The C copy of the attribute `name` of `node`, null when absent.
fn attribute(node: *mut XmlNode, name: &str) -> *mut u8 {
    give(nodes::property(node, name).as_deref())
}

/// Frees the result buffer the context owns, if any.
pub(super) fn release(ctx: &mut XmlSecDSigCtx) {
    let slot = &mut ctx.key_info_write_ctx.key_req.reserved1;
    let owned = slot.cast::<XmlSecBuffer>();
    if !owned.is_null() {
        // SAFETY: the context's own buffer, created by `keep_result`.
        unsafe { xmlSecBufferDestroy(owned) };
        *slot = std::ptr::null_mut();
    }
}

/// `xmlSecDSigCtxSign` past its preconditions.
///
/// # Safety
/// `tmpl` is a live node.
pub(super) unsafe fn sign(ctx: &mut XmlSecDSigCtx, tmpl: *mut XmlNode) -> c_int {
    let here = here!("xmlSecDSigCtxSign");
    if begin(ctx, OPERATION_SIGN, tmpl, here) < 0 {
        return -1;
    }
    // SAFETY: a live node.
    if unsafe { process_signature_node(ctx, tmpl) } < 0 {
        errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessSignatureNode");
        return -1;
    }
    if ctx.status != STATUS_UNKNOWN {
        return 0;
    }
    if ctx.result.is_null() {
        errors::other(here, errors::R_INVALID_RESULT, std::ptr::null(), None);
        return -1;
    }
    ctx.status = STATUS_SUCCEEDED;
    0
}

/// `xmlSecDSigCtxVerify` past its preconditions.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn verify(ctx: &mut XmlSecDSigCtx, node: *mut XmlNode) -> c_int {
    let here = here!("xmlSecDSigCtxVerify");
    if begin(ctx, OPERATION_VERIFY, node, here) < 0 {
        return -1;
    }
    // SAFETY: a live node.
    if unsafe { process_signature_node(ctx, node) } < 0 {
        errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessSignatureNode");
        return -1;
    }
    0
}

/// The state every operation starts from, with the unqualified `Id`
/// attributes of `node`'s subtree registered as IDs first, as libxmlsec1
/// registers them; negative after a report at `here`.
fn begin(
    ctx: &mut XmlSecDSigCtx,
    operation: c_int,
    node: *mut XmlNode,
    here: errors::Here,
) -> c_int {
    let ids = [name!(xmlSecAttrId), std::ptr::null()];
    // SAFETY: a live node of its document and a null-terminated list.
    if unsafe { xmlSecAddIDsWithNs(xsNodeGetDoc(node), node, ids.as_ptr(), std::ptr::null()) } < 0 {
        errors::internal(here, std::ptr::null(), c"xmlSecAddIDsWithNs");
        return -1;
    }
    ctx.operation = operation;
    ctx.status = STATUS_UNKNOWN;
    ctx.failure_reason = FAILURE_UNKNOWN;
    ctx.key_info_read_ctx.operation = operation;
    ctx.key_info_write_ctx.operation = operation;
    0
}

/// Marks the operation failed for `reason`, keeping a reason already set.
fn mark_failed(ctx: &mut XmlSecDSigCtx, reason: c_int) {
    ctx.status = STATUS_INVALID;
    if ctx.failure_reason == FAILURE_UNKNOWN {
        ctx.failure_reason = reason;
    }
}

/// Starts the run of the context's own chain under `pinned`: the signature's
/// chain reads its methods under that revision too (an HMAC method keeps the
/// revision it was read under for its key), and the bytes the caller added
/// are read for the whole operation, its `KeyInfo` work (an `EncryptedKey`'s
/// `CipherReference`) taking them in place of the callbacks.
///
/// # Safety
/// The context's chain is still empty.
unsafe fn begin_run(ctx: &mut XmlSecDSigCtx, pinned: &Pinned) -> super::super::resources::Handed {
    // SAFETY: by the caller's contract; the context's own slot and chain.
    unsafe {
        super::super::transforms::ctx::restart_run(&raw mut ctx.transform_ctx, pinned);
        // The methods are read before a signing transform joins the chain,
        // so a signing run names its side here rather than leave the first
        // read to fix verification's.
        if let Some(side) = super::super::transforms::ctx::operation_side(ctx.operation) {
            super::super::transforms::ctx::serve_side(&raw mut ctx.transform_ctx, side);
        }
        super::super::resources::hand_to_run(
            &mut ctx.key_info_write_ctx.key_req.reserved2,
            &raw mut ctx.transform_ctx,
        )
    }
}

/// Walks the children of the `Signature` element `node` as libxmlsec1's
/// `xmlSecDSigCtxProcessSignatureNode` does: `SignedInfo`, `SignatureValue`,
/// an optional `KeyInfo`, then `Object`s, each read as it is reached (its
/// `Manifest`s when `manifests` processes them), and nothing else, refused
/// where the walk reaches it. Returns the `SignedInfo`, `SignatureValue` and
/// `KeyInfo` (or null), or `None` after a report.
///
/// # Safety
/// `node` is a live `Signature` element.
unsafe fn walk_signature(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    operation: (&ResourcePolicy, &Pinned),
    manifests: ManifestProcessing,
) -> Option<(*mut XmlNode, *mut XmlNode, *mut XmlNode)> {
    let here = here!("xmlSecDSigCtxProcessSignatureNode");
    // SAFETY: live nodes of the caller's tree throughout.
    unsafe {
        let signed_info = first_element(node);
        if !is(signed_info, name!(xmlSecNodeSignedInfo)) {
            errors::invalid_node(here, signed_info, "SignedInfo", std::ptr::null());
            return None;
        }
        let sign_value = next_element(signed_info);
        if !is(sign_value, name!(xmlSecNodeSignatureValue)) {
            errors::invalid_node(here, sign_value, "SignatureValue", std::ptr::null());
            return None;
        }
        let mut cur = next_element(sign_value);
        let key_info = if is(cur, name!(xmlSecNodeKeyInfo)) {
            let found = cur;
            cur = next_element(cur);
            found
        } else {
            std::ptr::null_mut()
        };
        while is(cur, name!(xmlSecNodeObject)) {
            // The effective policy, the context's flag applied, decides: the
            // core never processes an ignored Manifest, so none is read.
            if manifests == ManifestProcessing::Process && read_object(ctx, cur, operation) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessObjectNode");
                return None;
            }
            cur = next_element(cur);
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return None;
        }
        Some((signed_info, sign_value, key_info))
    }
}

/// libxmlsec1's `xmlSecDSigCtxProcessSignatureNode`: reads the signature,
/// takes its key and runs the core operation on it.
///
/// # Safety
/// `node` is a live node.
unsafe fn process_signature_node(ctx: &mut XmlSecDSigCtx, node: *mut XmlNode) -> c_int {
    let here = here!("xmlSecDSigCtxProcessSignatureNode");
    for (holds, expression) in [
        (
            ctx.status == STATUS_UNKNOWN,
            c"dsigCtx->status == xmlSecDSigStatusUnknown",
        ),
        (
            ctx.sign_value_node.is_null(),
            c"dsigCtx->signValueNode == NULL",
        ),
        (ctx.sign_method.is_null(), c"dsigCtx->signMethod == NULL"),
        (ctx.c14n_method.is_null(), c"dsigCtx->c14nMethod == NULL"),
        (ctx.id.is_null(), c"dsigCtx->id == NULL"),
    ] {
        if !holds {
            errors::assertion(here, expression);
            return -1;
        }
    }
    // One policy revision governs the whole operation, from reading the
    // signature to the core's run.
    let Some(pinned) = Pinned::current(here) else {
        return -1;
    };
    // SAFETY: the context's own transform context, its chain still empty.
    let _handed = unsafe { begin_run(ctx, &pinned) };
    let policies = match operation_policies(ctx, &pinned) {
        Ok(policies) => policies,
        Err(violation) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_CONFIG,
                &violation.to_string(),
            );
            return -1;
        }
    };
    let manifests = policies.manifests();
    // SAFETY: live nodes of the caller's tree throughout.
    unsafe {
        if !is(node, name!(xmlSecNodeSignature)) {
            errors::invalid_node(here, node, "Signature", std::ptr::null());
            return -1;
        }
        if ctx.flags & FLAGS_USE_ASN1_SIGNATURE_VALUES != 0 {
            ctx.transform_ctx.flags |= TRANSFORMCTX_ASN1_SIGNATURE_VALUES;
        }
        if ctx.flags & FLAGS_ALLOW_EMPTY_INPUT_DSIG != 0 {
            ctx.transform_ctx.flags |= super::super::transforms::ctx::FLAGS_ALLOW_EMPTY_INPUT;
        }
        if ctx.flags & FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS != 0 {
            ctx.transform_ctx.flags |= TRANSFORMCTX_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
        }
        ctx.id = attribute(node, "Id");

        let Some((signed_info, sign_value, key_info)) =
            walk_signature(ctx, node, (policies.resources(), &pinned), manifests)
        else {
            return -1;
        };
        ctx.sign_value_node = sign_value;

        let Some(first_reference) = read_signed_info(ctx, signed_info) else {
            errors::internal(
                here,
                std::ptr::null(),
                c"xmlSecDSigCtxProcessSignedInfoNode",
            );
            return -1;
        };
        if read_key(ctx, key_info, &pinned) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessKeyInfoNode");
            return -1;
        }
        if read_references(ctx, first_reference, (policies.resources(), &pinned)) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessReferences");
            return -1;
        }
        run_operation(ctx, node, &pinned, policies)
    }
}

/// The read signature's operation: every reference's pre-execute callback,
/// then the core run under `policies` of the revision `pinned` with the
/// external resources the references name.
///
/// # Safety
/// `node` is the read, live `Signature` element of the context.
unsafe fn run_operation(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    pinned: &Pinned,
    mut policies: OperationPolicies,
) -> c_int {
    // SAFETY: the context's read reference contexts and a live node.
    unsafe {
        if run_pre_execute_callbacks(ctx) < 0 {
            return -1;
        }
        // libxmlsec1 reads the request for absent DigestInfo parameters from
        // the SignedInfo transform context when it verifies, after its
        // pre-execute callback: the signature context's flag set it there, or
        // the caller or the callback did.
        if ctx.transform_ctx.flags & TRANSFORMCTX_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS != 0
            && let OperationPolicies::Verify(policy) = &mut policies
            && let Err(violation) = Arc::make_mut(policy)
                .select_rsa_pkcs1_digest_info(RsaPkcs1DigestInfo::AbsentParametersAccepted)
        {
            errors::report(
                here!("xmlSecDSigCtxProcessSignatureNode"),
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_CONFIG,
                &violation.to_string(),
            );
            return -1;
        }
        // The core's run is the rest of the operation the key read began. A
        // verification is handed the run's XSLT usage kind by kind
        // (`verify_with`), so its XSLT limits stay whole; a signing counts
        // its own from zero within what the most-spent kind left.
        let xslt = match &policies {
            OperationPolicies::Verify(_) => crate::ffi::transforms::ctx::XsltCarry::ResumedByKind,
            OperationPolicies::Sign(_) => crate::ffi::transforms::ctx::XsltCarry::Reduced,
        };
        if !leave_unspent(
            &raw mut ctx.transform_ctx,
            policies.resources_mut(),
            xslt,
            here!("xmlSecDSigCtxProcessSignatureNode"),
        ) {
            return -1;
        }
        // The core never dereferences a Manifest's references when the
        // policy ignores Manifests, so nothing of theirs is read.
        let processed = policies.manifests() == ManifestProcessing::Process;
        let Some(pending) = pending_resources(ctx, processed) else {
            return -1;
        };
        match policies {
            OperationPolicies::Sign(policy) => {
                // Signing digests every reference, so each resource is read,
                // counted on from what the key's read spent.
                let mut scope = ResourceScope::new(
                    pinned,
                    Side::Sign,
                    external_spent(&raw mut ctx.transform_ctx),
                );
                // Read for the whole signing: a callback adding bytes to the
                // context is refused until it ends.
                let reading =
                    super::super::resources::supplied(ctx.key_info_write_ctx.key_req.reserved2);
                let supplied = reading.as_ref().map(super::super::resources::Reading::map);
                let Ok(keys) = shared_resource_keys(node, &policy, &pending, supplied.is_some())
                else {
                    return -1;
                };
                let Some(resources) =
                    read_all(pending, keys, supplied, xsNodeGetDoc(node), &mut scope)
                else {
                    errors::internal(
                        here!("xmlSecDSigCtxProcessSignatureNode"),
                        std::ptr::null(),
                        c"xmlSecTransformCtxUriExecute",
                    );
                    return -1;
                };
                run_signing(ctx, node, &policy, (resources, reading.as_ref()))
            }
            // Verification reads a resource only when the core dereferences
            // it, after the SignatureValue verified.
            OperationPolicies::Verify(policy) => {
                run_verification(ctx, node, pinned, policy, &pending)
            }
        }
    }
}

/// The policy of the context's operation with its flags applied.
enum OperationPolicies {
    Sign(Arc<SigningPolicy>),
    Verify(Arc<VerificationPolicy>),
}

impl OperationPolicies {
    /// The operation's resource ceilings.
    fn resources(&self) -> &ResourcePolicy {
        match self {
            Self::Sign(policy) => &policy.resources,
            Self::Verify(policy) => &policy.resources,
        }
    }

    /// Whether the operation processes Manifests.
    fn manifests(&self) -> ManifestProcessing {
        match self {
            Self::Sign(policy) => policy.manifest_processing,
            Self::Verify(policy) => policy.manifest_processing,
        }
    }

    /// The operation's resource ceilings, its own copy to narrow.
    fn resources_mut(&mut self) -> &mut ResourcePolicy {
        match self {
            Self::Sign(policy) => &mut Arc::make_mut(policy).resources,
            Self::Verify(policy) => &mut Arc::make_mut(policy).resources,
        }
    }
}

/// The pinned policy of the context's operation with the context's flags
/// applied as the request's selections: a flag reaches only what the policy
/// lets a request select, and leaving `ALLOW_EMPTY_INPUT` unset narrows the
/// operation to refuse empty digest input, as libxmlsec1 refuses it.
fn operation_policies(
    ctx: &XmlSecDSigCtx,
    pinned: &Pinned,
) -> Result<OperationPolicies, PolicyViolation> {
    policies_for(ctx, pinned, ctx.operation == OPERATION_SIGN)
}

/// The signing policy of `pinned` with the context's flags applied, when
/// `sign`, or its verification policy.
fn policies_for(
    ctx: &XmlSecDSigCtx,
    pinned: &Pinned,
    sign: bool,
) -> Result<OperationPolicies, PolicyViolation> {
    macro_rules! select {
        ($policy:expr) => {{
            let mut policy = Arc::clone($policy);
            if ctx.flags & FLAGS_IGNORE_MANIFESTS != 0 {
                Arc::make_mut(&mut policy)
                    .select_manifest_processing(ManifestProcessing::Ignore)?;
            }
            if ctx.flags & FLAGS_USE_VISA3D_HACK != 0 {
                Arc::make_mut(&mut policy)
                    .select_same_document_id_semantics(SameDocumentIdSemantics::XmlSecVisa3d)?;
            }
            if ctx.flags & FLAGS_USE_ASN1_SIGNATURE_VALUES != 0 {
                Arc::make_mut(&mut policy).select_ecdsa_signature_value_encoding(
                    EcdsaSignatureValueEncoding::XmlSecAsn1Der,
                )?;
            }
            // Either flag: libxmlsec1 copies the transform context's flags
            // into every reference's, where its Relationship transform reads
            // them, and the core runs that transform from this policy.
            if ctx.flags & super::FLAGS_RELATIONSHIP_LEGACY != 0
                || ctx.transform_ctx.flags & super::TRANSFORMCTX_RELATIONSHIP_LEGACY != 0
            {
                Arc::make_mut(&mut policy).select_opc_relationship_edition(
                    xml_sec::policy::OpcRelationshipEdition::XmlSecHistorical,
                )?;
            }
            // Read before the pre-execute callbacks run; one that changes a
            // chain's maxDepth refuses the operation (`ChainShape`).
            if let Some(depth) = super::super::transforms::relationship::narrowed_depth(
                ctx.transform_ctx.max_depth,
                policy.resources.max_relationship_depth,
            ) {
                Arc::make_mut(&mut policy).resources.max_relationship_depth = depth;
            }
            // libxmlsec1 counts `curReferences` across the operations of a
            // context, so this one may read what `maxReferences` has left;
            // zero sets no limit.
            if ctx.max_references != 0 {
                // A caller may set the limit below what was counted: nothing
                // is left then, so the floor at zero is the answer.
                let left = ctx.max_references.saturating_sub(ctx.cur_references);
                if left < policy.resources.max_references {
                    Arc::make_mut(&mut policy).resources.max_references = left;
                }
            }
            if ctx.flags & FLAGS_ALLOW_EMPTY_INPUT_DSIG == 0
                && policy.transforms.empty_digest_input != EmptyDigestInput::Refuse
            {
                Arc::make_mut(&mut policy).transforms.empty_digest_input = EmptyDigestInput::Refuse;
            }
            policy
        }};
    }
    Ok(if sign {
        OperationPolicies::Sign(select!(&pinned.signing))
    } else {
        OperationPolicies::Verify(select!(&pinned.verification))
    })
}

/// The reference contexts of `list`.
///
/// # Safety
/// `list` holds reference contexts that outlive the borrow.
unsafe fn references<'a>(
    list: *mut super::XmlSecPtrList,
) -> impl Iterator<Item = &'a mut XmlSecDSigReferenceCtx> {
    // SAFETY: by the caller's contract.
    let size = unsafe { xmlSecPtrListGetSize(list) };
    (0..size).filter_map(move |index| {
        // SAFETY: an item of the list, a reference context.
        unsafe {
            xmlSecPtrListGetItem(list, index)
                .cast::<XmlSecDSigReferenceCtx>()
                .as_mut()
        }
    })
}

/// The chain contexts of every reference context, `SignedInfo`'s first.
///
/// # Safety
/// The context's reference lists hold live reference contexts.
unsafe fn reference_chains(
    ctx: &mut XmlSecDSigCtx,
) -> impl Iterator<Item = *mut XmlSecTransformCtx> {
    // SAFETY: by the caller's contract.
    unsafe {
        references(&raw mut ctx.signed_info_references)
            .chain(references(&raw mut ctx.manifest_references))
            .map(|reference| &raw mut reference.transform_ctx)
    }
}

/// Runs the pre-execute callback of every reference context before the
/// operation dereferences any, as libxmlsec1 runs it when each reference's
/// chain is prepared: a negative return refuses the operation.
///
/// # Safety
/// The context's reference lists hold read reference contexts.
unsafe fn run_pre_execute_callbacks(ctx: &mut XmlSecDSigCtx) -> c_int {
    let here = here!("xmlSecTransformCtxPrepare");
    // The context's own chain is the one libxmlsec1 prepares for SignedInfo.
    let mut chains = vec![&raw mut ctx.transform_ctx];
    for list in [
        &raw mut ctx.signed_info_references,
        &raw mut ctx.manifest_references,
    ] {
        // SAFETY: the context's own lists of reference contexts.
        for reference in unsafe { references(list) } {
            chains.push(&raw mut reference.transform_ctx);
        }
    }
    // SAFETY: the caller's callbacks with the context's chains.
    if unsafe { run_pre_executes(&chains, here) } {
        0
    } else {
        -1
    }
}

/// An external resource a reference of the context names, not read yet.
struct PendingResource {
    /// The `Reference` element, as the core's documents name it.
    origin: ExternalNode,
    /// The URI as the element carries it.
    uri: String,
    /// The `Reference` element of the caller's tree.
    element: *mut XmlNode,
    /// The reference's own context, whose enabled URI types gate the read.
    prefs: *mut XmlSecTransformCtx,
}

/// The external resources the context's `SignedInfo` references name, and
/// its Manifest references' when `manifests`, one per reference: one URI
/// names a different resource under a different XML Base, so references are
/// told apart only by the key each resolves to; `None` after a report.
///
/// # Safety
/// The context's reference lists hold read reference contexts.
unsafe fn pending_resources(
    ctx: &mut XmlSecDSigCtx,
    manifests: bool,
) -> Option<Vec<PendingResource>> {
    let mut pending: Vec<PendingResource> = Vec::new();
    let lists = [
        &raw mut ctx.signed_info_references,
        &raw mut ctx.manifest_references,
    ];
    for list in &lists[..if manifests { 2 } else { 1 }] {
        // SAFETY: the context's own lists of reference contexts.
        for reference in unsafe { references(*list) } {
            // SAFETY: the reference's URI copy and its `Reference` element.
            let Some(uri) = (unsafe { super::super::tree::c_text(reference.uri) }) else {
                continue;
            };
            if uri.is_empty() || uri.starts_with('#') {
                continue;
            }
            let element = reference.reserved0.cast::<XmlNode>();
            let Some(origin) = external_of(element) else {
                errors::internal(
                    here!("xmlSecTransformCtxUriExecute"),
                    std::ptr::null(),
                    c"node identity",
                );
                return None;
            };
            pending.push(PendingResource {
                origin,
                uri: uri.to_owned(),
                element,
                prefs: &raw mut reference.transform_ctx,
            });
        }
    }
    Some(pending)
}

/// Reads `resource` through the caller's input callbacks under `scope`.
///
/// The callbacks are asked for the URI as the element writes it, not as XML
/// Base resolves it: libxmlsec1 opens `ctx->uri` as copied from the
/// attribute (`xmlSecTransformCtxSetUri`), so callbacks written for it match
/// those names. The core finds the octets under the URI each element
/// resolves to, so references whose URIs resolve to one key (`./payload`
/// beside `payload`) name one resource (RFC 3986 section 6) and share the
/// octets read for the first of them.
///
/// # Safety
/// `resource` names live elements and contexts of `doc`.
unsafe fn read_pending(
    resource: &PendingResource,
    doc: *mut XmlDoc,
    scope: &mut ResourceScope<'_>,
) -> Option<Vec<u8>> {
    // SAFETY: by the caller's contract.
    unsafe {
        read_resource(
            resource.prefs,
            resource.uri.as_bytes(),
            resource.element,
            doc,
            scope,
        )
    }
}

/// The key each resource of `pending` resolves to in the document of `node`,
/// so references whose URIs resolve to one key read their resource once and
/// a resource the caller `supplied` is not read; none for a single resource
/// of a context without supplied bytes, which needs no keys. `Err` after a
/// report.
fn shared_resource_keys(
    node: *mut XmlNode,
    policy: &SigningPolicy,
    pending: &[PendingResource],
    supplied: bool,
) -> Result<Option<Vec<String>>, ()> {
    if pending.is_empty() || pending.len() < 2 && !supplied {
        return Ok(None);
    }
    let resolved = xml_sec_libxml2::document::with_document(node, policy, |document, _| {
        resource_keys(
            document,
            pending
                .iter()
                .map(|resource| (resource.origin, resource.uri.as_str())),
            &policy.resources,
        )
    });
    match resolved {
        Ok(Ok(keys)) => Ok(Some(keys)),
        Ok(Err(error)) => Err(error),
        Err(error) => Err(error.to_string()),
    }
    .map_err(|error| {
        errors::internal_with(
            here!("xmlSecTransformCtxUriExecute"),
            std::ptr::null(),
            c"resource keys",
            &error,
        );
    })
}

/// Every resource of `pending` read under the operation `scope`, one
/// allowance across them all, as signing digests each of them; `None` after
/// a report. With `keys`, the key each resolves to, a resource two
/// references name is read once, for the first of them, and a resource
/// whose key the caller `supplied` bytes for is not read. The core reserves
/// what is read and supplied from its total before any stylesheet reads.
///
/// # Safety
/// As for [`read_pending`].
unsafe fn read_all(
    pending: Vec<PendingResource>,
    keys: Option<Vec<String>>,
    supplied: Option<&super::super::resources::Supplied>,
    doc: *mut XmlDoc,
    scope: &mut ResourceScope<'_>,
) -> Option<ReadResources> {
    let mut resources = ReadResources::default();
    let mut read = std::collections::BTreeSet::new();
    let mut keys = keys.map(Vec::into_iter);
    for resource in pending {
        if let Some(key) = keys.as_mut().and_then(Iterator::next)
            && (supplied.is_some_and(|supplied| supplied.contains_key(&key)) || !read.insert(key))
        {
            continue;
        }
        // SAFETY: by the caller's contract.
        let bytes = unsafe { read_pending(&resource, doc, scope) }?;
        resources.push(resource.origin, resource.uri, bytes);
    }
    Some(resources)
}

/// libxmlsec1's `xmlSecDSigCtxProcessSignedInfoNode`: the canonicalization
/// and signature methods, the kept pre-signature buffer and the first
/// `Reference`.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_signed_info(ctx: &mut XmlSecDSigCtx, node: *mut XmlNode) -> Option<*mut XmlNode> {
    let here = here!("xmlSecDSigCtxProcessSignedInfoNode");
    let transforms = &raw mut ctx.transform_ctx;
    // SAFETY: live nodes and the context's own transform context.
    unsafe {
        let mut cur = first_element(node);
        if is(cur, name!(xmlSecNodeCanonicalizationMethod)) {
            ctx.c14n_method = xmlSecTransformCtxNodeRead(transforms, cur, USAGE_C14N_METHOD);
            if ctx.c14n_method.is_null() {
                errors::internal_with(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxNodeRead",
                    "node=CanonicalizationMethod",
                );
                return None;
            }
            cur = next_element(cur);
        } else {
            // Departure: libxmlsec1 falls back to `defC14NMethodId`. SignedInfo
            // requires its CanonicalizationMethod (XMLDSig 1.1 section 4.4), and
            // the core signs and verifies the element as written.
            errors::invalid_node(here, cur, "CanonicalizationMethod", std::ptr::null());
            return None;
        }
        if ctx.flags & FLAGS_STORE_SIGNATURE != 0 {
            ctx.pre_sign_mem_buf_method =
                xmlSecTransformCtxCreateAndAppend(transforms, xmlSecTransformMemBufGetKlass());
            if ctx.pre_sign_mem_buf_method.is_null() {
                errors::internal(
                    here,
                    c"membuf-transform".as_ptr(),
                    c"xmlSecTransformCtxCreateAndAppend",
                );
                return None;
            }
        }
        if is(cur, name!(xmlSecNodeSignatureMethod)) {
            ctx.sign_method = xmlSecTransformCtxNodeRead(transforms, cur, USAGE_SIGNATURE_METHOD);
            if ctx.sign_method.is_null() {
                errors::internal(
                    here,
                    c"SignatureMethod".as_ptr(),
                    c"xmlSecTransformCtxNodeRead",
                );
                return None;
            }
            cur = next_element(cur);
        } else {
            // Departure: no `defSignMethodId` fallback; SignedInfo requires its
            // SignatureMethod (XMLDSig 1.1 section 4.4).
            errors::invalid_node(here, cur, "SignatureMethod", std::ptr::null());
            return None;
        }
        (*ctx.c14n_method).operation = ctx.operation;
        (*ctx.sign_method).operation = ctx.operation;
        let first = cur;
        let mut count = 0_usize;
        while is(cur, name!(xmlSecNodeReference)) {
            count += 1;
            cur = next_element(cur);
        }
        if count == 0 {
            errors::other(here, errors::R_DSIG_NO_REFERENCES, std::ptr::null(), None);
            return None;
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return None;
        }
        Some(first)
    }
}

/// The resource ceilings of the context's operation in the revision `pinned`.
fn operation_resources<'p>(ctx: &XmlSecDSigCtx, pinned: &'p Pinned) -> &'p ResourcePolicy {
    pinned
        .of(operation_side(ctx.operation).unwrap_or(Side::Verify))
        .resources()
}

/// libxmlsec1's `xmlSecDSigCtxProcessKeyInfoNode`: the key the signature
/// method requires, looked up under the operation's revision `pinned`, set on
/// the method, and written to `KeyInfo` when signing, each as a part of the
/// operation.
///
/// # Safety
/// `node` is null or a live node.
unsafe fn read_key(ctx: &mut XmlSecDSigCtx, node: *mut XmlNode, pinned: &Pinned) -> c_int {
    let here = here!("xmlSecDSigCtxProcessKeyInfoNode");
    let method = ctx.sign_method;
    // SAFETY: the context's method, its read context and the caller's node.
    unsafe {
        let name = (*(*method).id).name.cast();
        if xmlSecTransformSetKeyReq(method, &raw mut ctx.key_info_read_ctx.key_req) < 0 {
            errors::internal(here, name, c"xmlSecTransformSetKeyReq");
            return -1;
        }
        let read = &raw mut ctx.key_info_read_ctx;
        if ctx.sign_key.is_null() {
            // The KeyInfo the lookup reads is part of this operation: it runs
            // under the revision the operation began with and counts on from
            // what the operation spent.
            let _read_pin = SlotPin::hold_pinned(
                &raw mut (*read).reserved0,
                pinned.clone(),
                run_spent(&raw mut ctx.transform_ctx),
                run_budget(&raw mut ctx.transform_ctx)
                    .key_candidates
                    .within(operation_resources(ctx, pinned).max_key_candidates),
            );
            let mngr = ctx.key_info_read_ctx.keys_mngr;
            if let Some(get_key) = mngr.as_ref().and_then(|mngr| mngr.get_key) {
                ctx.sign_key = get_key(node, read);
            }
            if !charge_key_info(
                &raw mut ctx.transform_ctx,
                (*read).reserved0,
                operation_resources(ctx, pinned),
                here,
            ) {
                return -1;
            }
        }
        if ctx.sign_key.is_null()
            // `xmlSecKeyMatch` is tri-state: only 1 is a match.
            || xmlSecKeyMatch(ctx.sign_key, std::ptr::null(), &raw mut (*read).key_req) != 1
        {
            errors::other(here, errors::R_KEY_NOT_FOUND, std::ptr::null(), None);
            mark_failed(ctx, FAILURE_KEY_NOT_FOUND);
            return -1;
        }
        if xmlSecTransformSetKey(method, ctx.sign_key.cast()) < 0 {
            errors::internal(here, name, c"xmlSecTransformSetKey");
            return -1;
        }
        if !node.is_null() && ctx.operation == OPERATION_SIGN {
            // The KeyInfo signing writes is part of this operation too.
            let write = &raw mut ctx.key_info_write_ctx;
            let _write_pin = SlotPin::hold_pinned(
                &raw mut (*write).reserved0,
                pinned.clone(),
                run_spent(&raw mut ctx.transform_ctx),
                run_budget(&raw mut ctx.transform_ctx)
                    .key_candidates
                    .within(operation_resources(ctx, pinned).max_key_candidates),
            );
            if xmlSecKeyInfoNodeWrite(node, ctx.sign_key, write) < 0
                || !charge_key_info(
                    &raw mut ctx.transform_ctx,
                    (*write).reserved0,
                    operation_resources(ctx, pinned),
                    here,
                )
            {
                errors::internal(here, std::ptr::null(), c"xmlSecKeyInfoNodeWrite");
                return -1;
            }
        }
    }
    0
}

/// libxmlsec1's `xmlSecDSigCtxProcessObjectNode`: the `Manifest` children of
/// an `Object`.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_object(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    operation: (&ResourcePolicy, &Pinned),
) -> c_int {
    let here = here!("xmlSecDSigCtxProcessObjectNode");
    // SAFETY: live nodes.
    unsafe {
        let mut cur = first_element(node);
        while !cur.is_null() {
            if is(cur, name!(xmlSecNodeManifest)) && read_manifest(ctx, cur, operation) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecDSigCtxProcessManifestNode");
                return -1;
            }
            cur = next_element(cur);
        }
    }
    0
}

/// libxmlsec1's `xmlSecDSigCtxProcessManifestNode`: one reference context
/// per `Reference` of a `Manifest`.
///
/// # Safety
/// `node` is a live node.
unsafe fn read_manifest(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    operation: (&ResourcePolicy, &Pinned),
) -> c_int {
    let here = here!("xmlSecDSigCtxProcessManifestNode");
    let list = &raw mut ctx.manifest_references;
    // SAFETY: live nodes and the context's own list.
    unsafe {
        let mut cur = first_element(node);
        let mut count = 0_usize;
        while is(cur, name!(xmlSecNodeReference)) {
            if add_reference(ctx, list, (ORIGIN_MANIFEST, operation), cur).is_null() {
                return -1;
            }
            count += 1;
            cur = next_element(cur);
        }
        if count == 0 {
            errors::other(here, errors::R_DSIG_NO_REFERENCES, std::ptr::null(), None);
            return -1;
        }
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return -1;
        }
    }
    0
}

/// libxmlsec1's `xmlSecDSigCtxProcessReferences`, reading each `Reference`
/// of `SignedInfo` into its context.
///
/// # Safety
/// `first` is a live node.
unsafe fn read_references(
    ctx: &mut XmlSecDSigCtx,
    first: *mut XmlNode,
    operation: (&ResourcePolicy, &Pinned),
) -> c_int {
    let here = here!("xmlSecDSigCtxProcessReferences");
    let list = &raw mut ctx.signed_info_references;
    // SAFETY: the context's own list, empty before.
    if unsafe { xmlSecPtrListGetSize(list) } != 0 {
        errors::assertion(
            here,
            c"xmlSecPtrListGetSize(&(dsigCtx->signedInfoReferences)) == 0",
        );
        return -1;
    }
    let mut cur = first;
    while !cur.is_null() {
        // SAFETY: live nodes.
        unsafe {
            if !is(cur, name!(xmlSecNodeReference)) {
                errors::invalid_node(here, cur, "Reference", std::ptr::null());
                return -1;
            }
            if add_reference(ctx, list, (ORIGIN_SIGNED_INFO, operation), cur).is_null() {
                return -1;
            }
            cur = next_element(cur);
        }
    }
    0
}

/// A new reference context of `origin` for the `Reference` element `node`,
/// added to `list` and read under the operation's revision `pinned`; null
/// after a report. The operation's `max_references`, narrowed by what the
/// context's `maxReferences` has left ([`policies_for`]), bounds the contexts
/// of `SignedInfo` and its Manifests together, checked before another is made.
///
/// # Safety
/// `list` is one of the context's reference lists; `node` a live node.
unsafe fn add_reference(
    ctx: &mut XmlSecDSigCtx,
    list: *mut super::XmlSecPtrList,
    (origin, (resources, pinned)): (c_int, (&ResourcePolicy, &Pinned)),
    node: *mut XmlNode,
) -> *mut XmlSecDSigReferenceCtx {
    let here = here!("xmlSecDSigCtxProcessReferences");
    // SAFETY: the context outlives its references; the list owns them.
    unsafe {
        // Each list holds at most `max_references` contexts, so the sum
        // cannot overflow.
        let held = xmlSecPtrListGetSize(&raw mut ctx.signed_info_references)
            + xmlSecPtrListGetSize(&raw mut ctx.manifest_references);
        // The caller may set both members to any value; the count wraps as
        // libxmlsec1's `xmlSecSize` does.
        let count = ctx.cur_references.wrapping_add(1);
        if resources.validate_reference_count(held + 1).is_err() {
            // The refusal is reported as the limit that is spent: the
            // context's own with libxmlsec1's reason and count, or the policy's.
            if ctx.max_references != 0 && ctx.cur_references >= ctx.max_references {
                errors::report(
                    here,
                    c"Reference".as_ptr(),
                    std::ptr::null(),
                    errors::R_MAX_REFERENCES,
                    &format!("cur={count};max={}", ctx.max_references),
                );
            } else {
                errors::limit_exceeded(
                    here,
                    std::ptr::null(),
                    "max_references",
                    resources.max_references,
                );
            }
            return std::ptr::null_mut();
        }
        ctx.cur_references = count;
        let reference = xmlSecDSigReferenceCtxCreate(ctx, origin);
        if reference.is_null() {
            errors::internal(here, std::ptr::null(), c"xmlSecDSigReferenceCtxCreate");
            return reference;
        }
        if xmlSecPtrListAdd(list, reference.cast()) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecPtrListAdd");
            xmlSecDSigReferenceCtxDestroy(reference);
            return std::ptr::null_mut();
        }
        // The reference's chain is a part of the operation: a republish
        // while the key was looked up, before the references are read, does
        // not reach it.
        super::super::transforms::ctx::pin_run(&raw mut (*reference).transform_ctx, pinned);
        let parent = ParentSettings {
            flags: ctx.flags,
            operation: ctx.operation,
            default_digest: std::ptr::null(),
        };
        if read_reference(&mut *reference, node, &parent).is_none() {
            errors::internal(
                here,
                c"Reference".as_ptr(),
                c"xmlSecDSigReferenceCtxProcessNode",
            );
            return std::ptr::null_mut();
        }
        reference
    }
}

/// What reading a `Reference` leaves to run: its `DigestValue` element.
struct ReadReference {
    digest_value: *mut XmlNode,
}

/// The parent's settings a reference is read with, taken by the caller,
/// which holds the parent, rather than through the reference's pointer to
/// it.
struct ParentSettings {
    flags: std::ffi::c_uint,
    operation: c_int,
    /// The digest method of a `Reference` that names none; null where one is
    /// required.
    default_digest: *const super::super::transforms::XmlSecTransformKlass,
}

/// The reading half of libxmlsec1's `xmlSecDSigReferenceCtxProcessNode`,
/// for a reference of a context with `parent`'s settings: the attributes,
/// the start URI, the transforms, the kept pre-digest buffer and the digest
/// method. The `Reference` element is kept in the context's `reserved0` to
/// match the core's result to it.
///
/// # Safety
/// `node` is a live node; a default digest is null or a klass.
unsafe fn read_reference(
    reference: &mut XmlSecDSigReferenceCtx,
    node: *mut XmlNode,
    parent: &ParentSettings,
) -> Option<ReadReference> {
    let (flags, operation) = (parent.flags, parent.operation);
    let here = here!("xmlSecDSigReferenceCtxProcessNode");
    if !reference.digest_method.is_null() || !reference.pre_digest_mem_buf_method.is_null() {
        errors::assertion(here, c"dsigRefCtx->digestMethod == NULL");
        return None;
    }
    let transforms = &raw mut reference.transform_ctx;
    reference.reserved0 = node.cast::<c_void>();
    reference.uri = attribute(node, "URI");
    reference.id = attribute(node, "Id");
    reference.type_ = attribute(node, "Type");
    // SAFETY: live nodes and the reference's own transform context.
    unsafe {
        // The operation is known before any transform is read, so the
        // Reference's transforms are read under its side's limits, not under
        // the largest of any side's, which bound a chain naming no operation.
        let side = if operation == OPERATION_VERIFY {
            Some(Side::Verify)
        } else {
            operation_side(operation)
        };
        if let Some(side) = side {
            serve_side(transforms, side);
        }
        if xmlSecTransformCtxSetUri(transforms, reference.uri, node) < 0 {
            let uri = super::super::tree::c_text(reference.uri).unwrap_or("NULL");
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformCtxSetUri",
                &format!("uri={uri}"),
            );
            return None;
        }
        let mut cur = first_element(node);
        if is(cur, name!(xmlSecNodeTransforms)) {
            if xmlSecTransformCtxNodesListRead(transforms, cur, USAGE_DSIG_TRANSFORM) < 0 {
                errors::internal_with(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxNodesListRead",
                    "node=Transforms",
                );
                return None;
            }
            cur = next_element(cur);
        }
        let store = match reference.origin {
            ORIGIN_SIGNED_INFO => flags & FLAGS_STORE_SIGNEDINFO_REFERENCES != 0,
            _ => flags & FLAGS_STORE_MANIFEST_REFERENCES != 0,
        };
        if store {
            reference.pre_digest_mem_buf_method =
                xmlSecTransformCtxCreateAndAppend(transforms, xmlSecTransformMemBufGetKlass());
            if reference.pre_digest_mem_buf_method.is_null() {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCreateAndAppend(xmlSecTransformMemBufId)",
                );
                return None;
            }
        }
        if is(cur, name!(xmlSecNodeDigestMethod)) {
            reference.digest_method =
                xmlSecTransformCtxNodeRead(transforms, cur, USAGE_DIGEST_METHOD);
            if reference.digest_method.is_null() {
                errors::internal(
                    here,
                    c"DigestMethod".as_ptr(),
                    c"xmlSecTransformCtxNodeRead",
                );
                return None;
            }
            cur = next_element(cur);
        } else if !parent.default_digest.is_null() {
            // A Reference processed on its own takes the context's
            // `defDigestMethodId`, as libxmlsec1's does.
            reference.digest_method =
                xmlSecTransformCtxCreateAndAppend(transforms, parent.default_digest);
            if reference.digest_method.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCreateAndAppend");
                return None;
            }
        } else {
            // A signature's Reference requires its DigestMethod (XMLDSig 1.1
            // section 4.4.3), which the core reads from the document.
            errors::invalid_node(here, cur, "DigestMethod", std::ptr::null());
            return None;
        }
        (*reference.digest_method).operation = operation;
        if !is(cur, name!(xmlSecNodeDigestValue)) {
            errors::invalid_node(here, cur, "DigestValue", std::ptr::null());
            return None;
        }
        let digest_value = cur;
        cur = next_element(cur);
        if !cur.is_null() {
            errors::unexpected_node(here, cur, std::ptr::null());
            return None;
        }
        Some(ReadReference { digest_value })
    }
}

/// `xmlSecDSigReferenceCtxProcessNode` called by an application on its own:
/// the reference is read and its chain run through the transform context,
/// as a standalone chain runs, then its digest written or checked.
///
/// # Safety
/// `node` is a live node.
pub(super) unsafe fn reference_node(
    reference: &mut XmlSecDSigReferenceCtx,
    node: *mut XmlNode,
) -> c_int {
    let here = here!("xmlSecDSigReferenceCtxProcessNode");
    // SAFETY: the reference's parent outlives it; an application calls this
    // with no borrow of the parent live.
    let Some(parent) = (unsafe { reference.dsig_ctx.as_ref() }) else {
        errors::assertion(here, c"dsigRefCtx->dsigCtx != NULL");
        return -1;
    };
    let parent = ParentSettings {
        flags: parent.flags,
        operation: parent.operation,
        default_digest: parent.def_digest_method_id,
    };
    let operation = parent.operation;
    // SAFETY: a live node; the context's default is null or a klass.
    let Some(read) = (unsafe { read_reference(reference, node, &parent) }) else {
        return -1;
    };
    let transforms = &raw mut reference.transform_ctx;
    // SAFETY: the reference's own transform context and live nodes.
    unsafe {
        if operation == OPERATION_SIGN {
            let encode =
                xmlSecTransformCtxCreateAndAppend(transforms, xmlSecTransformBase64GetKlass());
            if encode.is_null() {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCreateAndAppend");
                return -1;
            }
            (*encode).operation = OPERATION_ENCODE;
        }
        if xmlSecTransformCtxExecute(transforms, xsNodeGetDoc(node)) < 0 {
            errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxExecute");
            return -1;
        }
        reference.result = reference.transform_ctx.result;
        if operation == OPERATION_SIGN {
            let Some(value) = buffer_text(reference.result) else {
                errors::other(here, errors::R_INVALID_RESULT, std::ptr::null(), None);
                return -1;
            };
            if nodes::set_content(read.digest_value, &value).is_err() {
                errors::xml_failed_at(here, read.digest_value, c"xmlNodeSetContentLen");
                return -1;
            }
            reference.status = STATUS_SUCCEEDED;
        } else {
            if xmlSecTransformVerifyNodeContent(
                reference.digest_method,
                read.digest_value,
                transforms,
            ) < 0
            {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformVerifyNodeContent");
                return -1;
            }
            reference.status = if (*reference.digest_method).status == STATUS_OK {
                STATUS_SUCCEEDED
            } else {
                STATUS_INVALID
            };
        }
    }
    0
}

/// The text of `buffer`, `None` for a null or empty one.
///
/// # Safety
/// `buffer` is null or a buffer.
unsafe fn buffer_text(buffer: *mut XmlSecBuffer) -> Option<String> {
    // SAFETY: by the caller's contract.
    unsafe {
        if buffer.is_null() || xmlSecBufferGetData(buffer).is_null() {
            return None;
        }
        let bytes =
            std::slice::from_raw_parts(xmlSecBufferGetData(buffer), xmlSecBufferGetSize(buffer));
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// The algorithm of the context's signature method.
///
/// # Safety
/// The method is set.
unsafe fn algorithm(ctx: &XmlSecDSigCtx) -> Option<SignatureAlgorithm> {
    // SAFETY: a set method's klass outlives it.
    let href = unsafe { super::super::tree::c_text((*(*ctx.sign_method).id).href) }?;
    SignatureAlgorithm::from_uri(href)
}

/// The secret of an HMAC key: its binary value.
///
/// # Safety
/// `key` is a key.
unsafe fn secret(key: *mut XmlSecKey) -> Option<Vec<u8>> {
    // SAFETY: by the caller's contract; a buffer of a binary value.
    unsafe {
        let buffer = xmlSecKeyDataBinaryValueGetBuffer(xmlSecKeyGetValue(key));
        if buffer.is_null() || xmlSecBufferGetData(buffer).is_null() {
            return None;
        }
        Some(
            std::slice::from_raw_parts(xmlSecBufferGetData(buffer), xmlSecBufferGetSize(buffer))
                .to_vec(),
        )
    }
}

/// The verification key of `key` for `algorithm`.
///
/// # Safety
/// `key` is a key that matched the method's requirements.
unsafe fn verifying_key(
    key: *mut XmlSecKey,
    algorithm: SignatureAlgorithm,
) -> Option<Box<dyn VerifyingKey>> {
    if algorithm.hmac_output_bits().is_some() {
        // SAFETY: by the caller's contract.
        let secret = unsafe { secret(key) }?;
        return HmacVerificationKey::new(secret)
            .ok()
            .map(|key| Box::new(key) as Box<dyn VerifyingKey>);
    }
    // SAFETY: by the caller's contract.
    let spki = unsafe { public_spki(xmlSecKeyGetValue(key)) }?;
    Some(Box::new(VerificationKey {
        algorithm,
        public_key_bytes: spki,
        certificate_der: None,
        name: None,
    }))
}

/// The signing key of `key` for `algorithm` under `policy`.
///
/// # Safety
/// `key` is a key that matched the method's requirements.
unsafe fn signer(
    key: *mut XmlSecKey,
    algorithm: SignatureAlgorithm,
    policy: &SigningPolicy,
) -> Result<Box<dyn SigningKey + Send + Sync>, String> {
    if algorithm.hmac_output_bits().is_some() {
        // SAFETY: by the caller's contract.
        let secret = unsafe { secret(key) }.ok_or("the key holds no secret")?;
        return HmacSigningKey::new(secret)
            .map(|key| Box::new(key) as Box<dyn SigningKey + Send + Sync>)
            .map_err(|error| error.to_string());
    }
    // SAFETY: by the caller's contract.
    let private =
        unsafe { private_pkcs8(xmlSecKeyGetValue(key)) }.ok_or("the key holds no private key")?;
    signing_key(policy, algorithm, private)
}

/// The tree node `node` is, as the core's documents of its tree name it. A
/// lent tree refuses its handles, so this is read before lending it.
fn external_of(node: *mut XmlNode) -> Option<ExternalNode> {
    nodes::tree_node(node).map(|(_, tree_node)| ExternalNode::from(tree_node))
}

/// The identity of the tree node `external` in `document`, a tree-backed
/// document of its tree.
fn identity_in(document: &XmlDocument, external: ExternalNode) -> Option<xml_sec::NodeIdentity> {
    document.with_view(|view| {
        let found = view.node_of_external(external)?;
        view.identity_of(found).ok()
    })
}

/// Runs the core verification of the `Signature` element `node` under
/// `policy` of the revision `pinned`, and reports its outcome in the
/// contexts. Each `pending` resource is read through the caller's input
/// callbacks only when the core dereferences it, after the `SignatureValue`
/// verified, so a forged signature makes the callbacks open nothing.
///
/// # Safety
/// `node` is a live node; the context's method and key are set; `pending`
/// names live elements and contexts of `node`'s document.
unsafe fn run_verification(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    pinned: &Pinned,
    policy: Arc<VerificationPolicy>,
    pending: &[PendingResource],
) -> c_int {
    let here = here!("xmlSecDSigCtxVerify");
    // SAFETY: the method was read.
    let Some(algorithm) = (unsafe { algorithm(ctx) }) else {
        errors::internal(here, std::ptr::null(), c"SignatureAlgorithm::from_uri");
        return -1;
    };
    // SAFETY: the key matched the method's requirements.
    let Some(key) = (unsafe { verifying_key(ctx.sign_key, algorithm) }) else {
        errors::internal(here, std::ptr::null(), c"xmlSecKeyGetValue");
        return -1;
    };
    let (document, _) = match xml_sec_libxml2::document::snapshot(node, &*policy) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xmlSecDSigCtxVerify",
                &error.to_string(),
            );
            return -1;
        }
    };
    let Some(signature) = external_of(node).and_then(|external| identity_in(&document, external))
    else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return -1;
    };
    let keys = match resource_keys(
        &document,
        pending
            .iter()
            .map(|resource| (resource.origin, resource.uri.as_str())),
        &policy.resources,
    ) {
        Ok(keys) => keys,
        Err(error) => {
            errors::invalid_data(here, std::ptr::null(), &error);
            return -1;
        }
    };
    // Read for the whole verification: a callback adding bytes to the
    // context is refused until it ends.
    // SAFETY: the context's own supplied slot.
    let reading =
        unsafe { super::super::resources::supplied(ctx.key_info_write_ctx.key_req.reserved2) };
    // Every read of the operation shares one allowance, the key's included.
    // SAFETY: the context's own transform context.
    let spent = unsafe { external_spent(&raw mut ctx.transform_ctx) };
    let reads = ReferenceReads {
        // SAFETY: a live node.
        doc: unsafe { xsNodeGetDoc(node) },
        pinned,
        pending,
        keys: &keys,
        // The ceiling the read's scope enforces: the pinned operation's, not
        // the core's policy, which the KeyInfo read's octets already narrowed.
        total: pinned
            .of(Side::Verify)
            .resources()
            .max_external_resource_total_bytes,
        spent: std::cell::Cell::new(spent),
        ended: Arc::default(),
    };
    let fetch = |key: &str, most: usize| {
        // Bytes the caller supplied stand in for the input callbacks; the
        // core charges them as it charges every external resource.
        if let Some(bytes) = reading.as_ref().and_then(|reading| reading.map().get(key)) {
            return Ok(ReferenceReads::supplied(bytes, most));
        }
        // SAFETY: by the contract of `run_verification`.
        unsafe { reads.fetch(key, most) }
    };
    let resources = LazyExternalResources::new(keys.iter().cloned(), &fetch);
    // The bytes added to the context are the operation's input from its
    // start: the core reserves them before a stylesheet reads, except those
    // the operation's KeyInfo reads already took and charged.
    // SAFETY: the context's own transform context, whose operation holds the
    // reservation while it runs.
    let earlier = unsafe {
        crate::ffi::transforms::ctx::earlier_supplied_reservation(&raw mut ctx.transform_ctx)
    };
    let resources = match (reading.as_ref(), earlier) {
        (Some(reading), Some(earlier)) => resources
            .with_supplied(reading.map())
            .with_supplied_read_in(earlier),
        (Some(reading), None) => resources.with_supplied(reading.map()),
        (None, _) => resources,
    };
    let request = (key.as_ref(), signature, &resources);
    // SAFETY: the context's own state, read from this tree; the verification
    // holds `reading` while it runs.
    let outcome = unsafe {
        verify_with(
            ctx,
            &document,
            policy,
            request,
            (reading.as_ref(), spent.reads_ended, &reads.ended),
        )
    };
    let result = match outcome {
        Ok(result) => result,
        Err(error) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_XMLSEC_FAILED,
                &error.to_string(),
            );
            return -1;
        }
    };
    if reads.refused() {
        // The refusal was reported when the reader hit the limit; as in
        // libxmlsec1, a Reference read past it fails the operation.
        return -1;
    }
    // SAFETY: the context's lists and buffers.
    unsafe { report_verification(ctx, &document, &result) }
}

/// The verification's reads of its pending References through the input
/// callbacks, within the operation's one allowance.
struct ReferenceReads<'a> {
    doc: *mut XmlDoc,
    pinned: &'a Pinned,
    pending: &'a [PendingResource],
    keys: &'a [String],
    /// The pinned operation's external-resource total.
    total: usize,
    spent: std::cell::Cell<Spent>,
    /// Set when a context limit refuses a read here, which ends the
    /// operation's stylesheet reads too.
    ended: Arc<std::sync::atomic::AtomicBool>,
}

impl ReferenceReads<'_> {
    /// The bytes the caller supplied for a Reference the core offers `most`
    /// octets: one octet past them is enough for the core to refuse the
    /// resource, so the rest is not copied.
    fn supplied(bytes: &[u8], most: usize) -> Vec<u8> {
        let end = most
            .checked_add(1)
            .map_or(bytes.len(), |past| past.min(bytes.len()));
        bytes[..end].to_vec()
    }

    /// Reads the pending resource `key` when the core offers it `most`
    /// octets, which hold the per-resource and document limits and the
    /// core's remainder of the total; a failed read reports the octets it
    /// transferred, which the core charges. The read's scope starts as if
    /// the rest of the total were spent, then the counter keeps only what
    /// it took.
    ///
    /// # Safety
    /// As `run_verification`.
    unsafe fn fetch(&self, key: &str, most: usize) -> Result<Vec<u8>, usize> {
        let Some((resource, _)) = self
            .pending
            .iter()
            .zip(self.keys)
            .find(|(_, resource_key)| *resource_key == key)
        else {
            return Err(0);
        };
        let counted = self.spent.get();
        // A refusal recorded by an earlier Reference ends this read before it
        // starts: nothing is transferred, so the core is told nothing.
        if counted.refused_by.is_some() {
            return Err(0);
        }
        // The core's remainder is within the pinned total its policy was
        // narrowed from, so `most` never exceeds it.
        let start = self.total - most;
        let mut scope = ResourceScope::new(
            self.pinned,
            Side::Verify,
            Spent {
                external_resources: start,
                ..counted
            },
        );
        // SAFETY: by the contract of `run_verification`.
        let bytes = unsafe { read_pending(resource, self.doc, &mut scope) };
        // The read only adds to the counter it started from.
        let read = scope.spent.external_resources - start;
        self.spent.set(Spent {
            external_resources: counted.external_resources + read,
            ..scope.spent
        });
        match (bytes, scope.refused_by) {
            (Some(bytes), _) => Ok(bytes),
            // A limit narrower than the core's offer, the context's
            // `uriReadBytesLimit`, refused a chunk the callback transferred:
            // the core is told every octet transferred, that chunk included,
            // none when an earlier refusal stopped the read before the
            // callback ran, and the operation fails on the recorded refusal
            // once the core returns ([`Self::refused`]). A count past the
            // address space is past every limit.
            (None, Some(limit)) if limit.max < most => {
                // The core knows only a missing resource; the stylesheets'
                // source is told the reads ended.
                self.ended.store(true, std::sync::atomic::Ordering::Release);
                Err(read.saturating_add(scope.rejected))
            }
            // The reader stopped on an octet past the offer, which its count
            // leaves out: the core is told the transfer passed the offer, so
            // it refuses the resource for the limit. An offer of the largest
            // count is past every limit already.
            (None, Some(_)) => Err(most.saturating_add(1)),
            (None, None) => Err(read),
        }
    }

    /// Whether a limit of the reads refused one, which fails the operation
    /// whatever the core concluded without the resource.
    fn refused(&self) -> bool {
        self.spent.get().refused_by.is_some()
    }
}

/// Runs the core verification of `document` under `policy` with the key,
/// Signature and external resources of `request`, and the context's kept
/// inputs, caller klasses, decapsulated key and stylesheet resources.
///
/// # Safety
/// The context's reference contexts were read from `document`'s tree, which
/// stays readable; `reading` is held until the verification ends.
unsafe fn verify_with(
    ctx: &mut XmlSecDSigCtx,
    document: &XmlDocument,
    policy: Arc<VerificationPolicy>,
    (key, signature, resources): (
        &dyn VerifyingKey,
        xml_sec::NodeIdentity,
        &LazyExternalResources<'_>,
    ),
    (reading, ended, reads_stopped): (
        Option<&super::super::resources::Reading>,
        xml_sec::xmldsig::ReadsEnded,
        &Arc<std::sync::atomic::AtomicBool>,
    ),
) -> Result<VerifyResult, xml_sec::xmldsig::DsigError> {
    let kept = flagged_inputs(ctx.flags);
    // A key the KeyInfo read decapsulated is offered for its own
    // encapsulation alone.
    // SAFETY: the context's own read context and key.
    let established = unsafe { take_encapsulation(&raw mut ctx.key_info_read_ctx, ctx.sign_key) };
    // The snapshot leaves the tree readable, so each run of a caller klass
    // reads a fresh object from its element.
    // SAFETY: the context's own reference contexts, read from this tree.
    let callers = unsafe { KlassTransforms::reading(reference_chains(ctx)) };
    // A Reference read a context limit refused ends the stylesheets' reads.
    // SAFETY: used by this verification alone, which holds `reading`.
    let stylesheets = unsafe {
        crate::ffi::transforms::xslt::resources::source_reading_until(
            reading,
            Arc::clone(reads_stopped),
        )
    };
    // The verification's stylesheets count on from the XSLT work the
    // operation's KeyInfo read spent, kind by kind.
    // SAFETY: the context's own transform context.
    let xslt = unsafe { crate::ffi::transforms::ctx::run_spent(&raw mut ctx.transform_ctx) }.xslt;
    let mut context = VerifyContext::new()
        .shared_policy(policy)
        .key(key)
        .signature(signature)
        .lazy_external_resources(resources)
        .stylesheet_resources(&stylesheets)
        // How the operation's KeyInfo read ended its reads carries on here.
        .reads_ended(ended)
        .xslt_spent(xslt)
        .keep_inputs(kept);
    if !callers.is_empty() {
        context = context.caller_transforms(&callers);
    }
    if let Some((algorithm, ciphertext)) = &established {
        context = context.established_encapsulation(EstablishedEncapsulation {
            algorithm: *algorithm,
            ciphertext,
        });
    }
    context.verify_document(document)
}

/// The inputs a verification keeps for the context's storage `flags`: each
/// flag keeps its own, and only those count against the operation's
/// canonicalized-bytes limit.
fn flagged_inputs(flags: std::ffi::c_uint) -> KeptInputs {
    let mut kept = KeptInputs::NONE;
    if flags & FLAGS_STORE_SIGNATURE != 0 {
        kept = kept.with_signed_info();
    }
    if flags & FLAGS_STORE_SIGNEDINFO_REFERENCES != 0 {
        kept = kept.with_signed_info_references();
    }
    if flags & FLAGS_STORE_MANIFEST_REFERENCES != 0 {
        kept = kept.with_manifest_references();
    }
    kept
}

/// The context's status, failure reason, reference statuses and kept
/// buffers from the core's `result`.
///
/// # Safety
/// The context's reference lists hold the references read for `result`.
unsafe fn report_verification(
    ctx: &mut XmlSecDSigCtx,
    document: &XmlDocument,
    result: &VerifyResult,
) -> c_int {
    // SAFETY: the context's own lists of reference contexts.
    let kept = unsafe {
        let mut kept = true;
        let list = &raw mut ctx.signed_info_references;
        for (index, outcome) in result.signed_info_references.iter().enumerate() {
            let reference = xmlSecPtrListGetItem(list, index).cast::<XmlSecDSigReferenceCtx>();
            if let Some(reference) = reference.as_mut() {
                kept &= apply_reference(reference, outcome);
            }
        }
        let list = &raw mut ctx.manifest_references;
        for outcome in &result.manifest_references {
            if let Some(reference) = manifest_reference(list, document, outcome) {
                kept &= apply_reference(&mut *reference, outcome);
            }
        }
        if ctx.flags & FLAGS_STORE_SIGNATURE != 0
            && let Some(signed_info) = result.canonicalized_signed_info.as_deref()
        {
            kept &= keep(
                xmlSecTransformMemBufGetBuffer(ctx.pre_sign_mem_buf_method),
                signed_info,
            );
        }
        kept
    };
    // A buffer the caller asked for and cannot have fails the operation.
    if !kept {
        return -1;
    }
    // A mismatch is reported as libxmlsec1's verifying transforms report it,
    // with the method's name: a digest's as invalid data, a signature's as
    // data that does not match.
    let here = here!("xmlSecDSigCtxVerify");
    for outcome in &result.signed_info_references {
        if matches!(
            outcome.status,
            DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch { .. })
        ) {
            errors::other(
                here,
                errors::R_INVALID_DATA,
                std::ptr::null(),
                Some("data and digest do not match"),
            );
        }
    }
    match result.status {
        DsigStatus::Valid => ctx.status = STATUS_SUCCEEDED,
        DsigStatus::Invalid(FailureReason::SignatureMismatch) => {
            errors::other(
                here,
                errors::R_DATA_NOT_MATCH,
                std::ptr::null(),
                Some("signature verification failed"),
            );
            mark_failed(ctx, FAILURE_SIGNATURE);
        }
        DsigStatus::Invalid(FailureReason::KeyNotFound) => mark_failed(ctx, FAILURE_KEY_NOT_FOUND),
        DsigStatus::Invalid(_) => mark_failed(ctx, FAILURE_REFERENCE),
        // `NotProcessed` is never an overall status.
        _ => mark_failed(ctx, FAILURE_UNKNOWN),
    }
    0
}

/// The manifest reference context whose `Reference` element the core's
/// `outcome` is about.
///
/// # Safety
/// `list` holds reference contexts whose `reserved0` is their element.
unsafe fn manifest_reference(
    list: *mut super::XmlSecPtrList,
    document: &XmlDocument,
    outcome: &ReferenceResult,
) -> Option<*mut XmlSecDSigReferenceCtx> {
    let external = document.external_node(outcome.reference_identity?).ok()?;
    // SAFETY: by the caller's contract.
    unsafe {
        for index in 0..xmlSecPtrListGetSize(list) {
            let reference = xmlSecPtrListGetItem(list, index).cast::<XmlSecDSigReferenceCtx>();
            let Some(context) = reference.as_ref() else {
                continue;
            };
            let element = nodes::tree_node(context.reserved0.cast::<XmlNode>())
                .map(|(_, node)| ExternalNode::from(node));
            if element == Some(external) {
                return Some(reference);
            }
        }
    }
    None
}

/// A reference context's status and kept pre-digest bytes from the core's
/// `outcome`; false after a report when the bytes cannot be kept.
///
/// # Safety
/// The context's membuf, if any, is live.
#[must_use]
unsafe fn apply_reference(
    reference: &mut XmlSecDSigReferenceCtx,
    outcome: &ReferenceResult,
) -> bool {
    reference.status = match outcome.status {
        DsigStatus::Valid => STATUS_SUCCEEDED,
        DsigStatus::Invalid(_) => STATUS_INVALID,
        // `NotProcessed`: not dereferenced, the signature value did not verify.
        _ => STATUS_UNKNOWN,
    };
    // libxmlsec1's digest transform checks the value and outputs nothing, so
    // a reference that was verified leaves an empty buffer as its result.
    // SAFETY: the context's own transforms.
    if reference.status != STATUS_UNKNOWN && !unsafe { keep_reference_result(reference, &[]) } {
        return false;
    }
    match outcome.pre_digest_data.as_deref() {
        Some(bytes) if !reference.pre_digest_mem_buf_method.is_null() => {
            // SAFETY: the context's own membuf.
            unsafe {
                keep(
                    xmlSecTransformMemBufGetBuffer(reference.pre_digest_mem_buf_method),
                    bytes,
                )
            }
        }
        _ => true,
    }
}

/// Makes `bytes` the reference's `result`, as libxmlsec1 leaves the output
/// of its chain there: held by a memory buffer transform appended to the
/// reference's own chain, so the reference context owns and frees it.
///
/// # Safety
/// The reference's transform context is initialized.
#[must_use]
unsafe fn keep_reference_result(reference: &mut XmlSecDSigReferenceCtx, bytes: &[u8]) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        let holder = xmlSecTransformCtxCreateAndAppend(
            &raw mut reference.transform_ctx,
            xmlSecTransformMemBufGetKlass(),
        );
        if holder.is_null() {
            errors::internal(
                here!("xmlSecDSigCtxProcessSignatureNode"),
                std::ptr::null(),
                c"xmlSecTransformCtxCreateAndAppend",
            );
            return false;
        }
        let buffer = xmlSecTransformMemBufGetBuffer(holder);
        reference.result = buffer;
        keep(buffer, bytes)
    }
}

/// Puts `bytes` into the kept `buffer`; false after a report when it cannot,
/// which fails the operation rather than leaving a requested buffer empty.
///
/// # Safety
/// `buffer` is null or a membuf's buffer.
#[must_use]
unsafe fn keep(buffer: *mut XmlSecBuffer, bytes: &[u8]) -> bool {
    if buffer.is_null() {
        return true;
    }
    // SAFETY: by the caller's contract.
    if unsafe { xmlSecBufferSetData(buffer, bytes.as_ptr(), bytes.len()) } < 0 {
        errors::internal(
            here!("xmlSecDSigCtxProcessSignatureNode"),
            std::ptr::null(),
            c"xmlSecBufferSetData",
        );
        return false;
    }
    true
}

/// Reads the `Reference`s of the template `tmpl` into the context's lists,
/// its Manifests' when `manifests`, as signing reads them: each reference's
/// URI through the context's enabled reference URIs and its transforms
/// through the registered klasses. -1 after a report.
///
/// # Safety
/// `tmpl` is a live node; the context's lists are empty.
unsafe fn read_template_references(
    ctx: &mut XmlSecDSigCtx,
    tmpl: *mut XmlNode,
    operation: (&ResourcePolicy, &Pinned),
    manifests: ManifestProcessing,
) -> c_int {
    let here = here!("xmlSecDSigCtxProcessSignatureNode");
    // SAFETY: live nodes of the caller's tree.
    unsafe {
        if !is(tmpl, name!(xmlSecNodeSignature)) {
            errors::invalid_node(here, tmpl, "Signature", std::ptr::null());
            return -1;
        }
        // The template is walked as signing walks it: a child signing
        // refuses is refused before any Object after it is read.
        let Some((signed_info, _, _)) = walk_signature(ctx, tmpl, operation, manifests) else {
            return -1;
        };
        // The references follow SignedInfo's two method elements.
        let mut first = first_element(signed_info);
        while !first.is_null() && !is(first, name!(xmlSecNodeReference)) {
            first = next_element(first);
        }
        read_references(ctx, first, operation)
    }
}

/// The external resources signing the template `tmpl` with `ctx` reads and
/// the context has no bytes for, listed by the core under the signing policy
/// with the context's flags applied; `None` after a report. The template's
/// references are read as signing reads them, so a URI type the context does
/// not enable is refused and a transform a registered klass implements is
/// admitted; the context's lists are left empty and its reference count
/// unchanged, as found, so a listing takes nothing from the signing after it.
///
/// # Safety
/// `tmpl` is a live node.
pub(crate) unsafe fn signing_resources(
    ctx: &mut XmlSecDSigCtx,
    tmpl: *mut XmlNode,
) -> Option<Vec<super::super::resources::Listed>> {
    let here = here!("xsDSigCtxListResources");
    // SAFETY: the context's own lists.
    let held = unsafe {
        xmlSecPtrListGetSize(&raw mut ctx.signed_info_references)
            + xmlSecPtrListGetSize(&raw mut ctx.manifest_references)
    };
    if held != 0 {
        errors::assertion(
            here,
            c"xmlSecPtrListGetSize(&(dsigCtx->signedInfoReferences)) == 0",
        );
        return None;
    }
    let pinned = Pinned::current(here)?;
    let policy = match policies_for(ctx, &pinned, true) {
        Ok(OperationPolicies::Sign(policy)) => policy,
        Ok(OperationPolicies::Verify(_)) => {
            errors::internal(here, std::ptr::null(), c"signing policy");
            return None;
        }
        Err(violation) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_CONFIG,
                &violation.to_string(),
            );
            return None;
        }
    };
    let (operation, counted) = (ctx.operation, ctx.cur_references);
    ctx.operation = OPERATION_SIGN;
    // SAFETY: a live node and the context's empty lists.
    let read = unsafe {
        read_template_references(
            ctx,
            tmpl,
            (&policy.resources, &pinned),
            policy.manifest_processing,
        )
    };
    let listed = if read < 0 {
        None
    } else {
        // SAFETY: the references just read, from this live tree.
        unsafe { list_read_template(ctx, tmpl, policy) }
    };
    ctx.operation = operation;
    ctx.cur_references = counted;
    // SAFETY: the context's own lists, holding the contexts read above.
    unsafe {
        super::super::list::xmlSecPtrListEmpty(&raw mut ctx.signed_info_references);
        super::super::list::xmlSecPtrListEmpty(&raw mut ctx.manifest_references);
    }
    listed
}

/// The core's listing of the template `tmpl` whose references `ctx` read,
/// under `policy`, with the registered klasses of their chains.
///
/// # Safety
/// `tmpl` is a live node; the context's reference contexts are read from
/// its tree.
unsafe fn list_read_template(
    ctx: &mut XmlSecDSigCtx,
    tmpl: *mut XmlNode,
    policy: Arc<SigningPolicy>,
) -> Option<Vec<super::super::resources::Listed>> {
    let here = here!("xsDSigCtxListResources");
    let (Some(external), Some((slot, _))) = (external_of(tmpl), nodes::tree_node(tmpl)) else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return None;
    };
    let (document, _) = match xml_sec_libxml2::document::snapshot(tmpl, &*policy) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xsDSigCtxListResources",
                &error.to_string(),
            );
            return None;
        }
    };
    let Some(template) = identity_in(&document, external) else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return None;
    };
    let none = super::super::resources::Supplied::new();
    // SAFETY: the context's own supplied slot.
    let reading =
        unsafe { super::super::resources::supplied(ctx.key_info_write_ctx.key_req.reserved2) };
    let supplied = reading
        .as_ref()
        .map_or(&none, super::super::resources::Reading::map);
    // The snapshot leaves the tree readable for the klasses' objects.
    // SAFETY: the context's reference contexts, read from this tree.
    let callers = unsafe { KlassTransforms::reading(reference_chains(ctx)) };
    let mut context = SignContext::without_key()
        .shared_policy(policy)
        .external_resources(supplied)
        .signature_template_selection(SignatureTemplateSelection::Exact(template));
    if !callers.is_empty() {
        context = context.caller_transforms(&callers);
    }
    let listed = match context.needed_resources(&document) {
        Ok(listed) => listed,
        Err(error) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_XMLSEC_FAILED,
                &error.to_string(),
            );
            return None;
        }
    };
    document
        .with_view(|view| super::super::resources::listed_in(view, slot, listed))
        .map_err(|error| errors::internal_with(here, std::ptr::null(), c"listed resources", &error))
        .ok()
}

/// Runs the core signing of the template `node` in place under `policy`,
/// with the external `resources` its references name, and reports its
/// outcome in the contexts.
///
/// # Safety
/// `node` is a live node; the context's method and key are set.
unsafe fn run_signing(
    ctx: &mut XmlSecDSigCtx,
    node: *mut XmlNode,
    policy: &Arc<SigningPolicy>,
    (resources, reading): (ReadResources, Option<&super::super::resources::Reading>),
) -> c_int {
    let supplied = reading.map(super::super::resources::Reading::map);
    // SAFETY: used by this signing alone, which holds `reading`.
    let stylesheets = unsafe { crate::ffi::transforms::xslt::resources::source_reading(reading) };
    // How the operation's KeyInfo write ended its reads carries on here, and
    // the supplied bytes it read are not reserved again.
    // SAFETY: the context's own transform context.
    let ended = unsafe { external_spent(&raw mut ctx.transform_ctx) }.reads_ended;
    // SAFETY: the context's own transform context, whose operation holds the
    // reservation while it runs.
    let earlier = unsafe {
        crate::ffi::transforms::ctx::earlier_supplied_reservation(&raw mut ctx.transform_ctx)
    };
    let here = here!("xmlSecDSigCtxSign");
    // SAFETY: the method was read.
    let Some(algorithm) = (unsafe { algorithm(ctx) }) else {
        errors::internal(here, std::ptr::null(), c"SignatureAlgorithm::from_uri");
        return -1;
    };
    // SAFETY: the key matched the method's requirements.
    let key = match unsafe { signer(ctx.sign_key, algorithm, policy) } {
        Ok(key) => key,
        Err(error) => {
            errors::internal_with(here, std::ptr::null(), c"signing_key", &error);
            return -1;
        }
    };
    let Some(external) = external_of(node) else {
        errors::internal(here, std::ptr::null(), c"node identity");
        return -1;
    };
    // SAFETY: reads the process-global default.
    let line_size =
        usize::try_from(unsafe { super::super::base64::xmlSecBase64GetDefaultLineSize() })
            .ok()
            .and_then(std::num::NonZeroUsize::new);
    let manifests = policy.manifest_processing == ManifestProcessing::Process;
    // SAFETY: the context's own reference contexts.
    let kept = unsafe { kept_inputs(ctx, manifests) };
    // A key the KeyInfo write encapsulated is offered for the ciphertext it
    // wrote alone.
    // SAFETY: the context's own write context and key.
    let established = unsafe { take_encapsulation(&raw mut ctx.key_info_write_ctx, ctx.sign_key) };
    // The core holds the tree while it signs, so each caller klass runs on
    // the object its reference context read.
    // SAFETY: the context's own reference contexts, read from this tree,
    // which outlive the signing.
    let callers = unsafe { KlassTransforms::lent(reference_chains(ctx)) };
    let signed = xml_sec_libxml2::document::with_document(node, &**policy, |document, _| {
        let Some(template) = identity_in(document, external) else {
            return Err("the template is not in its document".to_owned());
        };
        let read = resources.into_keyed(document, &policy.resources)?;
        let resources = super::super::resources::with_supplied(read.by_key, supplied);
        let mut context = SignContext::new(key.as_ref())
            .shared_policy(Arc::clone(policy))
            .external_resources(&resources)
            .stylesheet_resources(&stylesheets)
            .reads_ended(ended)
            // libxmlsec1 writes the values through Base64 transforms of the
            // default line size.
            .base64_line_size(line_size)
            .signature_template_selection(SignatureTemplateSelection::Exact(template));
        if !callers.is_empty() {
            context = context.caller_transforms(&callers);
        }
        if let Some(earlier) = earlier {
            context = context.supplied_read_in(earlier);
        }
        if let Some((algorithm, ciphertext)) = &established {
            context = context.established_encapsulation(EstablishedEncapsulation {
                algorithm: *algorithm,
                ciphertext,
            });
        }
        // The storage flags keep the bytes the core digested and signed, as
        // libxmlsec1 keeps them from its one run of each chain: nothing runs
        // again, and the work stays within the operation's own budgets.
        if kept == KeptInputs::NONE {
            context.sign_document(document).map(|_| None)
        } else {
            context
                .sign_document_keeping(document, kept)
                .map(|(_, inputs)| Some(inputs))
        }
        .map_err(|error| error.to_string())
    });
    let inputs = match signed {
        Ok(Ok(inputs)) => inputs,
        Ok(Err(error)) => {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_XMLSEC_FAILED,
                &error,
            );
            return -1;
        }
        Err(error) => {
            errors::xml_failed_with(
                here,
                std::ptr::null(),
                c"xmlSecDSigCtxSign",
                &error.to_string(),
            );
            return -1;
        }
    };
    // SAFETY: the context's own lists and its signature value element.
    unsafe { report_signing(ctx, inputs, manifests) }
}

/// The contexts' reference statuses, kept buffers and result after the core
/// signed the template, with the `inputs` it kept; Manifest references only
/// when it processed `manifests`.
///
/// # Safety
/// The context's reference lists hold the references read for the signing.
unsafe fn report_signing(
    ctx: &mut XmlSecDSigCtx,
    inputs: Option<SigningInputs>,
    manifests: bool,
) -> c_int {
    // SAFETY: by the caller's contract.
    unsafe {
        let mut kept = true;
        for reference in references(&raw mut ctx.signed_info_references) {
            kept &= signed_reference(reference);
        }
        // The core wrote the Manifest digests it processes.
        if manifests {
            for reference in references(&raw mut ctx.manifest_references) {
                kept &= signed_reference(reference);
            }
        }
        if let Some(inputs) = inputs {
            // The core keeps the references in the order these lists were
            // read in: SignedInfo's, then the Objects' Manifests'.
            kept &= keep_pre_digests(
                &raw mut ctx.signed_info_references,
                &inputs.signed_info_references,
            );
            if manifests {
                kept &= keep_pre_digests(
                    &raw mut ctx.manifest_references,
                    &inputs.manifest_references,
                );
            }
            if let Some(signed_info) = inputs.signed_info
                && !ctx.pre_sign_mem_buf_method.is_null()
            {
                kept &= keep(
                    xmlSecTransformMemBufGetBuffer(ctx.pre_sign_mem_buf_method),
                    &signed_info,
                );
            }
        }
        // The template is signed by now, but a buffer the caller asked for
        // and cannot have fails the operation.
        if !kept {
            return -1;
        }
        keep_result(ctx)
    }
}

/// Marks a reference the core signed: succeeded, with the Base64 digest it
/// wrote into the `DigestValue` as its `result`, as libxmlsec1's Base64
/// encoding chain leaves it.
///
/// # Safety
/// The reference context was read from a live `Reference` element.
#[must_use]
unsafe fn signed_reference(reference: &mut XmlSecDSigReferenceCtx) -> bool {
    reference.status = STATUS_SUCCEEDED;
    // SAFETY: by the caller's contract.
    unsafe {
        let digest_value = xmlSecFindChild(
            reference.reserved0.cast::<XmlNode>(),
            name!(xmlSecNodeDigestValue),
            name!(xmlSecDSigNs),
        );
        nodes::content(digest_value)
            .is_none_or(|written| keep_reference_result(reference, written.as_bytes()))
    }
}

/// The inputs the context's storage buffers ask the core to keep: the
/// canonical `SignedInfo` for its pre-signature buffer, and the pre-digest
/// bytes of `SignedInfo`'s references or, when `manifests` are processed,
/// of a Manifest's for a reference holding a pre-digest buffer. Nothing else
/// is retained or charged.
///
/// # Safety
/// The context's lists hold read reference contexts.
unsafe fn kept_inputs(ctx: &mut XmlSecDSigCtx, manifests: bool) -> KeptInputs {
    let stores = |list| {
        // SAFETY: by the caller's contract.
        unsafe { references(list) }.any(|reference| !reference.pre_digest_mem_buf_method.is_null())
    };
    let mut kept = KeptInputs::NONE;
    if !ctx.pre_sign_mem_buf_method.is_null() {
        kept = kept.with_signed_info();
    }
    if stores(&raw mut ctx.signed_info_references) {
        kept = kept.with_signed_info_references();
    }
    if manifests && stores(&raw mut ctx.manifest_references) {
        kept = kept.with_manifest_references();
    }
    kept
}

/// Fills the pre-digest buffer of each reference context of `list` that has
/// one with the bytes the core kept at its position in `kept`.
///
/// # Safety
/// `list` holds read reference contexts with live buffers.
#[must_use]
unsafe fn keep_pre_digests(list: *mut super::XmlSecPtrList, kept: &[Vec<u8>]) -> bool {
    let mut all = true;
    for (index, bytes) in kept.iter().enumerate() {
        // SAFETY: by the caller's contract.
        unsafe {
            let reference = xmlSecPtrListGetItem(list, index).cast::<XmlSecDSigReferenceCtx>();
            if let Some(reference) = reference.as_ref()
                && !reference.pre_digest_mem_buf_method.is_null()
            {
                all &= keep(
                    xmlSecTransformMemBufGetBuffer(reference.pre_digest_mem_buf_method),
                    bytes,
                );
            }
        }
    }
    all
}

/// Makes the written `SignatureValue` the context's `result`, a buffer the
/// context owns.
///
/// # Safety
/// The context's signature value element is live.
unsafe fn keep_result(ctx: &mut XmlSecDSigCtx) -> c_int {
    let here = here!("xmlSecDSigCtxSign");
    let value = nodes::content(ctx.sign_value_node).unwrap_or_default();
    // SAFETY: a fresh buffer, owned through the context's result slot.
    unsafe {
        let buffer = xmlSecBufferCreate(value.len());
        if buffer.is_null() {
            errors::internal(here, std::ptr::null(), c"xmlSecBufferCreate");
            return -1;
        }
        if xmlSecBufferSetData(buffer, value.as_ptr(), value.len()) < 0 {
            xmlSecBufferDestroy(buffer);
            errors::internal(here, std::ptr::null(), c"xmlSecBufferSetData");
            return -1;
        }
        release(ctx);
        ctx.key_info_write_ctx.key_req.reserved1 = buffer.cast();
        ctx.result = buffer;
    }
    0
}
