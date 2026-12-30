//! `xmlSecTransformCtx`: a chain of transforms and the state of one run.

use std::ffi::{CStr, c_int, c_uint, c_void};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use xml_sec::xmldsig::UriTypeSet;

use super::super::buffer::XmlSecBuffer;
use super::super::errors::{self, check, here};
use super::super::keysdata::{
    XmlSecKeyData, XmlSecKeyDataKlass, xmlSecKeyDataCreate, xmlSecKeyDataDestroy,
    xmlSecKeyDataListGetKlass,
};
use super::super::list::{
    XmlSecPtrList, xmlSecPtrListAdd, xmlSecPtrListCopy, xmlSecPtrListCreate, xmlSecPtrListDestroy,
    xmlSecPtrListEmpty, xmlSecPtrListFinalize, xmlSecPtrListGetItem, xmlSecPtrListGetSize,
    xmlSecPtrListInitialize,
};
use super::super::nodeset::{
    NORMAL, XmlSecNodeSet, xmlSecNodeSetCreate, xmlSecNodeSetDestroy, xmlSecNodeSetGetChildren,
};
use super::super::strings::{xmlSecDSigNs, xmlSecNodeTransform};
use super::super::tree::{XmlDoc, XmlNode, name_for_report, nodes};
use super::super::xmltree::{next_element, xmlSecCheckNodeName, xmlSecPrintXmlString};
use super::super::{contain, free, malloc, policy, registry, write_stream};
use super::{
    DATA_BIN, DATA_UNKNOWN, DATA_XML, FLAGS_USER_SPECIFIED, MODE_PUSH, STATUS_FINISHED,
    STATUS_NONE, STATUS_WORKING, XmlSecTransform, XmlSecTransformKlass, builtin, io, klass_text,
    parser, valid, valid_or, xmlSecTransformConnect, xmlSecTransformCreate,
    xmlSecTransformDebugDump, xmlSecTransformDebugXmlDump, xmlSecTransformDestroy,
    xmlSecTransformGetDataType, xmlSecTransformIdListDebugDump, xmlSecTransformIdListDebugXmlDump,
    xmlSecTransformIdListFindByHref, xmlSecTransformIdListGetKlass, xmlSecTransformIdsGet,
    xmlSecTransformIdsIsEnabled, xmlSecTransformPump, xmlSecTransformPushBin,
    xmlSecTransformPushXml, xpath,
};

/// `xmlSecTransformCtxPreExecuteCallback`.
pub(crate) type PreExecuteCallback = Option<unsafe extern "C" fn(*mut XmlSecTransformCtx) -> c_int>;

/// `XMLSEC_TRANSFORMCTX_FLAGS_USE_VISA3D_HACK`.
const FLAGS_USE_VISA3D_HACK: c_uint = 0x0001;
/// `XMLSEC_TRANSFORMCTX_FLAGS_ALLOW_EMPTY_INPUT`.
pub(crate) const FLAGS_ALLOW_EMPTY_INPUT: c_uint = 0x0008;
/// `xmlSecNodeSetTree`.
const TREE: c_int = 2;
/// `xmlSecNodeSetTreeWithoutComments`.
const TREE_WITHOUT_COMMENTS: c_int = 3;

/// `xmlSecTransformCtx`.
#[repr(C)]
pub(crate) struct XmlSecTransformCtx {
    pub(crate) user_data: *mut c_void,
    pub(crate) flags: c_uint,
    pub(crate) max_depth: c_uint,
    pub(crate) binary_chunk_size: usize,
    pub(crate) uri_read_bytes_limit: usize,
    pub(crate) xpath_ops_limit: usize,
    pub(crate) max_transforms: usize,
    pub(crate) enabled_uris: c_uint,
    pub(crate) enabled_transforms: XmlSecPtrList,
    pub(crate) pre_exec_callback: PreExecuteCallback,
    pub(crate) parent_key_info_ctx: *mut c_void,
    pub(crate) result: *mut XmlSecBuffer,
    pub(crate) status: c_int,
    pub(crate) uri: *mut u8,
    pub(crate) xptr_expr: *mut u8,
    pub(crate) first: *mut XmlSecTransform,
    pub(crate) last: *mut XmlSecTransform,
    pub(crate) extra_key_data: *mut XmlSecPtrList,
    pub(crate) reserved0: *mut c_void,
}

/// One run of a context: the policy it runs under and what it has spent of
/// the policy's per-chain budgets. Every transform of the chain charges the
/// same budget under the same policy revision, as the core charges one
/// budget across a reference's transforms; the context's `reserved0` holds
/// it from its first use until the context is reset.
#[derive(Default)]
pub(crate) struct RunBudget {
    pub(crate) base64_input: usize,
    pub(crate) base64_output: usize,
    /// Octets read from external resources through the input callbacks.
    pub(crate) external_resources: usize,
    /// The first limit that refused work of the run: an external-resource
    /// read, a Base64 charge, a cipher's plaintext size or an `XPath`
    /// expression count. The operation's budget is spent, which ends the
    /// operation rather than one reference, and a later read is refused
    /// naming this limit.
    pub(crate) refused_by: Option<Limit>,
    /// The octets of the chunk a limit refused after the callback transferred
    /// them, which the external count leaves out; none when the limit refused
    /// before the callback ran.
    pub(crate) rejected: usize,
    /// The side of the operation that uses the keys the run's transports
    /// recover, handed down by the `KeyInfo` read that runs the chain.
    pub(crate) serves: Option<policy::Side>,
    /// The key candidates the operation's `KeyInfo` work has inspected, of
    /// `max_key_candidates`, carried from one `KeyInfo` read to the next.
    pub(crate) key_candidates: policy::KeyCandidates,
    /// Octets handed to the XML parser, of `max_xml_parse_work_bytes`.
    pub(crate) xml_parse: usize,
    /// Octets the run's stylesheets resolved `xml:base` values into, of
    /// `max_xml_base_resolution_bytes`.
    pub(crate) xml_base: usize,
    /// How the core ended the run's external reads, handed to its next part.
    pub(crate) reads_ended: xml_sec::xmldsig::ReadsEnded,
    /// `XPath` expressions evaluated, of `max_xpath_expressions`.
    pub(crate) xpath_expressions: usize,
    /// What the run's stylesheets spent of `max_xslt_work`, kind by kind,
    /// and of `max_xslt_output_bytes`.
    pub(crate) xslt: xml_sec::xmldsig::XsltUsage,
    /// The key derivation work the operation reserved of its key
    /// establishment limits, so every derivation of one operation spends one
    /// allowance, as the core's derivations of one operation do.
    pub(crate) key_establishment: xml_sec::key_establishment::KeyEstablishmentUsage,
    /// The run's method carries a key, as an `EncryptedKey`'s does, so a
    /// block cipher of it is admitted as a key wrap rather than as content
    /// (XML Encryption 1.1 section 3.4).
    pub(crate) wraps_key: bool,
    /// The policy revision of the run, pinned at its first read or handed
    /// down by the `KeyInfo` read that runs the chain.
    policy: Option<policy::Pinned>,
    /// The URI classes a `KeyInfo` read admits for the key reference the run
    /// dereferences; a run of its own opens the classes of a signature's
    /// references.
    uris: Option<UriTypeSet>,
    /// The operation the run serves, fixed with its policy revision: a
    /// `KeyInfo` read verifies, any other run serves the operation one of its
    /// transforms performs.
    side: Option<policy::Side>,
    /// The bytes the caller added to the operation's context, read in place
    /// of the input callbacks for the resource the run's URI names.
    pub(crate) supplied: Option<super::super::resources::SuppliedBytes>,
    /// The element whose external URI the run reads, against whose XML Base
    /// the URI resolves to the key the caller added bytes under.
    uri_node: Option<std::ptr::NonNull<XmlNode>>,
}

/// The side of a transform operation that is not verification's: signing,
/// encryption or decryption.
pub(crate) const fn operation_side(operation: c_int) -> Option<policy::Side> {
    match operation {
        super::OPERATION_SIGN => Some(policy::Side::Sign),
        super::OPERATION_ENCRYPT => Some(policy::Side::Encrypt),
        super::OPERATION_DECRYPT => Some(policy::Side::Decrypt),
        _ => None,
    }
}

/// The operation the chain of `ctx` names: that of its first transform that
/// signs, encrypts or decrypts. A chain naming none verifies when it runs.
///
/// # Safety
/// `ctx` is an initialized context whose chain is live.
unsafe fn chain_side(ctx: *mut XmlSecTransformCtx) -> Option<policy::Side> {
    // SAFETY: by the caller's contract.
    let mut current = unsafe { (*ctx).first };
    while !current.is_null() {
        // SAFETY: the chain's transforms are live.
        unsafe {
            if let Some(side) = operation_side((*current).operation) {
                return Some(side);
            }
            current = (*current).next;
        }
    }
    None
}

/// The policy revision the run of `ctx` runs under and the side of it that
/// governs the chain's shared work (budgets, URIs, parsing, canonicalization
/// and selection), fixed at its first read; reported at `here` when the
/// profile is unavailable.
///
/// # Safety
/// `ctx` is an initialized context whose chain is live.
pub(crate) unsafe fn run_scope(
    ctx: *mut XmlSecTransformCtx,
    here: errors::Here,
) -> Option<(policy::Pinned, policy::Side)> {
    // SAFETY: by the caller's contract.
    unsafe {
        let pinned = run_policy(ctx, here)?;
        let side = chain_side(ctx).unwrap_or(policy::Side::Verify);
        let run = run_budget(ctx);
        Some((pinned, *run.side.get_or_insert(side)))
    }
}

/// The policy a transform is read under while the caller still builds its
/// chain: the revision of the run and the side it serves, when that is known.
pub(crate) struct ReadScope {
    pub(crate) pinned: policy::Pinned,
    /// `None` until the run or a transform of the chain names an operation:
    /// one appended later may still sign, encrypt or decrypt.
    pub(crate) side: Option<policy::Side>,
}

impl ReadScope {
    /// The bound `limit` sets on reading: the side's own, or, while the side
    /// is unknown, the largest any side allows. The run holds the chain to
    /// the limit of the side it turns out to serve.
    ///
    /// This holds for the number of transforms and for the bytes and parse
    /// work of a stylesheet alike: verification's limit would refuse here a
    /// chain, or a stylesheet in it, that its caller goes on to sign within
    /// signing's limits. A chain that turns out to verify has
    /// spent on reading at most what the policy grants another operation, and
    /// more than its own only where the two differ. Signature, encryption and
    /// `KeyInfo` contexts name their side before they read.
    pub(crate) fn bound(&self, limit: impl Fn(&xml_sec::policy::ResourcePolicy) -> usize) -> usize {
        use policy::Side;
        let of = |side| limit(self.pinned.of(side).resources());
        match self.side {
            Some(side) => of(side),
            None => of(Side::Verify)
                .max(of(Side::Sign))
                .max(of(Side::Encrypt))
                .max(of(Side::Decrypt)),
        }
    }
}

/// The policy revision the run of `ctx` runs under and the side its chain
/// serves as built so far, leaving the side unfixed: [`run_scope`] fixes it
/// when the chain runs.
///
/// # Safety
/// `ctx` is an initialized context whose chain is live.
pub(crate) unsafe fn read_scope(
    ctx: *mut XmlSecTransformCtx,
    here: errors::Here,
) -> Option<ReadScope> {
    // SAFETY: by the caller's contract.
    unsafe {
        let pinned = run_policy(ctx, here)?;
        let side = run_budget(ctx).side.or_else(|| chain_side(ctx));
        Some(ReadScope { pinned, side })
    }
}

/// The policy revision the run of `ctx` runs under, pinned at its first
/// read; reported at `here` when the profile is unavailable.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn run_policy(
    ctx: *mut XmlSecTransformCtx,
    here: errors::Here,
) -> Option<policy::Pinned> {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(ctx) };
    if run.policy.is_none() {
        run.policy = Some(policy::Pinned::current(here)?);
    }
    run.policy.clone()
}

/// Forgets the run of `ctx`, its policy revision and what it spent, so an
/// operation beginning afresh on the context pins its own.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn forget_run(ctx: *mut XmlSecTransformCtx) {
    // SAFETY: by the caller's contract; the slot is null or the run.
    unsafe {
        let run = (*ctx).reserved0;
        if !run.is_null() {
            drop(Box::from_raw(run.cast::<RunBudget>()));
            (*ctx).reserved0 = std::ptr::null_mut();
        }
    }
}

/// Starts the run of `ctx` afresh under `pinned` for an operation beginning
/// on it: an earlier call refused before it read anything may have pinned
/// another revision and spent part of its budgets.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn restart_run(ctx: *mut XmlSecTransformCtx, pinned: &policy::Pinned) {
    // SAFETY: by the caller's contract.
    unsafe {
        forget_run(ctx);
        pin_run(ctx, pinned);
    }
}

/// Makes `pinned` the revision of the fresh run of `ctx`, leaving its side to
/// its chain.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn pin_run(ctx: *mut XmlSecTransformCtx, pinned: &policy::Pinned) {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(ctx) };
    if run.policy.is_none() {
        run.policy = Some(pinned.clone());
    }
}

/// Makes `side` the side the run of `ctx` serves, whatever its chain's
/// transforms will say.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn serve_side(ctx: *mut XmlSecTransformCtx, side: policy::Side) {
    // SAFETY: by the caller's contract.
    unsafe { run_budget(ctx) }.side = Some(side);
}

/// Starts the fresh run of `ctx` for a part of an operation: under its
/// revision `pinned` and `side` whatever the chain's transforms say, with
/// `spent` already charged. A chain a `KeyInfo` read runs opens its URI
/// under the classes `uris` the read admits for that key reference; with
/// `None` the run opens the classes of `side`'s references.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn seed_run(
    ctx: *mut XmlSecTransformCtx,
    pinned: &policy::Pinned,
    side: policy::Side,
    uris: Option<UriTypeSet>,
    spent: policy::Spent,
) {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(ctx) };
    if run.policy.is_none() {
        run.policy = Some(pinned.clone());
    }
    run.side = Some(side);
    run.uris = uris;
    // SAFETY: by the caller's contract.
    unsafe { take_spent(ctx, spent) };
}

/// What the run of `ctx` has spent; nothing when no run has started.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn run_spent(ctx: *mut XmlSecTransformCtx) -> policy::Spent {
    // SAFETY: by the caller's contract; the slot is null or the run.
    match unsafe { (*ctx).reserved0.cast::<RunBudget>().as_ref() } {
        Some(run) => policy::Spent {
            base64_input: run.base64_input,
            base64_output: run.base64_output,
            external_resources: run.external_resources,
            xml_parse: run.xml_parse,
            xml_base: run.xml_base,
            reads_ended: run.reads_ended,
            xpath_expressions: run.xpath_expressions,
            xslt: run.xslt,
            key_establishment: run.key_establishment,
            refused_by: run.refused_by,
            serves: run.serves,
            supplied: run.supplied,
        },
        None => policy::Spent::default(),
    }
}

/// The reservation of the bytes the caller added to the operation `ctx`
/// runs, recording those its earlier parts (its `KeyInfo` reads) already
/// read and charged, so the core does not reserve them again.
///
/// # Safety
/// `ctx` is an initialized context whose operation holds the reading of the
/// added bytes for as long as the reservation is used.
pub(crate) unsafe fn earlier_supplied_reservation<'a>(
    ctx: *mut XmlSecTransformCtx,
) -> Option<&'a xml_sec::xmldsig::SuppliedReservation> {
    // SAFETY: by the caller's contract.
    unsafe { run_spent(ctx).supplied?.reservation() }
}

/// Takes into the run of `ctx`, the chain of an operation, what the
/// operation has spent of its per-operation budgets and key candidates once
/// its `KeyInfo` read or write is done, held in the pin in that `KeyInfo` context's slot
/// `key_info_slot`: the `KeyInfo` work counted on from what the chain had
/// spent ([`run_spent`]), and the operation's later work counts on from its
/// total, so the key's work and the operation's share one allowance. The
/// `KeyInfo` work ran under its own parts' limits, so the total is checked
/// against the operation's `resources`; `false` after a report at `here`
/// when it exceeds one, and `false` when a limit refused one of its reads.
///
/// # Safety
/// `ctx` is an initialized context; `key_info_slot` is null or a pin.
pub(crate) unsafe fn charge_key_info(
    ctx: *mut XmlSecTransformCtx,
    key_info_slot: *mut c_void,
    resources: &xml_sec::policy::ResourcePolicy,
    here: errors::Here,
) -> bool {
    // SAFETY: by the caller's contract.
    if let Some(candidates) = unsafe { policy::key_candidates(key_info_slot) } {
        // SAFETY: by the caller's contract.
        unsafe { run_budget(ctx) }.key_candidates = candidates.get();
    }
    // SAFETY: by the caller's contract.
    let Some(spent) = (unsafe { policy::spent(key_info_slot) }).map(std::cell::Cell::get) else {
        return true;
    };
    for (value, limit) in [
        (
            spent.external_resources,
            Limit {
                name: "max_external_resource_total_bytes",
                max: resources.max_external_resource_total_bytes,
            },
        ),
        (
            spent.base64_input,
            Limit {
                name: "max_base64_transform_input_bytes",
                max: resources.max_base64_transform_input_bytes,
            },
        ),
        (
            spent.base64_output,
            Limit {
                name: "max_base64_transform_output_bytes",
                max: resources.max_base64_transform_output_bytes,
            },
        ),
        (
            spent.xml_parse,
            Limit {
                name: "max_xml_parse_work_bytes",
                max: resources.max_xml_parse_work_bytes,
            },
        ),
        (
            spent.xml_base,
            Limit {
                name: "max_xml_base_resolution_bytes",
                max: resources.max_xml_base_resolution_bytes,
            },
        ),
        (
            spent.xpath_expressions,
            Limit {
                name: "max_xpath_expressions",
                max: resources.max_xpath_expressions,
            },
        ),
        (
            spent.xslt.work(),
            Limit {
                name: "max_xslt_work",
                max: resources.max_xslt_work,
            },
        ),
        (
            spent.xslt.output_bytes(),
            Limit {
                name: "max_xslt_output_bytes",
                max: resources.max_xslt_output_bytes,
            },
        ),
    ] {
        if value > limit.max {
            errors::limit_exceeded(here, std::ptr::null(), limit.name, limit.max);
            return false;
        }
    }
    // SAFETY: by the caller's contract.
    unsafe { take_spent(ctx, spent) };
    // A read the `KeyInfo` work had refused by a limit ends the operation
    // whatever key the work yielded; the refusal was reported where it
    // happened, and an operation whose references are all in the document
    // reads nothing later that would see it.
    spent.refused_by.is_none()
}

/// How a core operation takes on the XSLT work the run already spent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum XsltCarry {
    /// The core counts its XSLT work from zero, so its `max_xslt_work` is
    /// reduced by the most-spent kind and its output limit by the output.
    Reduced,
    /// The core is handed the run's XSLT usage and counts on from it kind by
    /// kind (a counted decryption), so the XSLT limits stay whole.
    ResumedByKind,
}

/// Takes what the run of `ctx` has spent of the per-operation budgets off
/// the operation's `resources`, the policy a core operation is handed: the
/// core counts its own work from zero, so the allowance it receives is what
/// the operation's earlier parts (its `KeyInfo` read) left, its XSLT limits
/// as `xslt` carries them. `false` after a report at `here` when one is
/// already spent past its limit.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn leave_unspent(
    ctx: *mut XmlSecTransformCtx,
    resources: &mut xml_sec::policy::ResourcePolicy,
    xslt: XsltCarry,
    here: errors::Here,
) -> bool {
    // SAFETY: by the caller's contract.
    let spent = unsafe { run_spent(ctx) };
    // A core resuming the XSLT usage holds each kind to the whole limit.
    let (xslt_work, xslt_output) = match xslt {
        XsltCarry::Reduced => (spent.xslt.work(), spent.xslt.output_bytes()),
        XsltCarry::ResumedByKind => (0, 0),
    };
    for (limit, name, value) in [
        (
            &mut resources.max_external_resource_total_bytes,
            "max_external_resource_total_bytes",
            spent.external_resources,
        ),
        (
            &mut resources.max_base64_transform_input_bytes,
            "max_base64_transform_input_bytes",
            spent.base64_input,
        ),
        (
            &mut resources.max_base64_transform_output_bytes,
            "max_base64_transform_output_bytes",
            spent.base64_output,
        ),
        (
            &mut resources.max_xml_parse_work_bytes,
            "max_xml_parse_work_bytes",
            spent.xml_parse,
        ),
        (
            &mut resources.max_xml_base_resolution_bytes,
            "max_xml_base_resolution_bytes",
            spent.xml_base,
        ),
        (
            &mut resources.max_xpath_expressions,
            "max_xpath_expressions",
            spent.xpath_expressions,
        ),
        // A core operation counting from zero takes one `max_xslt_work` for
        // each work kind, so it receives what the most-spent kind left: no
        // kind can pass the limit, at the cost of a stricter allowance for
        // the others. One resuming the usage needs no reduction.
        (&mut resources.max_xslt_work, "max_xslt_work", xslt_work),
        (
            &mut resources.max_xslt_output_bytes,
            "max_xslt_output_bytes",
            xslt_output,
        ),
    ] {
        let Some(left) = limit.checked_sub(value) else {
            errors::limit_exceeded(here, std::ptr::null(), name, *limit);
            return false;
        };
        *limit = left;
    }
    true
}

/// Makes `spent` what the run of `ctx` has spent.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn take_spent(ctx: *mut XmlSecTransformCtx, spent: policy::Spent) {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(ctx) };
    run.base64_input = spent.base64_input;
    run.base64_output = spent.base64_output;
    run.external_resources = spent.external_resources;
    run.xml_parse = spent.xml_parse;
    run.xml_base = spent.xml_base;
    run.reads_ended = spent.reads_ended;
    run.xpath_expressions = spent.xpath_expressions;
    run.xslt = spent.xslt;
    run.key_establishment = spent.key_establishment;
    // A refusal is never taken back by what a part hands over.
    run.refused_by = run.refused_by.or(spent.refused_by);
    run.serves = run.serves.or(spent.serves);
    // Exactly the bytes of the operation the part serves: a run left from an
    // earlier operation keeps no pointer to bytes it no longer reads.
    run.supplied = spent.supplied;
}

/// What the operation whose chain is `ctx` has spent of its external-resource
/// allowance, to start a read of the operation from.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn external_spent(ctx: *mut XmlSecTransformCtx) -> policy::Spent {
    // SAFETY: by the caller's contract.
    let spent = unsafe { run_spent(ctx) };
    policy::Spent {
        external_resources: spent.external_resources,
        // A limit that refused work already ends every later read.
        refused_by: spent.refused_by,
        reads_ended: spent.reads_ended,
        ..policy::Spent::default()
    }
}

/// The run budget of `ctx`, created on first use.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn run_budget<'a>(ctx: *mut XmlSecTransformCtx) -> &'a mut RunBudget {
    // SAFETY: by the caller's contract; `reserved0` is null or the budget
    // this function created, which only reset frees.
    unsafe {
        if (*ctx).reserved0.is_null() {
            (*ctx).reserved0 = Box::into_raw(Box::<RunBudget>::default()).cast();
        }
        &mut *(*ctx).reserved0.cast::<RunBudget>()
    }
}

/// A policy limit as a charge names it in its report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limit {
    pub(crate) name: &'static str,
    pub(crate) max: usize,
}

/// Charges `amount` to `spent` within `limit`; refused, and reported for
/// `object` at `here`, once the total would pass it.
pub(crate) fn charge(
    spent: &mut usize,
    amount: usize,
    limit: Limit,
    here: errors::Here,
    object: *const std::ffi::c_char,
) -> Option<()> {
    let Some(total) = spent
        .checked_add(amount)
        .filter(|total| *total <= limit.max)
    else {
        errors::limit_exceeded(here, object, limit.name, limit.max);
        return None;
    };
    *spent = total;
    Some(())
}

/// The binary chunk size of contexts initialized from now on (64 KiB).
static DEFAULT_CHUNK_SIZE: AtomicUsize = AtomicUsize::new(64 * 1024);
/// The maximum transform depth of contexts initialized from now on.
static DEFAULT_MAX_DEPTH: AtomicU32 = AtomicU32::new(policy::CONTEXT_LIMITS.transform_depth);
/// The `XPath` operations limit of contexts initialized from now on. A
/// context's limit only narrows the pinned policy's
/// `max_xpath_evaluation_work`, and 0 leaves the policy's alone.
static DEFAULT_XPATH_OPS_LIMIT: AtomicUsize =
    AtomicUsize::new(policy::CONTEXT_LIMITS.xpath_operations);

/// The `uriReadBytesLimit` of contexts initialized from now on. A context's
/// limit only narrows the pinned policy's `max_external_resource_bytes`.
static DEFAULT_URI_READ_BYTES_LIMIT: AtomicUsize =
    AtomicUsize::new(policy::CONTEXT_LIMITS.uri_read_bytes);

/// The `maxTransforms` of contexts initialized from now on. The pinned
/// policy's `max_transforms_per_reference` bounds every chain that runs, and
/// a context's limit can only refuse a longer list earlier.
static DEFAULT_MAX_TRANSFORMS: AtomicUsize = AtomicUsize::new(policy::CONTEXT_LIMITS.transforms);

/// `xmlSecTransformCtxGetDefaultMaxTransforms`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxGetDefaultMaxTransforms() -> usize {
    DEFAULT_MAX_TRANSFORMS.load(Ordering::Relaxed)
}

/// `xmlSecTransformCtxSetDefaultMaxTransforms`: 0 lifts the context's own
/// limit.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetDefaultMaxTransforms(limit: usize) {
    DEFAULT_MAX_TRANSFORMS.store(limit, Ordering::Relaxed);
}

/// `xmlSecTransformCtxGetDefaultUriReadBytesLimit`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxGetDefaultUriReadBytesLimit() -> usize {
    DEFAULT_URI_READ_BYTES_LIMIT.load(Ordering::Relaxed)
}

/// `xmlSecTransformCtxSetDefaultUriReadBytesLimit`: 0 lifts the context's
/// own limit.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetDefaultUriReadBytesLimit(limit: usize) {
    DEFAULT_URI_READ_BYTES_LIMIT.store(limit, Ordering::Relaxed);
}

/// `xmlSecTransformCtxGetDefaultXpathOpsLimit`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxGetDefaultXpathOpsLimit() -> usize {
    DEFAULT_XPATH_OPS_LIMIT.load(Ordering::Relaxed)
}

/// `xmlSecTransformCtxSetDefaultXpathOpsLimit`: 0 lifts the limit.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetDefaultXpathOpsLimit(limit: usize) {
    DEFAULT_XPATH_OPS_LIMIT.store(limit, Ordering::Relaxed);
}

/// `xmlSecTransformCtxGetDefaultBinaryChunkSize`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxGetDefaultBinaryChunkSize() -> usize {
    DEFAULT_CHUNK_SIZE.load(Ordering::Relaxed)
}

/// `xmlSecTransformCtxSetDefaultBinaryChunkSize`: a zero size is refused.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetDefaultBinaryChunkSize(size: usize) {
    if size > 0 {
        DEFAULT_CHUNK_SIZE.store(size, Ordering::Relaxed);
    }
}

/// `xmlSecTransformCtxGetDefaultMaxDepth`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxGetDefaultMaxDepth() -> c_uint {
    DEFAULT_MAX_DEPTH.load(Ordering::Relaxed)
}

/// `xmlSecTransformCtxSetDefaultMaxDepth`: 0 disables the depth check.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetDefaultMaxDepth(depth: c_uint) {
    DEFAULT_MAX_DEPTH.store(depth, Ordering::Relaxed);
}

/// `xmlSecTransformCtxExtraKeyDataGet`: the context's extra key data of
/// klass `id`, or null.
///
/// # Safety
/// `ctx` is null or a context; `id` is null or a key-data klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxExtraKeyDataGet(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecKeyDataKlass,
) -> *mut XmlSecKeyData {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxExtraKeyDataGet",
            c"ctx != NULL",
            null
        );
        check!(
            !id.is_null(),
            "xmlSecTransformCtxExtraKeyDataGet",
            c"dataId != xmlSecKeyDataIdUnknown",
            null
        );
        // SAFETY: by the caller's contract; the list holds key data.
        unsafe {
            let list = (*ctx).extra_key_data;
            if list.is_null() {
                return null;
            }
            (0..xmlSecPtrListGetSize(list))
                .map(|pos| xmlSecPtrListGetItem(list, pos).cast::<XmlSecKeyData>())
                .find(|data| !data.is_null() && std::ptr::eq((**data).id, id))
                .unwrap_or(std::ptr::null_mut())
        }
    })
}

/// The context's extra key-data list, created on first use; null after
/// reporting the failure as the entry point at `here`.
///
/// # Safety
/// `ctx` is a context.
unsafe fn extra_key_data(ctx: *mut XmlSecTransformCtx, here: errors::Here) -> *mut XmlSecPtrList {
    // SAFETY: by the caller's contract; the context owns the list.
    unsafe {
        if (*ctx).extra_key_data.is_null() {
            (*ctx).extra_key_data = xmlSecPtrListCreate(xmlSecKeyDataListGetKlass());
            if (*ctx).extra_key_data.is_null() {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecPtrListCreate(xmlSecKeyDataListId)",
                );
            }
        }
        (*ctx).extra_key_data
    }
}

/// `xmlSecTransformCtxExtraKeyDataEnsure`: the context's extra key data of
/// klass `id`, created and owned by the context when missing.
///
/// # Safety
/// `ctx` is null or a context; `id` is null or a key-data klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxExtraKeyDataEnsure(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecKeyDataKlass,
) -> *mut XmlSecKeyData {
    contain(std::ptr::null_mut(), || {
        // SAFETY: by the caller's contract; a new object is destroyed when
        // the list does not take it.
        unsafe {
            let null = std::ptr::null_mut();
            check!(
                !ctx.is_null(),
                "xmlSecTransformCtxExtraKeyDataEnsure",
                c"ctx != NULL",
                null
            );
            check!(
                !id.is_null(),
                "xmlSecTransformCtxExtraKeyDataEnsure",
                c"dataId != xmlSecKeyDataIdUnknown",
                null
            );
            let here = here!("xmlSecTransformCtxExtraKeyDataEnsure");
            let existing = xmlSecTransformCtxExtraKeyDataGet(ctx, id);
            if !existing.is_null() {
                return existing;
            }
            let list = extra_key_data(ctx, here);
            if list.is_null() {
                return null;
            }
            let data = xmlSecKeyDataCreate(id);
            if data.is_null() {
                errors::internal_with(
                    here,
                    std::ptr::null(),
                    c"xmlSecKeyDataCreate",
                    &format!("dataId={}", klass_text((*id).name)),
                );
                return data;
            }
            if xmlSecPtrListAdd(list, data.cast()) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecPtrListAdd");
                xmlSecKeyDataDestroy(data);
                return null;
            }
            data
        }
    })
}

/// `xmlSecTransformCtxExtraKeyDataAdopt`: the context takes `data`, unless
/// it already holds key data of the same klass.
///
/// # Safety
/// `ctx` is null or a context; `data` is null or a key-data object the
/// caller gives up on success.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxExtraKeyDataAdopt(
    ctx: *mut XmlSecTransformCtx,
    data: *mut XmlSecKeyData,
) -> c_int {
    contain(-1, || {
        // SAFETY: by the caller's contract.
        unsafe {
            check!(
                !ctx.is_null(),
                "xmlSecTransformCtxExtraKeyDataAdopt",
                c"ctx != NULL",
                -1
            );
            check!(
                !data.is_null(),
                "xmlSecTransformCtxExtraKeyDataAdopt",
                c"data != NULL",
                -1
            );
            check!(
                !(*data).id.is_null(),
                "xmlSecTransformCtxExtraKeyDataAdopt",
                c"data->id != xmlSecKeyDataIdUnknown",
                -1
            );
            let here = here!("xmlSecTransformCtxExtraKeyDataAdopt");
            if !xmlSecTransformCtxExtraKeyDataGet(ctx, (*data).id).is_null() {
                errors::invalid_data(
                    here,
                    std::ptr::null(),
                    &format!(
                        "extra key data of type '{}' already exists",
                        klass_text((*(*data).id).name)
                    ),
                );
                return -1;
            }
            let list = extra_key_data(ctx, here);
            if list.is_null() {
                return -1;
            }
            if xmlSecPtrListAdd(list, data.cast()) < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecPtrListAdd");
                return -1;
            }
            0
        }
    })
}

/// `xmlSecTransformCtxCreate`: a new context, released with
/// [`xmlSecTransformCtxDestroy`].
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxCreate() -> *mut XmlSecTransformCtx {
    contain(std::ptr::null_mut(), || {
        let ctx = malloc(size_of::<XmlSecTransformCtx>()).cast::<XmlSecTransformCtx>();
        if ctx.is_null() {
            errors::malloc_failed(
                here!("xmlSecTransformCtxCreate"),
                std::ptr::null(),
                size_of::<XmlSecTransformCtx>(),
            );
            return ctx;
        }
        // SAFETY: a fresh allocation of a context's size.
        if unsafe { xmlSecTransformCtxInitialize(ctx) } < 0 {
            errors::internal(
                here!("xmlSecTransformCtxCreate"),
                std::ptr::null(),
                c"xmlSecTransformCtxInitialize",
            );
            // SAFETY: initialization left a finalizable context.
            unsafe { xmlSecTransformCtxDestroy(ctx) };
            return std::ptr::null_mut();
        }
        ctx
    })
}

/// `xmlSecTransformCtxDestroy`.
///
/// # Safety
/// `ctx` is null or came from [`xmlSecTransformCtxCreate`] and was not
/// destroyed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxDestroy(ctx: *mut XmlSecTransformCtx) {
    contain((), || {
        check!(!ctx.is_null(), "xmlSecTransformCtxDestroy", c"ctx != NULL",);
        // SAFETY: a live created context, finalized then freed.
        unsafe {
            xmlSecTransformCtxFinalize(ctx);
            free(ctx.cast::<c_void>());
        }
    });
}

/// `xmlSecTransformCtxInitialize`: an empty chain that enables every
/// registered transform and URI type, with the default chunk size and depth.
///
/// # Safety
/// `ctx` is null or writable memory of a context's size.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxInitialize(
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxInitialize",
            c"ctx != NULL",
            -1
        );
        // SAFETY: `ctx` is writable; it is zeroed before any field is read.
        unsafe {
            ctx.write_bytes(0, 1);
            if xmlSecPtrListInitialize(
                &raw mut (*ctx).enabled_transforms,
                xmlSecTransformIdListGetKlass(),
            ) < 0
            {
                errors::internal(
                    here!("xmlSecTransformCtxInitialize"),
                    std::ptr::null(),
                    c"xmlSecPtrListInitialize(xmlSecTransformIdListId)",
                );
                return -1;
            }
            // A dereference needs both this mask and the policy's URI
            // classes, so external URIs stay the caller's opt-in.
            (*ctx).enabled_uris = policy::CONTEXT_URIS;
            (*ctx).binary_chunk_size = xmlSecTransformCtxGetDefaultBinaryChunkSize();
            (*ctx).max_depth = xmlSecTransformCtxGetDefaultMaxDepth();
            (*ctx).uri_read_bytes_limit = xmlSecTransformCtxGetDefaultUriReadBytesLimit();
            (*ctx).xpath_ops_limit = xmlSecTransformCtxGetDefaultXpathOpsLimit();
            (*ctx).max_transforms = xmlSecTransformCtxGetDefaultMaxTransforms();
        }
        0
    })
}

/// `xmlSecTransformCtxFinalize`: resets the context and zeroes it.
///
/// # Safety
/// `ctx` is null or an initialized context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxFinalize(ctx: *mut XmlSecTransformCtx) {
    contain((), || {
        check!(!ctx.is_null(), "xmlSecTransformCtxFinalize", c"ctx != NULL",);
        // SAFETY: an initialized context.
        unsafe {
            xmlSecTransformCtxReset(ctx);
            xmlSecPtrListFinalize(&raw mut (*ctx).enabled_transforms);
            ctx.write_bytes(0, 1);
        }
    });
}

/// `xmlSecTransformCtxReset`: destroys the chain, the URI, the extra key
/// data and the result and forgets the parent key info context, keeping the
/// user settings.
///
/// # Safety
/// `ctx` is null or an initialized context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxReset(ctx: *mut XmlSecTransformCtx) {
    contain((), || {
        check!(!ctx.is_null(), "xmlSecTransformCtxReset", c"ctx != NULL",);
        // SAFETY: an initialized context whose chain, strings and lists it
        // owns.
        unsafe {
            forget_run(ctx);
            let context = &mut *ctx;
            context.result = std::ptr::null_mut();
            context.status = STATUS_NONE;
            if !context.extra_key_data.is_null() {
                xmlSecPtrListDestroy(context.extra_key_data);
                context.extra_key_data = std::ptr::null_mut();
            }
            free(context.uri.cast::<c_void>());
            context.uri = std::ptr::null_mut();
            free(context.xptr_expr.cast::<c_void>());
            context.xptr_expr = std::ptr::null_mut();
            let mut transform = context.first;
            while !transform.is_null() {
                let next = (*transform).next;
                xmlSecTransformDestroy(transform);
                transform = next;
            }
            context.first = std::ptr::null_mut();
            context.last = std::ptr::null_mut();
            // The parent key info context belongs to the caller that set it
            // for this run.
            context.parent_key_info_ctx = std::ptr::null_mut();
        }
    });
}

/// `xmlSecTransformCtxCopyUserPref`: copies the user settings (user data,
/// flags, depth, chunk size, URI read, `XPath` and `Transform` count limits,
/// enabled URIs and transforms, pre-execute callback).
///
/// # Safety
/// Each pointer is null or an initialized context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxCopyUserPref(
    dst: *mut XmlSecTransformCtx,
    src: *mut XmlSecTransformCtx,
) -> c_int {
    contain(-1, || {
        check!(
            !dst.is_null(),
            "xmlSecTransformCtxCopyUserPref",
            c"dst != NULL",
            -1
        );
        check!(
            !src.is_null(),
            "xmlSecTransformCtxCopyUserPref",
            c"src != NULL",
            -1
        );
        // A context copied onto itself already holds its preferences.
        if dst == src {
            return 0;
        }
        // SAFETY: initialized contexts.
        unsafe {
            let (target, source) = (&mut *dst, &mut *src);
            target.user_data = source.user_data;
            target.flags = source.flags;
            target.max_depth = source.max_depth;
            target.binary_chunk_size = source.binary_chunk_size;
            target.uri_read_bytes_limit = source.uri_read_bytes_limit;
            target.xpath_ops_limit = source.xpath_ops_limit;
            target.max_transforms = source.max_transforms;
            target.enabled_uris = source.enabled_uris;
            target.pre_exec_callback = source.pre_exec_callback;
            // The copy appends, so the destination's own list is emptied
            // first: the preferences are replaced, never merged.
            xmlSecPtrListEmpty(&raw mut target.enabled_transforms);
            if xmlSecPtrListCopy(
                &raw mut target.enabled_transforms,
                &raw mut source.enabled_transforms,
            ) < 0
            {
                errors::internal(
                    here!("xmlSecTransformCtxCopyUserPref"),
                    std::ptr::null(),
                    c"xmlSecPtrListCopy(enabledTransforms)",
                );
                return -1;
            }
        }
        0
    })
}

/// The context `$ctx` still building its chain, after libxmlsec1's
/// assertions inside the entry point `$func`, or `$ret`.
macro_rules! building_or {
    ($ctx:expr, $func:literal, $ret:expr) => {{
        check!(!$ctx.is_null(), $func, c"ctx != NULL", $ret);
        // SAFETY: the caller passes an initialized context.
        let context = unsafe { &mut *$ctx };
        check!(
            context.status == STATUS_NONE,
            $func,
            c"ctx->status == xmlSecTransformStatusNone",
            $ret
        );
        context
    }};
}

/// As [`building_or`], for a context that has no result yet, with the
/// assertions in libxmlsec1's order.
macro_rules! fresh_or {
    ($ctx:expr, $func:literal, $ret:expr) => {{
        check!(!$ctx.is_null(), $func, c"ctx != NULL", $ret);
        // SAFETY: the caller passes an initialized context.
        let context = unsafe { &mut *$ctx };
        check!(
            context.result.is_null(),
            $func,
            c"ctx->result == NULL",
            $ret
        );
        check!(
            context.status == STATUS_NONE,
            $func,
            c"ctx->status == xmlSecTransformStatusNone",
            $ret
        );
        context
    }};
}

/// Whether `transform` may join the chain of `context`: a transform belongs
/// to one chain only, so one with a neighbour or already in this chain is
/// refused (a second link would drop one or loop the teardown).
///
/// # Safety
/// `transform` is a valid transform; the chain of `context` is valid.
unsafe fn free_for_chain(
    context: &XmlSecTransformCtx,
    transform: *mut XmlSecTransform,
    klass: &XmlSecTransformKlass,
    here: errors::Here,
) -> bool {
    let refuse = |message: &str| {
        errors::report(
            here!("xmlSecTransformCtxCheckFreeTransform"),
            klass.name.cast(),
            std::ptr::null(),
            errors::R_INVALID_OPERATION,
            message,
        );
        errors::internal(
            here,
            klass.name.cast(),
            c"xmlSecTransformCtxCheckFreeTransform",
        );
        false
    };
    // SAFETY: by the caller's contract.
    if unsafe { !(*transform).next.is_null() || !(*transform).prev.is_null() } {
        return refuse("transform is already connected to a transforms chain");
    }
    // A transform without neighbours is in this chain only as its sole
    // member, so comparing with the first one is enough; walking the chain
    // would make building N transforms cost N squared.
    if transform == context.first {
        return refuse("transform is already connected to this transforms chain");
    }
    true
}

/// `xmlSecTransformCtxAppend`: connects `transform` after the last one.
///
/// # Safety
/// `ctx` is null or an initialized context; `transform` is null or a valid
/// transform the context now owns.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxAppend(
    ctx: *mut XmlSecTransformCtx,
    transform: *mut XmlSecTransform,
) -> c_int {
    contain(-1, || {
        let context = building_or!(ctx, "xmlSecTransformCtxAppend", -1);
        let (_, klass) = valid_or!(transform, "xmlSecTransformCtxAppend", -1);
        // SAFETY: a valid transform and the context's valid chain.
        if !unsafe { free_for_chain(context, transform, klass, here!("xmlSecTransformCtxAppend")) }
        {
            return -1;
        }
        if context.last.is_null() {
            check!(
                context.first.is_null(),
                "xmlSecTransformCtxAppend",
                c"ctx->first == NULL",
                -1
            );
            context.first = transform;
        // SAFETY: by the caller's contract.
        } else if unsafe { xmlSecTransformConnect(context.last, transform, ctx) } < 0 {
            errors::internal(
                here!("xmlSecTransformCtxAppend"),
                klass.name.cast(),
                c"xmlSecTransformConnect",
            );
            return -1;
        }
        context.last = transform;
        0
    })
}

/// `xmlSecTransformCtxPrepend`: connects `transform` before the first one.
///
/// # Safety
/// As for [`xmlSecTransformCtxAppend`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxPrepend(
    ctx: *mut XmlSecTransformCtx,
    transform: *mut XmlSecTransform,
) -> c_int {
    contain(-1, || {
        let context = building_or!(ctx, "xmlSecTransformCtxPrepend", -1);
        let (_, klass) = valid_or!(transform, "xmlSecTransformCtxPrepend", -1);
        // SAFETY: a valid transform and the context's valid chain.
        if !unsafe {
            free_for_chain(
                context,
                transform,
                klass,
                here!("xmlSecTransformCtxPrepend"),
            )
        } {
            return -1;
        }
        if context.first.is_null() {
            check!(
                context.last.is_null(),
                "xmlSecTransformCtxPrepend",
                c"ctx->last == NULL",
                -1
            );
            context.last = transform;
        // SAFETY: by the caller's contract.
        } else if unsafe { xmlSecTransformConnect(transform, context.first, ctx) } < 0 {
            errors::internal(
                here!("xmlSecTransformCtxPrepend"),
                klass.name.cast(),
                c"xmlSecTransformConnect",
            );
            return -1;
        }
        context.first = transform;
        0
    })
}

/// Creates a transform of `id` and adds it at one end of the chain with
/// `add`, named `added` in reports from the entry point at `here`.
///
/// # Safety
/// `ctx` is a context still building; `id` is a klass.
unsafe fn create_and_add(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
    (add, added): (
        unsafe extern "C" fn(*mut XmlSecTransformCtx, *mut XmlSecTransform) -> c_int,
        &CStr,
    ),
    here: errors::Here,
) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    unsafe {
        let name = (*id).name.cast();
        let transform = xmlSecTransformCreate(id);
        if valid(transform).is_none() {
            errors::internal(here, name, c"xmlSecTransformCreate");
            return std::ptr::null_mut();
        }
        if add(ctx, transform) < 0 {
            errors::internal(here, name, added);
            xmlSecTransformDestroy(transform);
            return std::ptr::null_mut();
        }
        transform
    }
}

/// `xmlSecTransformCtxCreateAndAppend`.
///
/// # Safety
/// `ctx` is null or an initialized context; `id` is null or a klass.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxCreateAndAppend(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
) -> *mut XmlSecTransform {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        building_or!(ctx, "xmlSecTransformCtxCreateAndAppend", null);
        check!(
            !id.is_null(),
            "xmlSecTransformCtxCreateAndAppend",
            c"id != xmlSecTransformIdUnknown",
            null
        );
        // SAFETY: a building context and a klass.
        unsafe {
            create_and_add(
                ctx,
                id,
                (xmlSecTransformCtxAppend, c"xmlSecTransformCtxAppend"),
                here!("xmlSecTransformCtxCreateAndAppend"),
            )
        }
    })
}

/// `xmlSecTransformCtxCreateAndPrepend`.
///
/// # Safety
/// As for [`xmlSecTransformCtxCreateAndAppend`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxCreateAndPrepend(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
) -> *mut XmlSecTransform {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        building_or!(ctx, "xmlSecTransformCtxCreateAndPrepend", null);
        check!(
            !id.is_null(),
            "xmlSecTransformCtxCreateAndPrepend",
            c"id != xmlSecTransformIdUnknown",
            null
        );
        // SAFETY: a building context and a klass.
        unsafe {
            create_and_add(
                ctx,
                id,
                (xmlSecTransformCtxPrepend, c"xmlSecTransformCtxPrepend"),
                here!("xmlSecTransformCtxCreateAndPrepend"),
            )
        }
    })
}

/// `xmlSecTransformNodeRead`: creates the registered transform named by the
/// node's `Algorithm` attribute for `usage`, if the context enables it, and
/// lets the klass read its parameters from the node.
///
/// # Safety
/// `node` is null or a live element; `ctx` is null or an initialized
/// context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformNodeRead(
    node: *mut XmlNode,
    usage: c_uint,
    ctx: *mut XmlSecTransformCtx,
) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    unsafe { node_read(node, usage, ctx, super::OPERATION_NONE) }
}

/// [`xmlSecTransformNodeRead`] of a transform that reads its node for
/// `operation`, set before the klass reads it, as a caller that knows the
/// operation sets it: an `xmlSecEncCtx` knows it before it reads its method.
///
/// # Safety
/// As for [`xmlSecTransformNodeRead`].
unsafe fn node_read(
    node: *mut XmlNode,
    usage: c_uint,
    ctx: *mut XmlSecTransformCtx,
    operation: c_int,
) -> *mut XmlSecTransform {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        check!(
            !node.is_null(),
            "xmlSecTransformNodeRead",
            c"node != NULL",
            null
        );
        check!(
            !ctx.is_null(),
            "xmlSecTransformNodeRead",
            c"transformCtx != NULL",
            null
        );
        let here = here!("xmlSecTransformNodeRead");
        // The XML Signature schema requires the unqualified Algorithm
        // attribute, nonempty.
        let Some(href) = super::super::xmltree::required_attribute(node, "Algorithm") else {
            // SAFETY: a report about the caller's node.
            unsafe {
                errors::invalid_node_attribute(
                    here,
                    node,
                    c"Algorithm",
                    std::ptr::null(),
                    "empty or missing",
                );
            }
            return null;
        };
        // SAFETY: an initialized context; the value is NUL-terminated.
        unsafe { read_algorithm(node, href.as_ptr().cast(), usage, ctx, operation) }
    })
}

/// Whether a document may use the klass `id` in `ctx`: the klasses the
/// context enables decide, or the registry's enabled ones when it names none.
///
/// This is libxmlsec1's selection of klasses, a caller's own without a core
/// algorithm included, so it has no counterpart in the typed policy. It only
/// takes klasses away: what it leaves, the operation's policy admits or
/// refuses in the core.
///
/// # Safety
/// `ctx` is an initialized context; `id` is a klass.
unsafe fn admits(ctx: *mut XmlSecTransformCtx, id: *const XmlSecTransformKlass) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        let own = &raw mut (*ctx).enabled_transforms;
        if xmlSecPtrListGetSize(own) > 0 {
            registry::holds(own, id)
        } else {
            xmlSecTransformIdsIsEnabled(id) == 1
        }
    }
}

/// The registered klass of algorithm `href` for `usage`, when `ctx` enables
/// it; null after libxmlsec1's report at `here` otherwise.
///
/// # Safety
/// `ctx` is an initialized context; `href` is NUL-terminated.
pub(crate) unsafe fn enabled_klass(
    href: *const u8,
    usage: c_uint,
    ctx: *mut XmlSecTransformCtx,
    here: errors::Here,
) -> *const XmlSecTransformKlass {
    // SAFETY: by the caller's contract.
    unsafe {
        let id = xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), href, usage);
        if id.is_null() {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformIdsFindByHref",
                &format!("href={}", klass_text(href)),
            );
            return std::ptr::null();
        }
        if !admits(ctx, id) {
            report_disabled(id, here);
            return std::ptr::null();
        }
        id
    }
}

/// libxmlsec1's report at `here` that the klass `id` is not enabled.
///
/// # Safety
/// `id` is a klass.
unsafe fn report_disabled(id: *const XmlSecTransformKlass, here: errors::Here) {
    // SAFETY: by the caller's contract.
    unsafe {
        errors::report(
            here,
            (*id).name.cast(),
            std::ptr::null(),
            errors::R_TRANSFORM_DISABLED,
            &format!("href={}", klass_text((*id).href)),
        );
    }
}

/// The klass registered for `algorithm`, which a method names for `usage`
/// beside its own algorithm.
///
/// # Errors
/// Returns why there is none: no registered klass implements it.
pub(super) fn registered_klass(
    algorithm: &str,
    usage: c_uint,
) -> Result<*const XmlSecTransformKlass, String> {
    let registered = std::ffi::CString::new(algorithm).map_or(std::ptr::null(), |href| {
        // SAFETY: the process's registry and a NUL-terminated identifier.
        unsafe {
            xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), href.as_ptr().cast(), usage)
        }
    });
    if registered.is_null() {
        return Err(format!("algorithm {algorithm} is not registered"));
    }
    Ok(registered)
}

/// Whether `ctx` enables each klass of the null-terminated list `extra`;
/// `false` after libxmlsec1's report at `here` for the first it does not.
///
/// # Safety
/// `ctx` is an initialized context; `extra` is null or such a list.
pub(super) unsafe fn admits_extra(
    ctx: *mut XmlSecTransformCtx,
    mut extra: *const *const XmlSecTransformKlass,
    here: errors::Here,
) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        while !extra.is_null() && !(*extra).is_null() {
            if !admits(ctx, *extra) {
                report_disabled(*extra, here);
                return false;
            }
            extra = extra.add(1);
        }
    }
    true
}

/// The transform for algorithm `href` read from `node` for `operation`.
///
/// # Safety
/// As for [`xmlSecTransformNodeRead`]; `href` is NUL-terminated.
unsafe fn read_algorithm(
    node: *mut XmlNode,
    href: *const u8,
    usage: c_uint,
    ctx: *mut XmlSecTransformCtx,
    operation: c_int,
) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    unsafe {
        let here = here!("xmlSecTransformNodeRead");
        let id = enabled_klass(href, usage, ctx, here);
        if id.is_null() {
            return std::ptr::null_mut();
        }
        let name = (*id).name.cast();
        let transform = xmlSecTransformCreate(id);
        let Some((_, klass)) = valid(transform) else {
            errors::internal(here, name, c"xmlSecTransformCreate(id)");
            return std::ptr::null_mut();
        };
        // The public readers name no operation and keep the one the klass's
        // initializer chose (Base64 decodes), as libxmlsec1's reader does.
        if operation != super::OPERATION_NONE {
            (*transform).operation = operation;
        }
        if let Some(read_node) = klass.read_node
            && read_node(transform, node, ctx) < 0
        {
            errors::internal(here, name, c"readNode");
            xmlSecTransformDestroy(transform);
            return std::ptr::null_mut();
        }
        if let Some(extra_algorithms) = klass.get_extra_algorithms
            && !admits_extra(ctx, extra_algorithms(transform), here)
        {
            xmlSecTransformDestroy(transform);
            return std::ptr::null_mut();
        }
        (*transform).here_node = node;
        transform
    }
}

/// `xmlSecTransformCtxNodeRead`: reads a transform from `node` and appends it.
///
/// # Safety
/// `ctx` is null or an initialized context; `node` is null or a live
/// element.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxNodeRead(
    ctx: *mut XmlSecTransformCtx,
    node: *mut XmlNode,
    usage: c_uint,
) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    unsafe { ctx_node_read_for(ctx, node, usage, super::OPERATION_NONE) }
}

/// [`xmlSecTransformCtxNodeRead`] of a transform that reads its node for
/// `operation`, so a klass whose parameters fall under that operation's
/// policy reads them under it.
///
/// # Safety
/// As for [`xmlSecTransformCtxNodeRead`].
pub(crate) unsafe fn ctx_node_read_for(
    ctx: *mut XmlSecTransformCtx,
    node: *mut XmlNode,
    usage: c_uint,
    operation: c_int,
) -> *mut XmlSecTransform {
    contain(std::ptr::null_mut(), || {
        let null = std::ptr::null_mut();
        building_or!(ctx, "xmlSecTransformCtxNodeRead", null);
        check!(
            !node.is_null(),
            "xmlSecTransformCtxNodeRead",
            c"node != NULL",
            null
        );
        let here = here!("xmlSecTransformCtxNodeRead");
        // SAFETY: by the caller's contract.
        unsafe {
            let transform = node_read(node, usage, ctx, operation);
            if transform.is_null() {
                let name = name_for_report(node);
                errors::internal(here, name.as_ptr(), c"xmlSecTransformNodeRead");
                return transform;
            }
            if xmlSecTransformCtxAppend(ctx, transform) < 0 {
                errors::internal(
                    here,
                    (*(*transform).id).name.cast(),
                    c"xmlSecTransformCtxAppend",
                );
                xmlSecTransformDestroy(transform);
                return null;
            }
            transform
        }
    })
}

/// `xmlSecTransformCtxNodesListRead`: reads every `dsig:Transform` child of
/// `node` in order and appends it, marked as specified by the document; any
/// other element child fails the read, and so does a child past the policy's
/// `max_transforms_per_reference`, which the context's `maxTransforms`
/// narrows unless it is 0. While the chain names no operation, the policy's
/// is the largest of any operation's, and the run applies its own.
///
/// # Safety
/// As for [`xmlSecTransformCtxNodeRead`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxNodesListRead(
    ctx: *mut XmlSecTransformCtx,
    node: *mut XmlNode,
    usage: c_uint,
) -> c_int {
    contain(-1, || {
        building_or!(ctx, "xmlSecTransformCtxNodesListRead", -1);
        check!(
            !node.is_null(),
            "xmlSecTransformCtxNodesListRead",
            c"node != NULL",
            -1
        );
        let here = here!("xmlSecTransformCtxNodesListRead");
        // SAFETY: by the caller's contract.
        unsafe {
            let Some(scope) = read_scope(ctx, here) else {
                return -1;
            };
            let mut resources = scope.pinned.verification.resources.clone();
            resources.max_transforms_per_reference =
                scope.bound(|resources| resources.max_transforms_per_reference);
            policy::narrow(
                &mut resources.max_transforms_per_reference,
                (*ctx).max_transforms,
            );
            let mut current = next_element(nodes::first_child(node));
            let mut children = 0_usize;
            while !current.is_null()
                && xmlSecCheckNodeName(current, xmlSecNodeTransform.as_ptr(), xmlSecDSigNs.as_ptr())
                    != 0
            {
                // Bounded by the document's element count, which fits usize.
                children += 1;
                if let Err(violation) = resources.validate_transform_count(children) {
                    errors::count_refused(
                        here,
                        c"Transforms",
                        errors::R_MAX_TRANSFORMS_CHILDREN,
                        &violation,
                    );
                    return -1;
                }
                let transform = xmlSecTransformNodeRead(current, usage, ctx);
                if transform.is_null() {
                    let name = name_for_report(current);
                    errors::internal(here, name.as_ptr(), c"xmlSecTransformNodeRead");
                    return -1;
                }
                (*transform).flags |= FLAGS_USER_SPECIFIED;
                if xmlSecTransformCtxAppend(ctx, transform) < 0 {
                    errors::internal(
                        here,
                        (*(*transform).id).name.cast(),
                        c"xmlSecTransformCtxAppend",
                    );
                    xmlSecTransformDestroy(transform);
                    return -1;
                }
                current = next_element(nodes::next(current));
            }
            if current.is_null() {
                0
            } else {
                errors::unexpected_node(here, current, std::ptr::null());
                -1
            }
        }
    })
}

/// A libxml2-allocated copy of `bytes` with a NUL.
fn duplicate(bytes: &[u8]) -> *mut u8 {
    let copy = malloc(bytes.len() + 1).cast::<u8>();
    if !copy.is_null() {
        // SAFETY: `copy` holds `bytes.len() + 1` bytes.
        unsafe {
            bytes.as_ptr().copy_to(copy, bytes.len());
            copy.add(bytes.len()).write(0);
        }
    }
    copy
}

/// `xmlSecTransformCtxSetUri`: records the URI of the chain's input and,
/// for a fragment, prepends the transform that selects it: `XPointer` for
/// `#xpointer(...)`, `#xmlns(...)` and bare names (as `xpointer(id('...'))`
/// without comments), or the `Visa3D` id lookup when the context asks for it.
///
/// # Safety
/// `ctx` is null or an initialized context; `uri` is null or
/// NUL-terminated; `here` is null or a live node.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxSetUri(
    ctx: *mut XmlSecTransformCtx,
    uri: *const u8,
    here: *mut XmlNode,
) -> c_int {
    contain(-1, || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxSetUri",
            c"ctx != NULL",
            -1
        );
        // SAFETY: the caller passes an initialized context.
        let context = unsafe { &mut *ctx };
        check!(
            context.uri.is_null(),
            "xmlSecTransformCtxSetUri",
            c"ctx->uri == NULL",
            -1
        );
        check!(
            context.xptr_expr.is_null(),
            "xmlSecTransformCtxSetUri",
            c"ctx->xptrExpr == NULL",
            -1
        );
        check!(
            context.status == STATUS_NONE,
            "xmlSecTransformCtxSetUri",
            c"ctx->status == xmlSecTransformStatusNone",
            -1
        );
        check!(
            !here.is_null(),
            "xmlSecTransformCtxSetUri",
            c"hereNode != NULL",
            -1
        );
        let location = here!("xmlSecTransformCtxSetUri");
        // SAFETY: by the caller's contract.
        unsafe {
            let text = if uri.is_null() {
                &[][..]
            } else {
                CStr::from_ptr(uri.cast()).to_bytes()
            };
            if super::xmlSecTransformUriTypeCheck(context.enabled_uris, uri) != 1 {
                // libxmlsec1 reports this refusal with the key-data-size
                // reason; a drop-in reports the same code.
                errors::report(
                    location,
                    std::ptr::null(),
                    std::ptr::null(),
                    errors::R_INVALID_URI_TYPE,
                    &format!("uri={}", text_or_null(uri, text)),
                );
                return -1;
            }
            if text.is_empty() {
                return 0;
            }
            // An external URI resolves against this element's XML Base to the
            // key bytes the caller added for it are found under.
            if text[0] != b'#' {
                run_budget(ctx).uri_node = std::ptr::NonNull::new(here);
            }
            let Some(hash) = text.iter().position(|&byte| byte == b'#') else {
                context.uri = duplicate(text);
                return stored(context.uri, location, text);
            };
            if text == b"#xpointer(/)" {
                context.xptr_expr = duplicate(text);
                return stored(context.xptr_expr, location, text);
            }
            context.uri = duplicate(&text[..hash]);
            if stored(context.uri, location, text) < 0 {
                return -1;
            }
            context.xptr_expr = duplicate(&text[hash..]);
            if stored(context.xptr_expr, location, &text[hash..]) < 0 {
                return -1;
            }
            let fragment = &text[hash..];
            select_fragment(ctx, fragment, here, text)
        }
    })
}

/// Whether `ctx` enables the klass `id` (every klass while its list is
/// empty); otherwise reports the refusal of `uri` at `here`.
///
/// # Safety
/// `ctx` is an initialized context; `id` a registered klass.
unsafe fn uri_klass_enabled(
    ctx: *mut XmlSecTransformCtx,
    id: *const XmlSecTransformKlass,
    here: errors::Here,
    uri: &[u8],
) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        if admits(ctx, id) {
            return true;
        }
        errors::report(
            here,
            (*id).name.cast(),
            std::ptr::null(),
            errors::R_TRANSFORM_DISABLED,
            &format!("uri={}", String::from_utf8_lossy(uri)),
        );
        false
    }
}

/// `uri` for a report: its text, or `NULL` as libxmlsec1's
/// `xmlSecErrorsSafeString` writes a null string.
fn text_or_null(uri: *const u8, text: &[u8]) -> std::borrow::Cow<'_, str> {
    if uri.is_null() {
        "NULL".into()
    } else {
        String::from_utf8_lossy(text)
    }
}

/// 0 when `copy` holds the copy of `text`, otherwise reports libxmlsec1's
/// `xmlSecStrdupError` and returns -1.
fn stored(copy: *mut u8, here: errors::Here, text: &[u8]) -> c_int {
    if copy.is_null() {
        errors::strdup_failed(here, std::ptr::null(), text);
        -1
    } else {
        0
    }
}

/// Prepends the transform that selects `fragment` (starting with `#`) of
/// `uri`, when the context enables that transform.
///
/// # Safety
/// `ctx` is an initialized context still building; `here` is a live node.
unsafe fn select_fragment(
    ctx: *mut XmlSecTransformCtx,
    fragment: &[u8],
    here: *mut XmlNode,
    uri: &[u8],
) -> c_int {
    let location = here!("xmlSecTransformCtxSetUri");
    // SAFETY: by the caller's contract.
    unsafe {
        let visa3d = (*ctx).flags & FLAGS_USE_VISA3D_HACK != 0;
        let scheme = fragment.starts_with(b"#xpointer(") || fragment.starts_with(b"#xmlns(");
        // A bare name is an id reference, written into the XPath string
        // literal of `xpointer(id('...'))` below: a quote would end the
        // literal and a parenthesis or circumflex change the scheme data
        // (XPointer Framework section 3.1, `escaped`). libxmlsec1 refuses
        // the quote, parentheses and `%` (no XML Name holds one, and a later
        // percent-decoding could turn an escape into those) before it
        // consults the enabled list; the circumflex is refused alike.
        if !scheme
            && !visa3d
            && fragment[1..]
                .iter()
                .any(|byte| matches!(byte, b'\'' | b'(' | b')' | b'^' | b'%'))
        {
            // libxmlsec1's `xmlSecOtherError2`: the message as it is.
            errors::report(
                location,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_FORMAT,
                &format!(
                    "invalid character in barename xpointer fragment: uri={}",
                    String::from_utf8_lossy(uri)
                ),
            );
            return -1;
        }
        // An expression the document writes, and the hack, are held to the
        // enabled list as a `Transform` element is. A bare name is not: the
        // library selects its id with the transform itself, as XMLDSig 1.1
        // section 4.4.3.3 has a same-document reference dereferenced, like
        // the canonicalization a chain gets without naming it.
        let checked = if scheme {
            Some(xpath::xpointer())
        } else if visa3d {
            Some(xpath::visa3d_hack())
        } else {
            None
        };
        if let Some(klass) = checked
            && !uri_klass_enabled(ctx, klass, location, uri)
        {
            return -1;
        }
        let (expression, kind) = if scheme {
            (fragment[1..].to_vec(), TREE)
        } else if visa3d {
            let transform = xmlSecTransformCtxCreateAndPrepend(ctx, xpath::visa3d_hack());
            let Some((_, klass)) = valid(transform) else {
                errors::internal(
                    location,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCreateAndPrepend(xmlSecTransformVisa3DHackId)",
                );
                return -1;
            };
            let id = duplicate(&fragment[1..]);
            let result = xpath::xmlSecTransformVisa3DHackSetID(transform, id);
            free(id.cast::<c_void>());
            if result < 0 {
                errors::internal(
                    location,
                    klass.name.cast(),
                    c"xmlSecTransformVisa3DHackSetID",
                );
            }
            return result;
        } else {
            // `xpointer(id('...'))` handles numeric and other names an
            // XPointer shorthand cannot; the name was checked above.
            let mut expression = b"xpointer(id('".to_vec();
            expression.extend_from_slice(&fragment[1..]);
            expression.extend_from_slice(b"'))");
            (expression, TREE_WITHOUT_COMMENTS)
        };
        let transform = xmlSecTransformCtxCreateAndPrepend(ctx, xpath::xpointer());
        let Some((_, klass)) = valid(transform) else {
            errors::internal(
                location,
                std::ptr::null(),
                c"xmlSecTransformCtxCreateAndPrepend(xmlSecTransformXPointerId)",
            );
            return -1;
        };
        let copy = duplicate(&expression);
        if copy.is_null() {
            errors::malloc_failed(location, std::ptr::null(), expression.len() + 1);
            return -1;
        }
        let result = xpath::xmlSecTransformXPointerSetExpr(transform, copy, kind, here);
        free(copy.cast::<c_void>());
        if result < 0 {
            errors::internal(
                location,
                klass.name.cast(),
                c"xmlSecTransformXPointerSetExpr",
            );
        }
        result
    }
}

/// `xmlSecTransformCtxPrepare`: appends the memory-buffer terminal that
/// becomes `result`, prepends the XML parser or inclusive C14N when the
/// first transform cannot take `input_type`, runs the pre-execute callback,
/// and starts the run.
///
/// # Safety
/// `ctx` is null or an initialized context.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxPrepare(
    ctx: *mut XmlSecTransformCtx,
    input_type: u8,
) -> c_int {
    contain(-1, || {
        let context = fresh_or!(ctx, "xmlSecTransformCtxPrepare", -1);
        let here = here!("xmlSecTransformCtxPrepare");
        // The chain is bounded by the policy as a core reference's is:
        // every execution passes here, before any transform runs, and
        // the bound also limits the push recursion through the chain.
        // SAFETY: an initialized context, reached through its borrow.
        let Some((pinned, side)) = (unsafe { run_scope(&raw mut *context, here) }) else {
            return -1;
        };
        let max = pinned.of(side).resources().max_transforms_per_reference;
        let mut length = 0usize;
        let mut current = context.first;
        while !current.is_null() {
            length += 1;
            if length > max {
                errors::limit_exceeded(here, std::ptr::null(), "max_transforms_per_reference", max);
                return -1;
            }
            // SAFETY: the chain's transforms are live.
            current = unsafe { (*current).next };
        }
        // SAFETY: a building context; its transforms are live.
        unsafe {
            let terminal = xmlSecTransformCtxCreateAndAppend(ctx, builtin::mem_buf());
            let Some((_, klass)) = valid(terminal) else {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCreateAndAppend(xmlSecTransformMemBufId)",
                );
                return -1;
            };
            (*ctx).result = builtin::xmlSecTransformMemBufGetBuffer(terminal);
            if (*ctx).result.is_null() {
                errors::internal(
                    here,
                    klass.name.cast(),
                    c"xmlSecTransformMemBufGetBuffer(xmlSecTransformMemBufId)",
                );
                return -1;
            }
            let first_type = xmlSecTransformGetDataType((*ctx).first, MODE_PUSH, ctx);
            if first_type & DATA_BIN == 0 && input_type & DATA_BIN != 0 {
                if xmlSecTransformCtxCreateAndPrepend(ctx, parser::xml_parser()).is_null() {
                    errors::internal(
                        here,
                        std::ptr::null(),
                        c"xmlSecTransformCtxCreateAndPrepend(xmlSecTransformXmlParserId)",
                    );
                    return -1;
                }
            } else if first_type & DATA_XML == 0 && input_type & DATA_XML != 0 {
                // Base64 reads the text of a node set (XMLDSig 1.1 section 6.6.2),
                // as Connect gives it after a node-set transform: canonical XML
                // would feed markup to the decoder.
                let adapter = if std::ptr::eq((*(*ctx).first).id, builtin::base64()) {
                    builtin::remove_xml_tags_c14n()
                } else {
                    builtin::incl_c14n()
                };
                if xmlSecTransformCtxCreateAndPrepend(ctx, adapter).is_null() {
                    errors::internal(
                        here,
                        std::ptr::null(),
                        c"xmlSecTransformCtxCreateAndPrepend(xmlSecTransformInclC14NId)",
                    );
                    return -1;
                }
            }
            if let Some(callback) = (*ctx).pre_exec_callback
                && callback(ctx) < 0
            {
                errors::internal(here, std::ptr::null(), c"ctx->preExecCallback");
                return -1;
            }
            (*ctx).status = STATUS_WORKING;
        }
        0
    })
}

/// `xmlSecTransformCtxBinaryExecute`: runs the chain on `size` bytes.
///
/// # Safety
/// `ctx` is null or an initialized context; `data` is null or readable for
/// `size` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxBinaryExecute(
    ctx: *mut XmlSecTransformCtx,
    data: *const u8,
    size: usize,
) -> c_int {
    contain(-1, || {
        let context = fresh_or!(ctx, "xmlSecTransformCtxBinaryExecute", -1);
        check!(
            context.uri.is_null(),
            "xmlSecTransformCtxBinaryExecute",
            c"ctx->uri == NULL",
            -1
        );
        // SAFETY: by the caller's contract.
        unsafe { execute_on_bytes(ctx, data, size) }
    })
}

/// Runs the fresh chain of `ctx` on `size` bytes, as
/// `xmlSecTransformCtxBinaryExecute` does; a chain whose URI names those
/// bytes runs on them as they were read, without opening the URI again.
///
/// # Safety
/// `ctx` is an initialized, fresh context; `data` is null or readable for
/// `size` bytes.
pub(crate) unsafe fn execute_on_bytes(
    ctx: *mut XmlSecTransformCtx,
    data: *const u8,
    size: usize,
) -> c_int {
    let here = here!("xmlSecTransformCtxBinaryExecute");
    // SAFETY: by the caller's contract.
    unsafe {
        if xmlSecTransformCtxPrepare(ctx, DATA_BIN) < 0 {
            errors::internal(
                here,
                std::ptr::null(),
                c"xmlSecTransformCtxPrepare(TypeBin)",
            );
            return -1;
        }
        if xmlSecTransformPushBin((*ctx).first, data, size, 1, ctx) < 0 {
            errors::internal_with(
                here,
                std::ptr::null(),
                c"xmlSecTransformPushBin",
                &format!("dataSize={size}"),
            );
            return -1;
        }
        if !super::chain_finished(ctx) {
            errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxCheckFinished");
            return -1;
        }
        (*ctx).status = STATUS_FINISHED;
    }
    0
}

/// `xmlSecTransformCtxUriExecute`: runs the chain on the resource `uri`
/// names, read through the URI input transform.
///
/// # Safety
/// `ctx` is null or an initialized context; `uri` is null or
/// NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxUriExecute(
    ctx: *mut XmlSecTransformCtx,
    uri: *const u8,
) -> c_int {
    contain(-1, || {
        let context = building_or!(ctx, "xmlSecTransformCtxUriExecute", -1);
        check!(
            !uri.is_null(),
            "xmlSecTransformCtxUriExecute",
            c"uri != NULL",
            -1
        );
        check!(
            context.uri.is_null()
                || uri == context.uri.cast_const()
                // SAFETY: both strings are NUL-terminated.
                || unsafe { super::super::tree::xmlStrEqual(uri, context.uri) } != 0,
            "xmlSecTransformCtxUriExecute",
            c"(ctx->uri == NULL) || (uri == ctx->uri) || xmlStrEqual(uri, ctx->uri)",
            -1
        );
        let here = here!("xmlSecTransformCtxUriExecute");
        // SAFETY: by the caller's contract.
        unsafe {
            let input = xmlSecTransformCtxCreateAndPrepend(ctx, io::input_uri());
            if input.is_null() {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxCreateAndPrepend(xmlSecTransformInputURIId)",
                );
                return -1;
            }
            let name = (*(*input).id).name.cast();
            // The URI is admitted under the run's policy revision, by the
            // classes of the key reference a KeyInfo read runs it for, or
            // else of the references of the operation the chain serves.
            let Some((pinned, side)) = run_scope(ctx, here) else {
                return -1;
            };
            let classes = run_budget(ctx).uris.unwrap_or(pinned.of(side).references());
            // Bytes the caller added for the resource stand in for the
            // callbacks, read within the same limits.
            // Their first read releases their room from the operation's
            // reservation: the pump reads them and runs the chain's
            // transforms over them within one call, so a stylesheet of the
            // chain does not see them charged and reserved at once, while a
            // run that fails before reading leaves them reserved.
            let opened = match supplied_for(ctx, uri, &pinned, side) {
                Some(supplied) => {
                    io::open_bytes(input, uri, classes, supplied.bytes, supplied.reserved)
                }
                None => io::open(input, uri, Some(classes)),
            };
            if opened < 0 {
                errors::internal_with(
                    here,
                    name,
                    c"xmlSecTransformInputURIOpen",
                    &format!("uri={}", klass_text(uri)),
                );
                return -1;
            }
            // A failed run closes the stream at once, releasing its source,
            // as libxmlsec1 does; a failed close is reported and ignored.
            let close_after_failure = || {
                if io::xmlSecTransformInputURIClose(input) < 0 {
                    errors::internal(here, name, c"xmlSecTransformInputURIClose");
                }
            };
            if xmlSecTransformCtxPrepare(ctx, DATA_UNKNOWN) < 0 {
                errors::internal(here, name, c"xmlSecTransformCtxPrepare(TypeUnknown)");
                close_after_failure();
                return -1;
            }
            let pumped = xmlSecTransformPump(input, (*input).next, ctx);
            if pumped < 0 {
                errors::internal(here, name, c"xmlSecTransformPump");
                close_after_failure();
                return -1;
            }
            if io::xmlSecTransformInputURIClose(input) < 0 {
                errors::internal(here, name, c"xmlSecTransformInputURIClose");
                return -1;
            }
            if !super::chain_finished(ctx) {
                errors::internal(here, name, c"xmlSecTransformCtxCheckFinished");
                return -1;
            }
            (*ctx).status = STATUS_FINISHED;
        }
        0
    })
}

/// `xmlSecTransformCtxXmlExecute`: runs the chain on the node set `nodes`.
///
/// # Safety
/// `ctx` is null or an initialized context; `nodes` is null or a node set.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxXmlExecute(
    ctx: *mut XmlSecTransformCtx,
    nodes: *mut XmlSecNodeSet,
) -> c_int {
    contain(-1, || {
        let context = fresh_or!(ctx, "xmlSecTransformCtxXmlExecute", -1);
        check!(
            !nodes.is_null(),
            "xmlSecTransformCtxXmlExecute",
            c"nodes != NULL",
            -1
        );
        check!(
            // SAFETY: a context's URI is null or NUL-terminated.
            context.uri.is_null() || unsafe { CStr::from_ptr(context.uri.cast()) }.is_empty(),
            "xmlSecTransformCtxXmlExecute",
            c"(ctx->uri == NULL) || (xmlStrlen(ctx->uri) == 0)",
            -1
        );
        let here = here!("xmlSecTransformCtxXmlExecute");
        // SAFETY: by the caller's contract.
        unsafe {
            if xmlSecTransformCtxPrepare(ctx, DATA_XML) < 0 {
                errors::internal(
                    here,
                    std::ptr::null(),
                    c"xmlSecTransformCtxPrepare(TypeXml)",
                );
                return -1;
            }
            if xmlSecTransformPushXml((*ctx).first, nodes, ctx) < 0 {
                errors::internal(
                    here,
                    (*(*(*ctx).first).id).name.cast(),
                    c"xmlSecTransformPushXml",
                );
                return -1;
            }
            if !super::chain_finished(ctx) {
                errors::internal(
                    here,
                    (*(*(*ctx).first).id).name.cast(),
                    c"xmlSecTransformCtxCheckFinished",
                );
                return -1;
            }
            (*ctx).status = STATUS_FINISHED;
        }
        0
    })
}

/// `xmlSecTransformCtxExecute`: runs the chain on `doc`: the whole document
/// without comments for an empty URI, the `XPointer` selection for a
/// same-document fragment, or the resource for any other URI.
///
/// # Safety
/// `ctx` is null or an initialized context; `doc` is null or a live
/// document.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxExecute(
    ctx: *mut XmlSecTransformCtx,
    doc: *mut XmlDoc,
) -> c_int {
    contain(-1, || {
        let context = fresh_or!(ctx, "xmlSecTransformCtxExecute", -1);
        check!(
            !doc.is_null(),
            "xmlSecTransformCtxExecute",
            c"doc != NULL",
            -1
        );
        let here = here!("xmlSecTransformCtxExecute");
        // SAFETY: by the caller's contract.
        unsafe {
            let empty = |text: *mut u8| text.is_null() || CStr::from_ptr(text.cast()).is_empty();
            if !empty(context.uri) {
                let result = xmlSecTransformCtxUriExecute(ctx, context.uri);
                if result < 0 {
                    errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxUriExecute");
                }
                return result;
            }
            // The XPointer transform selects its own nodes from the document.
            let (nodes, built) = if empty(context.xptr_expr) {
                (
                    xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 0, 0),
                    c"xmlSecNodeSetGetChildren",
                )
            } else {
                (
                    xmlSecNodeSetCreate(doc, std::ptr::null_mut(), NORMAL),
                    c"xmlSecNodeSetCreate",
                )
            };
            if nodes.is_null() {
                errors::internal(here, std::ptr::null(), built);
                return -1;
            }
            let result = xmlSecTransformCtxXmlExecute(ctx, nodes);
            if result < 0 {
                errors::internal(here, std::ptr::null(), c"xmlSecTransformCtxXmlExecute");
            }
            xmlSecNodeSetDestroy(nodes);
            result
        }
    })
}

/// The bytes the caller added for the resource `uri` names in the run of
/// `ctx`: the URI resolved against the XML Base of the element that named it
/// (`xmlSecTransformCtxSetUri`), the key the core looks bytes up by; `None`
/// when the operation has none for it, or the key cannot be resolved, so the
/// callbacks read it.
///
/// # Safety
/// `ctx` is an initialized context whose run's operation holds its reading
/// of the bytes; `uri` is NUL-terminated.
unsafe fn supplied_for<'a>(
    ctx: *mut XmlSecTransformCtx,
    uri: *const u8,
    pinned: &policy::Pinned,
    side: policy::Side,
) -> Option<SuppliedRead<'a>> {
    // SAFETY: by the caller's contract.
    let run = unsafe { run_budget(ctx) };
    let (supplied, element) = (run.supplied?, run.uri_node?);
    // SAFETY: a NUL-terminated URI.
    let uri = unsafe { CStr::from_ptr(uri.cast()) }.to_str().ok()?;
    let origin = nodes::tree_node(element.as_ptr())
        .map(|(_, node)| xml_sec::document::external::ExternalNode::from(node))?;
    let key = policy::with_document_policy!(pinned.of(side), |policy| {
        let (document, _) = xml_sec_libxml2::document::snapshot(element.as_ptr(), policy).ok()?;
        resource_keys(&document, std::iter::once((origin, uri)), &policy.resources)
            .ok()?
            .pop()
    })?;
    // SAFETY: the run's operation holds its reading.
    let bytes = unsafe { supplied.map() }.get(&key).map(Vec::as_slice)?;
    // SAFETY: the run's operation holds its reading.
    let reserved = unsafe { supplied.reservation() }
        .map(|reservation| io::AddedReservation { reservation, key });
    Some(SuppliedRead { bytes, reserved })
}

/// Bytes the caller added for a resource, and the operation's reservation
/// of them, which the core's stylesheets read around until the bytes are
/// read.
struct SuppliedRead<'a> {
    bytes: &'a [u8],
    reserved: Option<io::AddedReservation<'a>>,
}

/// The external resources one operation read, each under the URI its
/// element carries, as the caller's input callbacks were asked for it.
#[derive(Default)]
pub(crate) struct ReadResources {
    read: Vec<ReadResource>,
}

/// One resource of [`ReadResources`].
struct ReadResource {
    /// The element whose URI named the resource.
    origin: xml_sec::document::external::ExternalNode,
    /// The URI as the element carries it.
    uri: String,
    bytes: Vec<u8>,
}

impl ReadResources {
    /// Records the octets `origin`'s URI `uri` named.
    pub(crate) fn push(
        &mut self,
        origin: xml_sec::document::external::ExternalNode,
        uri: String,
        bytes: Vec<u8>,
    ) {
        self.read.push(ReadResource { origin, uri, bytes });
    }

    /// The resources keyed as the core looks them up in `document`, a
    /// tree-backed document of their tree: each URI resolved from its
    /// element against the XML Base it inherits, within `resources`'
    /// limits. The callbacks were handed the URI as written, as libxmlsec1
    /// hands it; the core resolves before it looks a resource up.
    ///
    /// # Errors
    /// The resolution's failure, or an element `document` does not hold.
    pub(crate) fn into_keyed(
        self,
        document: &xml_sec::document::XmlDocument,
        resources: &xml_sec::policy::ResourcePolicy,
    ) -> Result<KeyedResources, String> {
        let keys = resource_keys(
            document,
            self.read
                .iter()
                .map(|resource| (resource.origin, resource.uri.as_str())),
            resources,
        )?;
        let mut keyed = KeyedResources::default();
        for (resource, key) in self.read.into_iter().zip(keys) {
            // Two references to one resource keep the octets read first.
            keyed.by_key.entry(key).or_insert(resource.bytes);
        }
        Ok(keyed)
    }
}

/// The keys the core looks external resources up by in `document`, a
/// tree-backed document of their tree: each URI as its element carries it,
/// resolved from that element against the XML Base it inherits, within
/// `resources`' limits.
///
/// # Errors
/// The resolution's failure, or an element `document` does not hold.
pub(crate) fn resource_keys<'u>(
    document: &xml_sec::document::XmlDocument,
    references: impl Iterator<Item = (xml_sec::document::external::ExternalNode, &'u str)>,
    resources: &xml_sec::policy::ResourcePolicy,
) -> Result<Vec<String>, String> {
    document.with_view(|view| {
        references
            .map(|(origin, uri)| {
                let origin = view
                    .node_of_external(origin)
                    .ok_or("the element of an external reference is not in the document")?;
                xml_sec::xmldsig::uri::UriReferenceResolver::external_resource_key(
                    origin, uri, resources,
                )
                .map_err(|error| error.to_string())
            })
            .collect()
    })
}

/// External resources keyed as the core looks them up.
#[derive(Default)]
pub(crate) struct KeyedResources {
    /// The octets under each resolved key, handed to the core.
    pub(crate) by_key: std::collections::BTreeMap<String, Vec<u8>>,
}

/// The operation an external resource is read for: its pinned revision, the
/// side whose URI classes and limits govern the read, and what its earlier
/// reads spent, so every read of one operation shares one external-resource
/// allowance.
pub(crate) struct ResourceScope<'a> {
    pub(crate) pinned: &'a policy::Pinned,
    pub(crate) side: policy::Side,
    pub(crate) spent: policy::Spent,
    /// The limit that refused a read, which the core treats as a refusal of
    /// the whole operation, not a missing resource.
    pub(crate) refused_by: Option<Limit>,
    /// The octets of the chunk that limit refused after the callback
    /// transferred them, which the spent count leaves out.
    pub(crate) rejected: usize,
}

impl<'a> ResourceScope<'a> {
    /// Reads for `side` of the revision `pinned`, counting on from `spent`.
    pub(crate) const fn new(
        pinned: &'a policy::Pinned,
        side: policy::Side,
        spent: policy::Spent,
    ) -> Self {
        Self {
            pinned,
            side,
            spent,
            refused_by: None,
            rejected: 0,
        }
    }
}

/// What a pre-execute callback can change of a chain: its transforms in
/// order, with their klasses, operations, statuses (a transform the
/// callback ran) and `here` nodes (an enveloped signature transform finds
/// the signature it excludes from its node), its URI selection and the
/// flags and `max_depth` the core read before the callback (the historical
/// Relationship output and its depth; a klass reads the other flags when it
/// runs). A transform's own
/// settings (its key, an expression) live in its klass's context and are
/// watched by [`PreExecuteWatch`].
#[derive(PartialEq, Eq)]
struct ChainShape {
    transforms: Vec<(
        *const XmlSecTransform,
        *const XmlSecTransformKlass,
        c_int,
        c_int,
        *const XmlNode,
    )>,
    uri: Option<Vec<u8>>,
    xptr_expr: Option<Vec<u8>>,
    flags: c_uint,
    max_depth: c_uint,
}

std::thread_local! {
    /// The chains whose pre-execute callbacks run on this thread, innermost
    /// last: each chain's transforms and whether a callback changed a
    /// setting of one of them. A callback runs on its operation's thread,
    /// so another thread's work never marks this one's chains.
    static PRE_EXECUTING: std::cell::RefCell<Vec<(Vec<*const XmlSecTransform>, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Watches the settings of a chain's transforms while its pre-execute
/// callback runs, as the entry at `index` of [`PRE_EXECUTING`]; dropping it
/// ends the watch, and those of callbacks nested in it.
struct PreExecuteWatch {
    index: usize,
}

impl PreExecuteWatch {
    /// Starts watching `transforms`.
    fn start(transforms: Vec<*const XmlSecTransform>) -> Self {
        PRE_EXECUTING.with_borrow_mut(|chains| {
            chains.push((transforms, false));
            Self {
                index: chains.len() - 1,
            }
        })
    }

    /// Whether a setting of a watched transform changed.
    fn changed(&self) -> bool {
        PRE_EXECUTING
            .with_borrow(|chains| chains.get(self.index).is_some_and(|(_, changed)| *changed))
    }
}

impl Drop for PreExecuteWatch {
    fn drop(&mut self) {
        PRE_EXECUTING.with_borrow_mut(|chains| chains.truncate(self.index));
    }
}

/// Records that a setting of `transform` changes: a chain whose pre-execute
/// callback is running on this thread and holds it is then refused.
pub(crate) fn note_setting_change(transform: *const XmlSecTransform) {
    PRE_EXECUTING.with_borrow_mut(|chains| {
        for (transforms, changed) in chains.iter_mut() {
            if transforms.contains(&transform) {
                *changed = true;
            }
        }
    });
}

impl ChainShape {
    /// The shape of the chain of `ctx`.
    ///
    /// # Safety
    /// `ctx` is an initialized context.
    unsafe fn of(ctx: *mut XmlSecTransformCtx) -> Self {
        let text = |text: *mut u8| {
            (!text.is_null()).then(|| {
                // SAFETY: a NUL-terminated string of the context.
                unsafe { std::ffi::CStr::from_ptr(text.cast()) }
                    .to_bytes()
                    .to_vec()
            })
        };
        let mut transforms = Vec::new();
        // SAFETY: by the caller's contract; the chain's links are live.
        unsafe {
            let mut transform = (*ctx).first;
            while let Some(current) = transform.as_ref() {
                transforms.push((
                    transform.cast_const(),
                    current.id,
                    current.operation,
                    current.status,
                    current.here_node.cast_const(),
                ));
                transform = current.next;
            }
            Self {
                transforms,
                uri: text((*ctx).uri),
                xptr_expr: text((*ctx).xptr_expr),
                flags: (*ctx).flags & super::super::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY,
                max_depth: (*ctx).max_depth,
            }
        }
    }
}

/// Runs the pre-execute callback of `ctx`, a chain whose operation the core
/// runs from the document: a negative return refuses the operation, and so
/// does a callback that changed the chain or a setting of one of its
/// transforms, such as its key, a change the core would not see (libxmlsec1
/// lets the callback edit the chain it then runs itself). `false` after a
/// report at `here`.
///
/// # Safety
/// `ctx` is an initialized context whose callback is callable with it.
pub(crate) unsafe fn run_pre_execute(ctx: *mut XmlSecTransformCtx, here: errors::Here) -> bool {
    // SAFETY: by the caller's contract.
    unsafe { run_pre_executes(&[ctx], here) }
}

/// Runs the pre-execute callbacks of `chains`, chains of one operation the
/// core runs from the document, in order, as [`run_pre_execute`] runs one:
/// every chain is watched from before the first callback until the last
/// returns, so a callback changing another chain, through state of its own,
/// refuses the operation too. `false` after a report at `here`.
///
/// # Safety
/// `chains` are initialized contexts whose callbacks are callable with them.
pub(crate) unsafe fn run_pre_executes(
    chains: &[*mut XmlSecTransformCtx],
    here: errors::Here,
) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        if chains.iter().all(|&ctx| (*ctx).pre_exec_callback.is_none()) {
            return true;
        }
        let before: Vec<ChainShape> = chains.iter().map(|&ctx| ChainShape::of(ctx)).collect();
        let watch = PreExecuteWatch::start(
            before
                .iter()
                .flat_map(|shape| shape.transforms.iter().map(|&(transform, ..)| transform))
                .collect(),
        );
        for &ctx in chains {
            if let Some(callback) = (*ctx).pre_exec_callback
                && callback(ctx) < 0
            {
                errors::internal(here, std::ptr::null(), c"ctx->preExecCallback");
                return false;
            }
        }
        if watch.changed()
            || chains
                .iter()
                .zip(&before)
                .any(|(&ctx, shape)| ChainShape::of(ctx) != *shape)
        {
            errors::not_implemented(
                here,
                "a pre-execute callback changed a chain the operation runs from the document",
            );
            return false;
        }
    }
    true
}

/// The octets of the external resource `uri` names, read through the
/// caller's input callbacks as a chain with no transform reads it: the
/// resource without its fragment, which the core selects in when the
/// operation's policy dereferences such fragments and refuses otherwise,
/// under the URI classes `prefs` enables and those of the operation `scope`
/// describes, within what is left of its external-resource budgets, which
/// the read charges. A core operation is handed these octets, as it performs
/// no I/O itself. `None` after a report.
///
/// # Safety
/// `prefs` is an initialized context; `here` a live node of `doc`.
pub(crate) unsafe fn read_resource(
    prefs: *mut XmlSecTransformCtx,
    uri: &[u8],
    here: *mut XmlNode,
    doc: *mut XmlDoc,
    scope: &mut ResourceScope<'_>,
) -> Option<Vec<u8>> {
    let location = here!("xmlSecTransformCtxUriExecute");
    let base = uri.splitn(2, |&byte| byte == b'#').next().unwrap_or(uri);
    // A limit that refused earlier work of the operation, a key lookup's
    // included, spent its budget: nothing more is read, and the refusal
    // names that limit.
    if let Some(limit) = scope.refused_by.or(scope.spent.refused_by) {
        scope.refused_by = Some(limit);
        // Nothing is transferred this time.
        scope.rejected = 0;
        errors::limit_exceeded(location, std::ptr::null(), limit.name, limit.max);
        return None;
    }
    let Ok(base) = std::ffi::CString::new(base) else {
        errors::invalid_data(location, std::ptr::null(), "a URI holding a NUL octet");
        return None;
    };
    // SAFETY: a context created and destroyed here; the caller's live node
    // and document.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        if ctx.is_null() {
            errors::internal(location, std::ptr::null(), c"xmlSecTransformCtxCreate");
            return None;
        }
        (*ctx).enabled_uris = (*prefs).enabled_uris;
        // The read is the reference's, whose context holds the application's
        // read limit (`xmlSecTransformCtxCopyUserPref`), as libxmlsec1 reads it.
        (*ctx).uri_read_bytes_limit = (*prefs).uri_read_bytes_limit;
        // The read is a part of its operation: that operation's revision and
        // side admit the URI and bound the octets, counted on from what its
        // earlier reads spent.
        seed_run(ctx, scope.pinned, scope.side, None, scope.spent);
        let bytes = (xmlSecTransformCtxSetUri(ctx, base.as_ptr().cast(), here) == 0
            && xmlSecTransformCtxExecute(ctx, doc) == 0)
            .then(|| {
                let result = (*ctx).result;
                let data = super::super::buffer::xmlSecBufferGetData(result);
                if data.is_null() {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        data,
                        super::super::buffer::xmlSecBufferGetSize(result),
                    )
                    .to_vec()
                }
            });
        scope.spent = run_spent(ctx);
        scope.refused_by = scope.refused_by.or(run_budget(ctx).refused_by);
        scope.rejected = run_budget(ctx).rejected;
        xmlSecTransformCtxDestroy(ctx);
        bytes
    }
}

/// The C string or `NULL` for display.
///
/// # Safety
/// `text` is null or NUL-terminated.
unsafe fn or_null(text: *const u8) -> String {
    // SAFETY: by the caller's contract.
    unsafe { klass_text(text) }
}

/// `xmlSecTransformCtxDebugDump`.
///
/// # Safety
/// `ctx` is null or an initialized context; `output` is null or a C
/// `FILE*`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxDebugDump(
    ctx: *mut XmlSecTransformCtx,
    output: *mut c_void,
) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxDebugDump",
            c"ctx != NULL",
        );
        check!(
            !output.is_null(),
            "xmlSecTransformCtxDebugDump",
            c"output != NULL",
        );
        // SAFETY: by the caller's contract.
        unsafe {
            let context = &mut *ctx;
            write_stream(
                output,
                &format!(
                    "== TRANSFORMS CTX (status={})\n== flags: 0x{:08x}\n== maxDepth: {}\n== maxTransforms: {}\n== uriReadBytesLimit: {}\n== xpathOpsLimit: {}\n== enabled uris: 0x{:08x}\n",
                    context.status,
                    context.flags,
                    context.max_depth,
                    context.max_transforms,
                    context.uri_read_bytes_limit,
                    context.xpath_ops_limit,
                    context.enabled_uris
                ),
            );
            if xmlSecPtrListGetSize(&raw mut context.enabled_transforms) > 0 {
                write_stream(output, "== enabled transforms: ");
                xmlSecTransformIdListDebugDump(&raw mut context.enabled_transforms, output);
            } else {
                write_stream(output, "== enabled transforms: all\n");
            }
            write_stream(
                output,
                &format!(
                    "=== uri: {}\n=== uri xpointer expr: {}\n",
                    or_null(context.uri),
                    or_null(context.xptr_expr)
                ),
            );
            let mut transform = context.first;
            while !transform.is_null() {
                xmlSecTransformDebugDump(transform, output);
                transform = (*transform).next;
            }
        }
    });
}

/// `xmlSecTransformCtxDebugXmlDump`.
///
/// # Safety
/// As for [`xmlSecTransformCtxDebugDump`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformCtxDebugXmlDump(
    ctx: *mut XmlSecTransformCtx,
    output: *mut c_void,
) {
    contain((), || {
        check!(
            !ctx.is_null(),
            "xmlSecTransformCtxDebugXmlDump",
            c"ctx != NULL",
        );
        check!(
            !output.is_null(),
            "xmlSecTransformCtxDebugXmlDump",
            c"output != NULL",
        );
        // SAFETY: by the caller's contract.
        unsafe {
            let context = &mut *ctx;
            write_stream(
                output,
                &format!(
                    "<TransformCtx status=\"{}\">\n<Flags>{:08x}</Flags>\n<MaxDepth>{}</MaxDepth>\n<MaxTransforms>{}</MaxTransforms>\n<UriReadBytesLimit>{}</UriReadBytesLimit>\n<XPathOpsLimit>{}</XPathOpsLimit>\n<EnabledUris>0x{:08x}</EnabledUris>\n",
                    context.status,
                    context.flags,
                    context.max_depth,
                    context.max_transforms,
                    context.uri_read_bytes_limit,
                    context.xpath_ops_limit,
                    context.enabled_uris
                ),
            );
            if xmlSecPtrListGetSize(&raw mut context.enabled_transforms) > 0 {
                write_stream(output, "<EnabledTransforms>\n");
                xmlSecTransformIdListDebugXmlDump(&raw mut context.enabled_transforms, output);
                write_stream(output, "</EnabledTransforms>\n");
            } else {
                write_stream(output, "<EnabledTransforms>all</EnabledTransforms>\n");
            }
            // libxmlsec1 prints both through xmlSecPrintXmlString, which
            // writes `NULL` for an unset one.
            write_stream(output, "<Uri>");
            xmlSecPrintXmlString(output, context.uri);
            write_stream(output, "</Uri>\n<UriXPointer>");
            xmlSecPrintXmlString(output, context.xptr_expr);
            write_stream(output, "</UriXPointer>\n");
            let mut transform = context.first;
            while !transform.is_null() {
                xmlSecTransformDebugXmlDump(transform, output);
                transform = (*transform).next;
            }
            write_stream(output, "</TransformCtx>\n");
        }
    });
}
