//! The XSLT klass (`XMLDSig` 1.1 section 6.6.5) and libxmlsec1's XSLT security
//! preferences.
//!
//! The klass reads the stylesheet the `<Transform>` element holds, as
//! libxmlsec1 does: its children written out with only the namespace
//! declarations they carry, then compiled as a document of their own. On the
//! last call it runs the core's XSLT transform over the octets it received,
//! under the policy of the run, and its output goes on down the chain.
//!
//! A stylesheet reads a file or URL only as [`resources`] lets it: through
//! the caller's input callbacks and added bytes, after the read check of the
//! library's preference block, and where the policy admits the location.
//! [`initialize`] installs the library's block, which forbids every option,
//! as the application-wide default for the library's lifetime, as libxmlsec1
//! does, and `xmlSecTransformXsltSetDefaultSecurityPrefs` takes the caller's
//! checks into it. The core writes no file or directory, so a check that
//! would let a stylesheet write is reported and not taken.

use std::ffi::{c_char, c_int};
use std::sync::atomic::{AtomicPtr, Ordering};

use xml_sec::xmldsig::TransformError;
use xml_sec::xmldsig::transforms::{
    ChainUsage, Transform, TransformChainPolicy, XsltStylesheet, execute_transforms_resuming,
};
use xml_sec::xmldsig::types::TransformData;
use xml_sec_libxslt::ffi as prefs;
use xml_sec_libxslt::security::{SecurityCheck, SecurityOption, SecurityPrefs};

use super::super::buffer::{
    xmlSecBufferAppend, xmlSecBufferEmpty, xmlSecBufferGetData, xmlSecBufferGetSize,
    xmlSecBufferRemoveHead,
};
use super::super::errors::{self, check, here};
use super::super::strings::{xmlSecHrefXslt, xmlSecNameXslt};
use super::super::tree::{XmlNode, nodes};
use super::super::{contain, policy};
use super::builtin::klass;
use super::ctx::{Limit, charge, read_scope, run_budget, run_scope};
use super::{
    STATUS_FAIL, STATUS_FINISHED, STATUS_NONE, STATUS_WORKING, USAGE_DSIG_TRANSFORM, WithContext,
    XmlSecTransform, XmlSecTransformCtx, XmlSecTransformKlass, context_or,
    xmlSecTransformDefaultPopBin, xmlSecTransformDefaultPushBin,
};

pub(crate) mod resources;
#[cfg(test)]
mod tests;

/// The compiled-to-be stylesheet of one transform, owned through the
/// object's tail: the one-step chain the core runs, empty until read.
type State = Option<[Transform; 1]>;

static XSLT: XmlSecTransformKlass = XmlSecTransformKlass {
    initialize: Some(object_initialize),
    finalize: Some(object_finalize),
    read_node: Some(read_node),
    push_bin: Some(xmlSecTransformDefaultPushBin),
    pop_bin: Some(xmlSecTransformDefaultPopBin),
    execute: Some(execute),
    ..klass(
        size_of::<WithContext<*mut State>>(),
        xmlSecNameXslt.as_ptr(),
        xmlSecHrefXslt.as_ptr(),
        USAGE_DSIG_TRANSFORM,
    )
};

/// The XSLT klass.
pub(crate) fn xslt() -> *const XmlSecTransformKlass {
    &raw const XSLT
}

/// `xmlSecTransformXsltGetKlass`.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformXsltGetKlass() -> *const XmlSecTransformKlass {
    xslt()
}

/// The name of the XSLT klass for a report.
fn name() -> *const c_char {
    xmlSecNameXslt.as_ptr().cast()
}

/// The state of the XSLT transform `$transform`, after libxmlsec1's
/// assertion inside the entry point `$func`, or `$ret`.
macro_rules! state_or {
    ($transform:expr, $func:literal $(, $ret:expr)?) => {
        context_or!(
            $transform,
            *mut State,
            xslt(),
            $func,
            c"xmlSecTransformCheckId(transform, xmlSecTransformXsltId)"
            $(, $ret)?
        )
    };
}

unsafe extern "C" fn object_initialize(transform: *mut XmlSecTransform) -> c_int {
    let slot = state_or!(transform, "xmlSecXsltInitialize", -1);
    *slot = Box::into_raw(Box::default());
    0
}

unsafe extern "C" fn object_finalize(transform: *mut XmlSecTransform) {
    let slot = state_or!(transform, "xmlSecXsltFinalize");
    if !slot.is_null() {
        // SAFETY: the state `object_initialize` leaked.
        drop(unsafe { Box::from_raw(*slot) });
    }
    *slot = std::ptr::null_mut();
}

/// Reads the stylesheet: the children of `node` written out at level 0
/// without formatting (libxml2's `xmlNodeDump`, which writes only the
/// declarations a node carries), parsed as element content holding one
/// stylesheet element.
unsafe extern "C" fn read_node(
    transform: *mut XmlSecTransform,
    node: *mut XmlNode,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let slot = state_or!(transform, "xmlSecXsltReadNode", -1);
    check!(!node.is_null(), "xmlSecXsltReadNode", c"node != NULL", -1);
    check!(
        !ctx.is_null(),
        "xmlSecXsltReadNode",
        c"transformCtx != NULL",
        -1
    );
    check!(!slot.is_null(), "xmlSecXsltReadNode", c"ctx != NULL", -1);
    // SAFETY: the state `object_initialize` created.
    let state = unsafe { &mut **slot };
    check!(
        state.is_none(),
        "xmlSecXsltReadNode",
        c"ctx->xslt == NULL",
        -1
    );
    let here = here!("xmlSecXsltReadNode");
    // The chain may still grow (a signing transform appended after this one
    // makes it sign), so the side is read here, not fixed: the run fixes it
    // and holds the stylesheet to that side's limits.
    // SAFETY: an initialized context, checked above.
    let Some(scope) = (unsafe { read_scope(ctx, here) }) else {
        return -1;
    };
    // The kept markup is the stylesheet's workspace (the core charges its
    // serialization there too). Each child is written out whole before the
    // total is checked: it is a node of a document the policy already
    // admitted, so the overshoot is bounded by that document.
    let workspace = Limit {
        name: "max_xslt_workspace_bytes",
        max: scope.bound(|resources| resources.max_xslt_workspace_bytes),
    };
    let mut markup = String::new();
    let mut current = nodes::first_child(node);
    while !current.is_null() {
        let Some(text) = nodes::dump(current) else {
            errors::xml_failed(here, name(), c"xmlNodeDump");
            return -1;
        };
        if markup
            .len()
            .checked_add(text.len())
            .is_none_or(|total| total > workspace.max)
        {
            errors::limit_exceeded(here, name(), workspace.name, workspace.max);
            return -1;
        }
        markup.push_str(&text);
        current = nodes::next(current);
    }
    // The markup is parsed once here, so the run pays its parse work first.
    let parse = Limit {
        name: "max_xml_parse_work_bytes",
        max: scope.bound(|resources| resources.max_xml_parse_work_bytes),
    };
    // SAFETY: an initialized context.
    let run = unsafe { run_budget(ctx) };
    if charge(&mut run.xml_parse, markup.len(), parse, here, name()).is_none() {
        return -1;
    }
    match XsltStylesheet::new(markup) {
        Ok(stylesheet) => {
            *state = Some([Transform::Xslt(stylesheet)]);
            0
        }
        // libxmlsec1 parses the written children with xmlSecParseMemory.
        Err(TransformError::XmlParse(_)) => {
            errors::internal(here, name(), c"xmlSecParseMemory");
            -1
        }
        Err(error) => {
            errors::xslt_failed(here, name(), c"xsltParseStylesheetDoc", &error.to_string());
            -1
        }
    }
}

/// The output of `chain` over `input` under the policy of the run of `ctx`,
/// or `None` after the failure is reported.
///
/// # Safety
/// `ctx` is an initialized context.
unsafe fn process(
    chain: &[Transform; 1],
    input: &[u8],
    ctx: *mut XmlSecTransformCtx,
) -> Option<Vec<u8>> {
    let here = here!("xmlSecXsltProcess");
    // SAFETY: by the caller's contract.
    let (pinned, side) = unsafe { run_scope(ctx, here) }?;
    // SAFETY: by the caller's contract.
    let run_spent = unsafe { run_budget(ctx) };
    // A refusal ends the operation: no later stylesheet runs or reads under
    // it, as no later resource is read (`read_resource`).
    if let Some(limit) = run_spent.refused_by {
        errors::limit_exceeded(here, std::ptr::null(), limit.name, limit.max);
        return None;
    }
    // Every stylesheet of the operation spends one allowance: this one starts
    // from what the run's earlier ones (its parser and external reads
    // included) spent, and the core bounds and charges its reads.
    let mut spent = ChainUsage {
        xml_parse_work_bytes: run_spent.xml_parse,
        xslt: run_spent.xslt,
        external_resource_bytes: run_spent.external_resources,
        // The operation's reservation of the bytes its runs have not read.
        // SAFETY: the run's operation holds its reading.
        supplied_reservation: run_spent
            .supplied
            .and_then(|supplied| unsafe { supplied.reservation() })
            .cloned()
            .unwrap_or_default(),
        xml_base_bytes: run_spent.xml_base,
        reads_ended: run_spent.reads_ended,
    };
    // SAFETY: the run's supplied bytes are its operation's, held while it runs.
    let source = unsafe { resources::source(run_spent.supplied) };
    let output = match pinned.of(side) {
        policy::OperationPolicy::Verify(policy) => run(chain, input, policy, &mut spent, &source),
        policy::OperationPolicy::Sign(policy) => run(chain, input, policy, &mut spent, &source),
        policy::OperationPolicy::Decrypt(policy) => run(chain, input, policy, &mut spent, &source),
        // XSLT is an XML Signature transform (libxmlsec1 marks it
        // xmlSecTransformUsageDSigTransform) and an encryption transforms no
        // document, so its policy permits none. A chain only learns that it
        // encrypts when it runs, so this is the first point to refuse it.
        policy::OperationPolicy::Encrypt(_) => {
            errors::not_implemented(
                here,
                "the XSLT transform in an encryption chain: an encryption transforms no document",
            );
            return None;
        }
    };
    // What the stylesheet spent is the run's whether it succeeded or not.
    run_spent.xml_parse = spent.xml_parse_work_bytes;
    run_spent.xslt = spent.xslt;
    run_spent.xml_base = spent.xml_base_bytes;
    run_spent.external_resources = spent.external_resource_bytes;
    run_spent.reads_ended = spent.reads_ended;
    // A limit the core refused a read for ends the operation wherever its
    // parts hand it back, a key lookup's fallback included.
    if let Some((resource, maximum)) = spent.reads_ended.limit() {
        run_spent.refused_by = run_spent.refused_by.or(Some(super::ctx::Limit {
            name: resource,
            max: maximum,
        }));
    }
    output
        .map_err(|error| {
            // The core runs the stylesheet where libxmlsec1 calls libxslt;
            // its error, a policy refusal included, is the cause.
            errors::xslt_failed(
                here!("xmlSecXsltApplyStylesheet"),
                std::ptr::null(),
                c"xsltApplyStylesheetUser",
                &error.to_string(),
            );
            errors::internal(here, std::ptr::null(), c"xmlSecXsltApplyStylesheet");
        })
        .ok()
}

/// The core's XSLT transform of `input` under `policy`, for an operation that
/// has spent `spent`, which becomes the operation's total after it; the
/// stylesheet reads from `source`. The stylesheet is the transform's
/// parameter, so the document the chain runs in is an empty stand-in: the
/// input octets are the source document.
fn run(
    chain: &[Transform; 1],
    input: &[u8],
    policy: &(impl xml_sec::document::XmlDocumentPolicy + TransformChainPolicy),
    spent: &mut ChainUsage,
    source: &std::sync::Arc<dyn xml_sec::xmldsig::StylesheetResources>,
) -> Result<Vec<u8>, TransformError> {
    let context = xml_sec::XmlDocument::parse("<Transform/>")
        .map_err(|error| TransformError::Xslt(error.to_string()))?;
    context.with_view(|view| {
        execute_transforms_resuming(
            view.document().root(),
            TransformData::BorrowedBinary(input),
            chain,
            policy,
            spent,
            Some(source),
        )
    })
}

/// libxmlsec1's XSLT execution through the default push and pop methods:
/// the input collects until the last call, which transforms it whole.
unsafe extern "C" fn execute(
    transform: *mut XmlSecTransform,
    last: c_int,
    ctx: *mut XmlSecTransformCtx,
) -> c_int {
    let slot = state_or!(transform, "xmlSecXsltExecute", -1);
    check!(
        !ctx.is_null(),
        "xmlSecXsltExecute",
        c"transformCtx != NULL",
        -1
    );
    // SAFETY: the state `object_initialize` created, or null.
    let Some(Some(chain)) = (unsafe { slot.as_ref() }) else {
        errors::assertion(here!("xmlSecXsltExecute"), c"ctx->xslt != NULL");
        return -1;
    };
    let here = here!("xmlSecXsltExecute");
    // SAFETY: an XSLT transform with its own buffers, and a live context.
    unsafe {
        let object = &mut *transform;
        let input = &raw mut object.in_buf;
        let output = &raw mut object.out_buf;
        let in_size = xmlSecBufferGetSize(input);
        if object.status == STATUS_NONE {
            object.status = STATUS_WORKING;
        }
        let failed = |object: &mut XmlSecTransform| {
            xmlSecBufferEmpty(output);
            object.status = STATUS_FAIL;
            -1
        };
        match object.status {
            STATUS_WORKING if last == 0 => {
                // The collected input is the source document: refused when a
                // push takes it past the operation's document size, as the
                // XML parser klass refuses it, not after all of it arrived.
                let Some((pinned, side)) = run_scope(ctx, here) else {
                    return failed(object);
                };
                let limit = pinned.of(side).resources().max_xml_document_bytes;
                if in_size > limit {
                    errors::limit_exceeded(here, name(), "max_xml_document_bytes", limit);
                    return failed(object);
                }
                0
            }
            STATUS_WORKING => {
                if in_size == 0 {
                    errors::invalid_data(
                        here!("xmlSecXsltProcess"),
                        std::ptr::null(),
                        "empty input",
                    );
                    errors::internal(here, name(), c"xmlSecXsltProcess");
                    return failed(object);
                }
                let bytes = std::slice::from_raw_parts(xmlSecBufferGetData(input), in_size);
                let Some(result) = process(chain, bytes, ctx) else {
                    errors::internal(here, name(), c"xmlSecXsltProcess");
                    return failed(object);
                };
                if xmlSecBufferAppend(output, result.as_ptr(), result.len()) < 0 {
                    errors::internal(here, name(), c"xmlSecBufferAppend");
                    return failed(object);
                }
                if xmlSecBufferRemoveHead(input, in_size) < 0 {
                    errors::internal_with(
                        here,
                        name(),
                        c"xmlSecBufferRemoveHead",
                        &format!("size={in_size}"),
                    );
                    return failed(object);
                }
                object.status = STATUS_FINISHED;
                0
            }
            // Only reached without input.
            STATUS_FINISHED => {
                if in_size != 0 {
                    errors::assertion(here, c"inSize == 0");
                    return -1;
                }
                0
            }
            status => {
                errors::invalid_status(here, name(), status);
                -1
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Security preferences

/// libxmlsec1's own block, every option forbidden, from [`initialize`] to
/// [`shutdown`].
static LIBRARY_PREFS: AtomicPtr<SecurityPrefs> = AtomicPtr::new(std::ptr::null_mut());
/// The application's default block, saved by [`initialize`] and restored by
/// [`shutdown`].
static SAVED_PREFS: AtomicPtr<SecurityPrefs> = AtomicPtr::new(std::ptr::null_mut());

/// libxmlsec1's `xmlSecTransformXsltInitialize`: creates the library's block,
/// which forbids every option, and makes it the application-wide default,
/// keeping the previous one for [`shutdown`]. Called by
/// `xmlSecTransformIdsInit`. A second initialization without a shutdown
/// forbids every option of the library's block again and keeps the saved
/// default, as a second `xmlSecInit` replaces the registries rather than
/// failing (libxmlsec1 asserts here).
pub(crate) fn initialize() -> c_int {
    let present = LIBRARY_PREFS.load(Ordering::Acquire);
    if !present.is_null() {
        // SAFETY: the library's own live block.
        unsafe { *present = SecurityPrefs::forbid_all() };
        return 0;
    }
    let block = prefs::xsNewSecurityPrefs();
    if block.is_null() {
        errors::malloc_failed(
            here!("xmlSecTransformXsltInitialize"),
            std::ptr::null(),
            size_of::<SecurityPrefs>(),
        );
        return -1;
    }
    // SAFETY: `block` is the live block just created, owned here.
    unsafe {
        *block = SecurityPrefs::forbid_all();
        SAVED_PREFS.store(prefs::xsGetDefaultSecurityPrefs(), Ordering::Release);
        prefs::xsSetDefaultSecurityPrefs(block);
    }
    LIBRARY_PREFS.store(block, Ordering::Release);
    0
}

/// libxmlsec1's `xmlSecTransformXsltShutdown`: restores the application's
/// default block and releases the library's. Called by
/// `xmlSecTransformIdsShutdown`.
pub(crate) fn shutdown() {
    let block = LIBRARY_PREFS.swap(std::ptr::null_mut(), Ordering::AcqRel);
    if !block.is_null() {
        // SAFETY: the saved block is the caller's, kept alive by libxmlsec1's
        // contract while the library is initialized; `block` is the library's
        // own, no longer reachable once the default is restored.
        unsafe {
            prefs::xsSetDefaultSecurityPrefs(
                SAVED_PREFS.swap(std::ptr::null_mut(), Ordering::AcqRel),
            );
            prefs::xsFreeSecurityPrefs(block);
        }
    }
}

/// Whether a stylesheet's reads are what `option` decides: the core reads
/// what a read check allows, through the caller's callbacks, and writes
/// nothing.
const fn reads(option: SecurityOption) -> bool {
    matches!(
        option,
        SecurityOption::ReadFile | SecurityOption::ReadNetwork
    )
}

/// The write options of `requested` whose check would let a stylesheet write
/// a file, URL or directory: every check but forbid. A missing check leaves
/// the library's forbidden one in place, as libxmlsec1 copies only the
/// checks set.
fn widening(requested: &SecurityPrefs) -> Vec<SecurityOption> {
    SecurityOption::ALL
        .into_iter()
        .filter(|option| {
            !reads(*option)
                && matches!(
                    requested.get(*option),
                    Some(SecurityCheck::Allow | SecurityCheck::Custom(_))
                )
        })
        .collect()
}

/// `xmlSecTransformXsltSetDefaultSecurityPrefs`: takes the checks `sec`
/// sets into the library's block, as libxmlsec1 copies them. A read check is
/// taken whatever it decides, and decides what a stylesheet reads; the core
/// writes no file, URL or directory, so a write check that would allow it is
/// reported once, naming the options, and the block keeps forbidding them.
///
/// # Safety
/// `sec` is null or a live block `xsNewSecurityPrefs` returned.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecTransformXsltSetDefaultSecurityPrefs(
    sec: *mut SecurityPrefs,
) {
    contain((), || {
        check!(
            !sec.is_null(),
            "xmlSecTransformXsltSetDefaultSecurityPrefs",
            c"sec != NULL"
        );
        check!(
            !LIBRARY_PREFS.load(Ordering::Acquire).is_null(),
            "xmlSecTransformXsltSetDefaultSecurityPrefs",
            c"g_xslt_default_security_prefs != NULL"
        );
        // SAFETY: a live block, by the caller's contract.
        let Some(requested) = (unsafe { prefs::read(sec) }) else {
            return;
        };
        // libxmlsec1 copies every check set into its block, and an unset
        // option keeps the block's. A read check is taken as set; of the
        // write checks, the forbidding ones.
        let block = LIBRARY_PREFS.load(Ordering::Acquire);
        for option in SecurityOption::ALL {
            let check = requested.get(option);
            if check.is_some() && (reads(option) || check == Some(SecurityCheck::Forbid)) {
                // SAFETY: the library's own live block, checked above.
                unsafe { (*block).set(option, check) };
            }
        }
        let refused = widening(&requested);
        if !refused.is_empty() {
            let names: Vec<&str> = refused.iter().map(|option| option.name()).collect();
            errors::not_implemented(
                here!("xmlSecTransformXsltSetDefaultSecurityPrefs"),
                &format!(
                    "{}: the library writes no file, URL or directory for a stylesheet, \
                     so these options keep xsSecurityForbid",
                    names.join(", ")
                ),
            );
        }
    });
}
