#![expect(
    clippy::expect_used,
    reason = "the stylesheets and documents these tests run are valid; a failure is the test's failure"
)]

use super::*;

const IDENTITY: &str = "<xsl:stylesheet version=\"1.0\" \
     xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
     <xsl:output method=\"xml\" omit-xml-declaration=\"yes\"/>\
     <xsl:template match=\"/\"><out><xsl:value-of select=\"/in/@v\"/></out></xsl:template>\
     </xsl:stylesheet>";

fn chain() -> [Transform; 1] {
    [Transform::Xslt(
        XsltStylesheet::new(IDENTITY).expect("a stylesheet"),
    )]
}

// The klass runs the core's XSLT transform under the library policy: the
// input octets are the source document.
#[test]
fn the_library_policy_runs_a_stylesheet_over_the_input() {
    let policy = crate::ffi::policy::verification().expect("the library policy compiles");
    // SAFETY: no supplied bytes.
    let source = unsafe { resources::source(None) };
    let output = run(
        &chain(),
        b"<in v=\"42\"/>",
        &*policy,
        &mut ChainUsage::default(),
        &source,
    )
    .expect("the transform runs");
    assert_eq!(String::from_utf8(output).expect("UTF-8"), "<out>42</out>\n");
}

// A policy whose transform admission leaves XSLT out refuses the transform
// with its typed violation, not as an engine failure.
#[test]
fn a_policy_without_xslt_refuses_it_with_the_typed_violation() {
    let mut policy =
        (*crate::ffi::policy::verification().expect("the library policy compiles")).clone();
    let admitted: std::collections::BTreeSet<String> =
        xml_sec::xmldsig::transforms::implemented_transform_uris()
            .filter(|uri| !uri.contains("xslt"))
            .map(str::to_owned)
            .collect();
    policy.transforms.allowed_algorithms = Some(admitted);
    // SAFETY: no supplied bytes.
    let source = unsafe { resources::source(None) };
    let error = run(
        &chain(),
        b"<in v=\"1\"/>",
        &policy,
        &mut ChainUsage::default(),
        &source,
    )
    .expect_err("XSLT is refused");
    assert!(
        matches!(error, TransformError::Policy(_)),
        "a typed policy violation, got {error:?}"
    );
}

const XSLT_HREF: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";

/// A stylesheet that writes `<a>1234567</a>` and a line break, 15 octets,
/// whatever its input.
const FIXED: &str = "<xsl:stylesheet version=\"1.0\" \
     xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
     <xsl:output method=\"xml\" omit-xml-declaration=\"yes\"/>\
     <xsl:template match=\"/\"><a>1234567</a></xsl:template>\
     </xsl:stylesheet>";

/// A `Transforms` element holding one XSLT transform per stylesheet.
fn transforms(stylesheets: &[&str]) -> String {
    let mut text = String::from("<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\">");
    for stylesheet in stylesheets {
        text.push_str("<Transform Algorithm=\"");
        text.push_str(XSLT_HREF);
        text.push_str("\">");
        text.push_str(stylesheet);
        text.push_str("</Transform>");
    }
    text.push_str("</Transforms>");
    text
}

/// What a context does with the chain `stylesheets` read under the library
/// policy with `edit` applied: the read's result, then, when it succeeded,
/// the run's result over `input` and the octets the first transform still
/// holds, in chunks of `chunk` octets.
fn run_chain(
    stylesheets: &[&str],
    edit: impl FnOnce(&mut xml_sec::policy::VerificationPolicy),
    input: &[u8],
    chunk: usize,
) -> (c_int, Option<(c_int, usize)>) {
    use super::super::ctx::{
        pin_run, xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxCreate,
        xmlSecTransformCtxDestroy, xmlSecTransformCtxNodesListRead,
    };
    let mut pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    edit(std::sync::Arc::make_mut(&mut pinned.verification));
    let text = transforms(stylesheets);
    // SAFETY: a document, a context and its chain, created and released here.
    unsafe {
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            text.as_ptr().cast(),
            c_int::try_from(text.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        pin_run(ctx, &pinned);
        (*ctx).binary_chunk_size = chunk;
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let read = xmlSecTransformCtxNodesListRead(ctx, root, USAGE_DSIG_TRANSFORM);
        let ran = (read == 0).then(|| {
            let ran = xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len());
            (ran, xmlSecBufferGetSize(&raw mut (*(*ctx).first).in_buf))
        });
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        (read, ran)
    }
}

// Two stylesheets of one chain share the operation's XSLT output allowance:
// each writes 15 octets, which fits 20 alone, and the second is refused for
// the total instead of starting a fresh count.
#[test]
fn stylesheets_of_one_chain_share_the_output_allowance() {
    let limit = |policy: &mut xml_sec::policy::VerificationPolicy| {
        policy.resources.max_xslt_output_bytes = 20;
    };
    assert_eq!(
        run_chain(&[FIXED], limit, b"<in/>", 64).1.map(|run| run.0),
        Some(0)
    );
    assert_eq!(
        run_chain(&[FIXED, FIXED], limit, b"<in/>", 64)
            .1
            .map(|run| run.0),
        Some(-1)
    );
}

// Input pushed past the operation's document size is refused when the push
// takes it there, as the XML parser klass refuses it, not after the whole
// input was collected for the last call.
#[test]
fn pushed_input_past_the_document_size_is_refused_at_the_push() {
    let input = format!("<in>{}</in>", "x".repeat(200));
    let (read, ran) = run_chain(
        &[FIXED],
        |policy| policy.resources.max_xml_document_bytes = 64,
        input.as_bytes(),
        16,
    );
    assert_eq!(read, 0);
    let (status, held) = ran.expect("the chain was read");
    assert_eq!(status, -1);
    // The default push appends a chunk before it calls the transform, so the
    // refusal comes at most one chunk past the limit.
    assert!(
        held <= 64 + 16,
        "the transform held {held} octets of {}",
        input.len()
    );
}

/// The result of reading a chain of one [`FIXED`] stylesheet in a context
/// that serves `side`, or whose operation is not known yet, when
/// verification has the resource limits `edit` leaves.
fn read_stylesheet(
    side: Option<policy::Side>,
    edit: impl FnOnce(&mut xml_sec::policy::ResourcePolicy),
) -> c_int {
    use super::super::ctx::{
        pin_run, serve_side, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy,
        xmlSecTransformCtxNodesListRead,
    };
    let mut pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    edit(&mut std::sync::Arc::make_mut(&mut pinned.verification).resources);
    let text = transforms(&[FIXED]);
    // SAFETY: a document and a context, created and released here.
    unsafe {
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            text.as_ptr().cast(),
            c_int::try_from(text.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        pin_run(ctx, &pinned);
        if let Some(side) = side {
            serve_side(ctx, side);
        }
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let read = xmlSecTransformCtxNodesListRead(ctx, root, USAGE_DSIG_TRANSFORM);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        read
    }
}

// Reading a stylesheet is bounded by the operation's policy: markup past the
// XSLT workspace is refused when the transform reads it, and so is markup
// whose parse the operation's parse work cannot pay. Another operation, or one
// not known yet, is not held to verification's limits as it reads; a chain
// that turns out to verify is refused by them when it runs.
#[test]
fn reading_a_stylesheet_follows_the_operations_limits() {
    let workspace = |resources: &mut xml_sec::policy::ResourcePolicy| {
        resources.max_xslt_workspace_bytes = 64;
    };
    let parse = |resources: &mut xml_sec::policy::ResourcePolicy| {
        resources.max_xml_parse_work_bytes = 64;
    };
    let verify = Some(policy::Side::Verify);
    assert_eq!(read_stylesheet(verify, |_| {}), 0);
    assert_eq!(read_stylesheet(verify, workspace), -1);
    assert_eq!(read_stylesheet(verify, parse), -1);
    for side in [Some(policy::Side::Sign), None] {
        assert_eq!(read_stylesheet(side, workspace), 0, "{side:?}");
        assert_eq!(read_stylesheet(side, parse), 0, "{side:?}");
    }
    for limit in [workspace, parse] {
        let (read, ran) = run_chain(
            &[FIXED],
            |policy| limit(&mut policy.resources),
            b"<in/>",
            64,
        );
        assert_eq!((read, ran.map(|(status, _)| status)), (0, Some(-1)));
    }
}

// Reading a stylesheet leaves the operation open: a signing transform the
// caller appends after it makes the chain run under the signing policy.
#[test]
fn reading_a_stylesheet_leaves_the_chain_side_open() {
    use super::super::ctx::{
        xmlSecTransformCtxCreate, xmlSecTransformCtxCreateAndAppend, xmlSecTransformCtxDestroy,
        xmlSecTransformCtxNodesListRead,
    };
    let text = transforms(&[FIXED]);
    // SAFETY: a document, a context and its chain, created and released here.
    unsafe {
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        let doc = xml_sec_libxml2::ffi::tree::xsReadMemory(
            text.as_ptr().cast(),
            c_int::try_from(text.len()).expect("a short document"),
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        let root = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        assert_eq!(
            xmlSecTransformCtxNodesListRead(ctx, root, USAGE_DSIG_TRANSFORM),
            0
        );
        let signing = xmlSecTransformCtxCreateAndAppend(ctx, super::super::builtin::base64());
        (*signing).operation = super::super::OPERATION_SIGN;
        let side = run_scope(ctx, here!("test")).map(|(_, side)| side);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::ffi::tree::xsFreeDoc(doc);
        assert_eq!(side, Some(policy::Side::Sign));
    }
}

// The library's block takes every read check a caller sets, allowing ones
// included, as libxmlsec1 copies them; a write check is taken only when it
// forbids, so an allowing one leaves the block's forbid in place.
#[test]
fn read_checks_are_taken_into_the_library_block_as_set() {
    assert_eq!(initialize(), 0);
    let block = prefs::xsGetDefaultSecurityPrefs();
    let requested = prefs::xsNewSecurityPrefs();
    let check = |option| {
        // SAFETY: the library's live block.
        unsafe { prefs::read(block) }.and_then(|block| block.get(option))
    };
    // SAFETY: the library's live block and a block created and released here.
    unsafe {
        assert_eq!(check(SecurityOption::ReadFile), Some(SecurityCheck::Forbid));
        let request = requested.as_mut().expect("a new block");
        request.set(SecurityOption::ReadFile, Some(SecurityCheck::Allow));
        request.set(SecurityOption::WriteFile, Some(SecurityCheck::Allow));
        xmlSecTransformXsltSetDefaultSecurityPrefs(requested);
        assert_eq!(check(SecurityOption::ReadFile), Some(SecurityCheck::Allow));
        assert_eq!(
            check(SecurityOption::WriteFile),
            Some(SecurityCheck::Forbid)
        );
        // An option the request leaves unset keeps the block's check.
        assert_eq!(
            check(SecurityOption::ReadNetwork),
            Some(SecurityCheck::Forbid)
        );
        *requested = SecurityPrefs::forbid_all();
        xmlSecTransformXsltSetDefaultSecurityPrefs(requested);
        assert_eq!(check(SecurityOption::ReadFile), Some(SecurityCheck::Forbid));
        prefs::xsFreeSecurityPrefs(requested);
    }
    shutdown();
}

// Only a write check that does not forbid is refused: the library writes
// nothing for a stylesheet. Read checks, allowing or a caller's function,
// are honoured, and an option left unset keeps the library's check.
#[test]
fn only_widening_write_checks_are_refused() {
    unsafe extern "C" fn custom(
        _: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void,
        _: *const c_char,
    ) -> c_int {
        1
    }
    let mut requested = SecurityPrefs::default();
    assert_eq!(widening(&requested), []);
    requested = SecurityPrefs::forbid_all();
    assert_eq!(widening(&requested), []);
    requested.set(SecurityOption::ReadNetwork, Some(SecurityCheck::Allow));
    requested.set(
        SecurityOption::WriteFile,
        Some(SecurityCheck::Custom(custom)),
    );
    requested.set(
        SecurityOption::ReadFile,
        Some(SecurityCheck::Custom(custom)),
    );
    requested.set(SecurityOption::CreateDirectory, Some(SecurityCheck::Allow));
    requested.set(SecurityOption::WriteNetwork, None);
    assert_eq!(
        widening(&requested),
        [SecurityOption::WriteFile, SecurityOption::CreateDirectory]
    );
}

// What a run's stylesheets spent resolving `xml:base` values passes every
// handoff of the operation's budgets: to the next part of the operation, and
// off the allowance a later core operation of it is handed, so the operation
// spends one `max_xml_base_resolution_bytes` across all of its parts.
#[test]
fn a_runs_xml_base_bytes_pass_the_budget_handoffs() {
    use super::super::ctx::{
        leave_unspent, pin_run, run_spent, take_spent, xmlSecTransformCtxCreate,
        xmlSecTransformCtxDestroy,
    };
    let pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    // SAFETY: two contexts, used and released here.
    unsafe {
        let earlier = xmlSecTransformCtxCreate();
        assert!(!earlier.is_null(), "the transform context is created");
        pin_run(earlier, &pinned);
        run_budget(earlier).xml_base = 10;
        let later = xmlSecTransformCtxCreate();
        assert!(!later.is_null(), "the transform context is created");
        pin_run(later, &pinned);
        take_spent(later, run_spent(earlier));
        let mut resources = xml_sec::policy::ResourcePolicy::default();
        let maximum = resources.max_xml_base_resolution_bytes;
        let left = leave_unspent(
            later,
            &mut resources,
            super::super::ctx::XsltCarry::Reduced,
            here!("test"),
        );
        let handed = run_budget(later).xml_base;
        xmlSecTransformCtxDestroy(earlier);
        xmlSecTransformCtxDestroy(later);
        assert!(left);
        assert_eq!(handed, 10);
        assert_eq!(resources.max_xml_base_resolution_bytes, maximum - 10);
    }
}

/// The document the input callbacks of [`serve_names`] read for any URI.
const NAMES: &[u8] = b"<names><name>a</name></names>";

/// Registers input callbacks that read [`NAMES`] for any URI.
///
/// # Safety
/// The process's callback list, initialized here and shut down by the caller.
unsafe fn serve_names() {
    use super::super::io::{xmlSecIOInit, xmlSecIORegisterCallbacks};
    use std::ffi::c_void;
    static AT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn matches(_uri: *const c_char) -> c_int {
        1
    }
    unsafe extern "C" fn open(_uri: *const c_char) -> *mut c_void {
        AT.store(0, std::sync::atomic::Ordering::Relaxed);
        std::ptr::NonNull::<u8>::dangling().as_ptr().cast()
    }
    unsafe extern "C" fn read(_context: *mut c_void, buffer: *mut c_char, len: c_int) -> c_int {
        let at = AT.load(std::sync::atomic::Ordering::Relaxed);
        let count = usize::try_from(len)
            .expect("a non-negative length")
            .min(NAMES.len() - at);
        // SAFETY: the reader passes `len` writable bytes.
        unsafe {
            buffer
                .cast::<u8>()
                .copy_from_nonoverlapping(NAMES[at..].as_ptr(), count);
        }
        AT.store(at + count, std::sync::atomic::Ordering::Relaxed);
        c_int::try_from(count).expect("at most `len` octets")
    }
    unsafe extern "C" fn close(_context: *mut c_void) -> c_int {
        0
    }
    // SAFETY: by the caller's contract.
    unsafe {
        assert_eq!(xmlSecIOInit(), 0);
        assert_eq!(
            xmlSecIORegisterCallbacks(Some(matches), Some(open), Some(read), Some(close)),
            0
        );
    }
}

/// A stylesheet that reads `names.xml` when `test` holds, then stops; tests
/// of the same length parse alike.
fn stopping(test: &str) -> [Transform; 1] {
    [Transform::Xslt(
        XsltStylesheet::new(format!(
            "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
             <xsl:template match=\"/\"><xsl:if test=\"{test} and document('names.xml')//name\"/>\
             <xsl:message terminate=\"yes\">stop</xsl:message></xsl:template>\
             </xsl:stylesheet>"
        ))
        .expect("a stylesheet"),
    )]
}

// What a stylesheet spent stays charged to the run when the stylesheet then
// fails: a key lookup may go on after a failed transform, and later work
// must see what this one spent of the operation's external total, its parse
// work, its XSLT work and its `xml:base` resolution.
#[test]
fn a_failed_stylesheet_keeps_its_reads_charged_to_the_run() {
    use super::super::ctx::{pin_run, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
    use super::super::io::xmlSecIOShutdown;
    crate::ffi::tests::own_process();
    let pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    // SAFETY: the callback list and contexts, used and released here.
    unsafe {
        serve_names();
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        assert_eq!(initialize(), 0);
        crate::ffi::tests::set_default_check(SecurityOption::ReadFile, Some(SecurityCheck::Allow));
        let spent = |test: &str| {
            let ctx = xmlSecTransformCtxCreate();
            assert!(!ctx.is_null(), "the transform context is created");
            pin_run(ctx, &pinned);
            assert_eq!(process(&stopping(test), b"<in/>", ctx), None);
            let run = run_budget(ctx);
            let spent = (run.external_resources, run.xml_parse, run.xslt.work());
            xmlSecTransformCtxDestroy(ctx);
            spent
        };
        let (charged, parsed, worked) = spent("1=1");
        // The control stops without reading.
        let (_, control, _) = spent("1=0");
        // A read the core refused for a limit ends the operation: the run
        // keeps the refusal, so a key lookup's fallback cannot go on.
        let mut narrow = pinned.clone();
        std::sync::Arc::make_mut(&mut narrow.verification)
            .resources
            .max_external_resource_bytes = NAMES.len() - 1;
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        pin_run(ctx, &narrow);
        assert_eq!(process(&stopping("1=1"), b"<in/>", ctx), None);
        let refused = run_budget(ctx).refused_by.map(|limit| limit.name);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecIOShutdown();
        assert_eq!(refused, Some("external resource bytes"));
        assert_eq!(charged, NAMES.len());
        // The read document's parse is charged beside the stylesheet's and
        // the input's, and the stylesheet ran before it stopped.
        assert!(
            parsed >= control + NAMES.len(),
            "parse work charged: {parsed}, without the read: {control}"
        );
        assert!(worked > 0, "XSLT work charged: {worked}");
    }
    shutdown();
}

// A limit that refused earlier work of the run, here the context's own read
// limit, ends the operation: a later stylesheet of the run neither runs nor
// reads, as no later resource is read.
#[test]
fn a_run_refused_by_a_limit_reads_no_stylesheet_resource() {
    use super::super::ctx::{pin_run, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
    use super::super::io::xmlSecIOShutdown;
    crate::ffi::tests::own_process();
    let pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    // SAFETY: the callback list and context, used and released here.
    unsafe {
        serve_names();
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        assert_eq!(initialize(), 0);
        crate::ffi::tests::set_default_check(SecurityOption::ReadFile, Some(SecurityCheck::Allow));
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        pin_run(ctx, &pinned);
        run_budget(ctx).refused_by = Some(super::super::ctx::Limit {
            name: "uriReadBytesLimit",
            max: 4,
        });
        assert_eq!(process(&stopping("1=1"), b"<in/>", ctx), None);
        let read = run_budget(ctx).external_resources;
        xmlSecTransformCtxDestroy(ctx);
        xmlSecIOShutdown();
        assert_eq!(read, 0);
    }
    shutdown();
}

// Bytes the operation's context holds and no run has read yet keep their
// room: a stylesheet reading another resource gets what they leave, and a
// total one octet short of both refuses the read.
#[test]
fn a_stylesheet_reads_beside_the_unread_supplied_bytes() {
    use super::super::ctx::{pin_run, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy};
    use super::super::io::xmlSecIOShutdown;
    crate::ffi::tests::own_process();
    let supplied = crate::ffi::resources::Supplied::from([("other.xml".to_owned(), vec![b' '; 6])]);
    let reservation = xml_sec::xmldsig::SuppliedReservation::reserving(&supplied);
    let mut tight = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut tight.verification)
        .resources
        .max_external_resource_total_bytes = NAMES.len() + 6 - 1;
    // SAFETY: the callback list and context, used and released here; the
    // bytes and their reservation outlive the run.
    unsafe {
        serve_names();
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        assert_eq!(initialize(), 0);
        crate::ffi::tests::set_default_check(SecurityOption::ReadFile, Some(SecurityCheck::Allow));
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        pin_run(ctx, &tight);
        run_budget(ctx).supplied = Some(crate::ffi::resources::SuppliedBytes::of_map_reserved(
            &supplied,
            &reservation,
        ));
        assert_eq!(process(&stopping("1=1"), b"<in/>", ctx), None);
        let reserved = run_budget(ctx).refused_by.map(|limit| limit.name);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecIOShutdown();
        assert_eq!(reserved, Some("aggregate external resource bytes"));
    }
    shutdown();
}

// A chain whose input is bytes the caller added runs its stylesheet within
// the same pump: by then the input is read and charged, so its reservation is
// gone, and the stylesheet reads another added resource in a total of exactly
// both.
#[test]
fn a_pump_refused_before_reading_keeps_the_inputs_reservation() {
    // A pump that fails before reading a byte (a zero binary chunk size)
    // read nothing of the supplied input: its room stays reserved for the
    // operation, which may still read it.
    use super::super::ctx::{
        pin_run, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy, xmlSecTransformCtxExecute,
        xmlSecTransformCtxNodeRead, xmlSecTransformCtxSetUri,
    };
    crate::ffi::tests::own_process();
    let input = b"<in/>".to_vec();
    let supplied = crate::ffi::resources::Supplied::from([("doc.xml".to_owned(), input.clone())]);
    let reservation = xml_sec::xmldsig::SuppliedReservation::reserving(&supplied);
    let pinned = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    let template = b"<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" \
        Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">\
        <xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
        <xsl:output method=\"text\"/><xsl:template match=\"/\">x</xsl:template>\
        </xsl:stylesheet></ds:Transform>";
    // SAFETY: the document, context, bytes and reservation are used while
    // live, on this thread alone.
    unsafe {
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        assert_eq!(initialize(), 0);
        let doc = crate::ffi::parser::xmlSecParseMemory(template.as_ptr(), template.len(), 0);
        assert!(!doc.is_null());
        let transform = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        (*ctx).enabled_uris = 0xFFFF;
        (*ctx).binary_chunk_size = 0;
        pin_run(ctx, &pinned);
        run_budget(ctx).supplied = Some(crate::ffi::resources::SuppliedBytes::of_map_reserved(
            &supplied,
            &reservation,
        ));
        assert_eq!(
            xmlSecTransformCtxSetUri(ctx, c"doc.xml".as_ptr().cast(), transform),
            0
        );
        assert!(
            !xmlSecTransformCtxNodeRead(ctx, transform, super::super::USAGE_DSIG_TRANSFORM)
                .is_null()
        );
        let executed = xmlSecTransformCtxExecute(ctx, doc);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(doc);
        assert_eq!((executed, reservation.bytes()), (-1, input.len()));
    }
    shutdown();
}

#[test]
fn a_chains_supplied_input_leaves_its_room_before_the_stylesheet_reads() {
    use super::super::ctx::{
        pin_run, xmlSecTransformCtxCreate, xmlSecTransformCtxDestroy, xmlSecTransformCtxExecute,
        xmlSecTransformCtxNodeRead, xmlSecTransformCtxSetUri,
    };
    crate::ffi::tests::own_process();
    let input = b"<in/>".to_vec();
    let other = b"<o/>".to_vec();
    let supplied = crate::ffi::resources::Supplied::from([
        ("doc.xml".to_owned(), input.clone()),
        ("other.xml".to_owned(), other.clone()),
    ]);
    let reservation = xml_sec::xmldsig::SuppliedReservation::reserving(&supplied);
    let mut exact = policy::Pinned::current(here!("test")).expect("the library policy compiles");
    std::sync::Arc::make_mut(&mut exact.verification)
        .resources
        .max_external_resource_total_bytes = input.len() + other.len();
    let template = b"<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" \
        Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\">\
        <xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
        <xsl:output method=\"text\"/><xsl:template match=\"/\">\
        <xsl:value-of select=\"count(document('other.xml'))\"/></xsl:template>\
        </xsl:stylesheet></ds:Transform>";
    // SAFETY: the document, context, bytes and reservation are used while
    // live, on this thread alone.
    unsafe {
        assert_eq!(super::super::xmlSecTransformIdsInit(), 0);
        assert_eq!(initialize(), 0);
        crate::ffi::tests::set_default_check(SecurityOption::ReadFile, Some(SecurityCheck::Allow));
        let doc = crate::ffi::parser::xmlSecParseMemory(template.as_ptr(), template.len(), 0);
        assert!(!doc.is_null());
        let transform = xml_sec_libxml2::ffi::tree::xsDocGetRootElement(doc);
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        (*ctx).enabled_uris = 0xFFFF;
        pin_run(ctx, &exact);
        run_budget(ctx).supplied = Some(crate::ffi::resources::SuppliedBytes::of_map_reserved(
            &supplied,
            &reservation,
        ));
        assert_eq!(
            xmlSecTransformCtxSetUri(ctx, c"doc.xml".as_ptr().cast(), transform),
            0
        );
        assert!(
            !xmlSecTransformCtxNodeRead(ctx, transform, super::super::USAGE_DSIG_TRANSFORM)
                .is_null()
        );
        let executed = xmlSecTransformCtxExecute(ctx, doc);
        let refused = run_budget(ctx).refused_by.map(|limit| limit.name);
        // The stylesheet read the side document, which a missing one would
        // have made an empty node-set and a count of 0.
        let output = (executed == 0).then(|| {
            let result = (*ctx).result;
            std::slice::from_raw_parts(
                crate::ffi::buffer::xmlSecBufferGetData(result),
                crate::ffi::buffer::xmlSecBufferGetSize(result),
            )
            .to_vec()
        });
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(doc);
        assert_eq!((executed, refused), (0, None));
        assert_eq!(output.as_deref(), Some(&b"1"[..]));
    }
    shutdown();
}
