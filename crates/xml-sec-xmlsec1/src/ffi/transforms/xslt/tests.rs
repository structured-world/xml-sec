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
    let source = unsafe { resources::source(None, None) };
    let (output, _) = run(
        &chain(),
        b"<in v=\"42\"/>",
        &*policy,
        ChainUsage::default(),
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
    let source = unsafe { resources::source(None, None) };
    let error = run(
        &chain(),
        b"<in v=\"1\"/>",
        &policy,
        ChainUsage::default(),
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

// Reading a stylesheet is bounded by the operation's policy: markup past the
// XSLT workspace is refused when the transform reads it, and so is markup
// whose parse the operation's parse work cannot pay.
#[test]
fn reading_a_stylesheet_follows_the_operations_limits() {
    assert_eq!(run_chain(&[FIXED], |_| {}, b"<in/>", 64).0, 0);
    assert_eq!(
        run_chain(
            &[FIXED],
            |policy| policy.resources.max_xslt_workspace_bytes = 64,
            b"<in/>",
            64
        )
        .0,
        -1
    );
    assert_eq!(
        run_chain(
            &[FIXED],
            |policy| policy.resources.max_xml_parse_work_bytes = 64,
            b"<in/>",
            64
        )
        .0,
        -1
    );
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
    const READ_FILE: c_int = SecurityOption::ReadFile as c_int;
    const WRITE_FILE: c_int = SecurityOption::WriteFile as c_int;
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
        assert_eq!(
            prefs::xsSetSecurityPrefs(requested, READ_FILE, Some(prefs::xsSecurityAllow)),
            0
        );
        assert_eq!(
            prefs::xsSetSecurityPrefs(requested, WRITE_FILE, Some(prefs::xsSecurityAllow)),
            0
        );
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
