//! The transform object model without a document: registry contents and
//! order, klass lookups, object sizes, binary chains through the default
//! push and pop methods, and refusals. Chains over trees are compared with
//! libxmlsec1 by the differential C programs.
#![expect(
    clippy::expect_used,
    reason = "the chains and fixtures these tests build are valid; a failure is the test's failure"
)]

use super::builtin::{base64, mem_buf};
use super::ctx::{
    xmlSecTransformCtxBinaryExecute, xmlSecTransformCtxCreate, xmlSecTransformCtxCreateAndAppend,
    xmlSecTransformCtxDestroy,
};
use super::{
    OPERATION_DECODE, OPERATION_ENCODE, USAGE_AGREEMENT_METHOD, USAGE_DSIG_TRANSFORM,
    USAGE_KEY_DERIVATION_METHOD, XmlSecTransformKlass, xmlSecTransformCreate,
    xmlSecTransformDestroy, xmlSecTransformIdListFindByHref, xmlSecTransformIdListFindByName,
    xmlSecTransformIdsGet, xmlSecTransformIdsInit, xmlSecTransformIdsShutdown,
};
use crate::ffi::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize, xmlSecBufferIsSecure};
use crate::ffi::list::{xmlSecPtrListGetItem, xmlSecPtrListGetSize};
use crate::ffi::tree::nodes;
use std::ffi::{CStr, c_int};

/// The buffers a transform grows by appends double, as libxmlsec1 sets
/// them, while a buffer sized from input stays exact by default: a
/// transform's input and output and the memory buffer transform's store.
#[test]
fn the_buffers_a_transform_appends_to_double() {
    use crate::ffi::ALLOC_MODE_DOUBLE;
    // SAFETY: a built-in klass; the transform is destroyed once.
    unsafe {
        let transform = xmlSecTransformCreate(mem_buf());
        assert!(!transform.is_null());
        assert_eq!((*transform).in_buf.alloc_mode, ALLOC_MODE_DOUBLE);
        assert_eq!((*transform).out_buf.alloc_mode, ALLOC_MODE_DOUBLE);
        let store = super::builtin::xmlSecTransformMemBufGetBuffer(transform);
        assert_eq!((*store).alloc_mode, ALLOC_MODE_DOUBLE);
        xmlSecTransformDestroy(transform);
    }
}

/// libxmlsec1's `xmlSecTransformMemBufMakeSecure` marks the store and the
/// transform's input and output, so all three are wiped when freed; a
/// transform of another klass is refused and left as it was.
#[test]
fn a_memory_buffer_made_secure_wipes_every_buffer() {
    // SAFETY: built-in klasses; the transforms are destroyed once.
    unsafe {
        let transform = xmlSecTransformCreate(mem_buf());
        let store = super::builtin::xmlSecTransformMemBufGetBuffer(transform);
        assert_eq!(xmlSecBufferIsSecure(store), 0);
        super::builtin::xmlSecTransformMemBufMakeSecure(transform);
        assert_eq!(xmlSecBufferIsSecure(store), 1);
        assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).in_buf), 1);
        assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).out_buf), 1);
        xmlSecTransformDestroy(transform);
        let other = xmlSecTransformCreate(base64());
        super::builtin::xmlSecTransformMemBufMakeSecure(other);
        assert_eq!(xmlSecBufferIsSecure(&raw mut (*other).in_buf), 0);
        xmlSecTransformDestroy(other);
    }
}

/// A transform belongs to one chain: appending it twice, prepending one that
/// is already linked, or connecting it to itself is refused, since a second
/// link would drop the first or loop the chain's teardown.
#[test]
fn a_transform_joins_one_chain_once() {
    use super::ctx::{xmlSecTransformCtxAppend, xmlSecTransformCtxPrepend};
    // SAFETY: built-in klasses; each transform is destroyed once, by its
    // chain or here.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let first = xmlSecTransformCreate(base64());
        assert_eq!(xmlSecTransformCtxAppend(ctx, first), 0);
        assert_eq!(xmlSecTransformCtxAppend(ctx, first), -1);
        let second = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        assert!(!second.is_null());
        assert_eq!(xmlSecTransformCtxPrepend(ctx, second), -1);
        let loose = xmlSecTransformCreate(base64());
        assert_eq!(super::xmlSecTransformConnect(loose, loose, ctx), -1);
        assert_eq!(super::xmlSecTransformConnect(loose, second, ctx), -1);
        assert!((*loose).next.is_null() && (*loose).prev.is_null());
        xmlSecTransformDestroy(loose);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// The two ends of one chain are free, but linking them closes it into a
/// ring its teardown would never leave: refused, and the chain stays as it
/// was.
#[test]
fn a_chain_is_not_closed_into_a_ring() {
    // SAFETY: built-in klasses; the chain destroys its transforms.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let first = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        let middle = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        let last = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        assert!(!first.is_null() && !middle.is_null() && !last.is_null());
        let connected = super::xmlSecTransformConnect(last, first, ctx);
        // Opened again before anything is asserted: a failing assertion
        // would otherwise leave a ring behind.
        let ends = ((*last).next, (*first).prev);
        (*last).next = std::ptr::null_mut();
        (*first).prev = std::ptr::null_mut();
        assert_eq!(connected, -1);
        assert!(ends.0.is_null() && ends.1.is_null());
        // Two separate chains of more than one transform still join.
        let other = xmlSecTransformCtxCreate();
        let head = xmlSecTransformCtxCreateAndAppend(other, base64());
        let tail = xmlSecTransformCtxCreateAndAppend(other, base64());
        assert_eq!(super::xmlSecTransformConnect(last, head, ctx), 0);
        (*ctx).last = tail;
        (*other).first = std::ptr::null_mut();
        (*other).last = std::ptr::null_mut();
        xmlSecTransformCtxDestroy(other);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// Canonicalization renders one node set: a second push into the same
/// transform is refused as an invalid status rather than accepted with no
/// output, which would leave the second set out of what is digested.
#[test]
fn a_canonicalization_takes_one_node_set() {
    use super::xmlSecTransformPushXml;
    use crate::ffi::nodeset::{xmlSecNodeSetDestroy, xmlSecNodeSetGetChildren};
    let xml = b"<r><a/></r>";
    // SAFETY: a parsed document, a built-in klass and sets destroyed here.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let set = xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 0, 0);
        let ctx = xmlSecTransformCtxCreate();
        let c14n = xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n());
        assert_eq!(xmlSecTransformPushXml(c14n, set, ctx), 0);
        assert!(xmlSecBufferGetSize(&raw mut (*c14n).out_buf) > 0);
        assert_eq!(xmlSecTransformPushXml(c14n, set, ctx), -1);
        xmlSecTransformCtxDestroy(ctx);
        xmlSecNodeSetDestroy(set);
        xml_sec_libxml2::document::free(doc);
    }
}

/// A chain finishes only when every transform finished its stream: input
/// left unprocessed, output not passed on, or a status that is not final
/// would truncate the data the chain digests, signs or decrypts.
#[test]
fn a_transform_that_left_its_stream_unfinished_fails_the_chain() {
    use super::{
        STATUS_FINISHED, STATUS_NONE, STATUS_OK, STATUS_WORKING, chain_finished, finished,
    };
    use crate::ffi::buffer::{xmlSecBufferAppend, xmlSecBufferEmpty};
    // SAFETY: a built-in klass; the chain destroys its transform.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        for status in [STATUS_NONE, STATUS_OK, STATUS_FINISHED] {
            (*transform).status = status;
            assert!(finished(transform), "status {status}");
        }
        assert!(chain_finished(ctx));
        (*transform).status = STATUS_WORKING;
        assert!(!finished(transform));
        assert!(!chain_finished(ctx));
        (*transform).status = STATUS_FINISHED;
        assert_eq!(
            xmlSecBufferAppend(&raw mut (*transform).in_buf, b"x".as_ptr(), 1),
            0
        );
        assert!(!finished(transform));
        xmlSecBufferEmpty(&raw mut (*transform).in_buf);
        assert_eq!(
            xmlSecBufferAppend(&raw mut (*transform).out_buf, b"x".as_ptr(), 1),
            0
        );
        assert!(!finished(transform));
        assert!(!chain_finished(ctx));
        xmlSecTransformCtxDestroy(ctx);
    }
}

fn name(klass: *const XmlSecTransformKlass) -> String {
    // SAFETY: built-in klass names are static NUL-terminated strings.
    unsafe { CStr::from_ptr((*klass).name.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// Registering a klass the registry already holds changes nothing, as
/// libxmlsec1 does: the registry is never trimmed, so repeated setups must
/// not grow it.
#[test]
fn a_klass_is_registered_once() {
    crate::ffi::tests::own_process();
    // SAFETY: the registry is used by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let ids = xmlSecTransformIdsGet();
        let before = xmlSecPtrListGetSize(ids);
        assert_eq!(super::xmlSecTransformIdsRegister(base64()), 0);
        assert_eq!(xmlSecPtrListGetSize(ids), before);
        assert_eq!(super::xmlSecTransformIdsRegister(mem_buf()), 0);
        assert_eq!(super::xmlSecTransformIdsRegister(mem_buf()), 0);
        assert_eq!(xmlSecPtrListGetSize(ids), before + 1);
    }
}

#[test]
fn a_disabled_transform_is_used_only_by_a_context_that_enables_it() {
    use super::{
        XmlSecTransformKlass, xmlSecTransformIdsIsEnabled, xmlSecTransformIdsRegister,
        xmlSecTransformIdsRegisterDisabled,
    };
    use crate::ffi::accessors::{
        xmlSecTransformCtxEnabledTransformsAdd, xmlSecTransformIdsGetEnabled,
    };
    use crate::ffi::registry::tests::{names, record_reports, reports};
    record_reports();
    // SAFETY: the registry and the context are this test's alone; the klass
    // is leaked, as a registered one must outlive its registration.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let klass: *const XmlSecTransformKlass = Box::leak(Box::new(XmlSecTransformKlass {
            name: c"added".as_ptr().cast(),
            href: c"urn:added".as_ptr().cast(),
            ..*base64()
        }));
        let enabled = || {
            let listed = names(xmlSecTransformIdsGetEnabled(), |klass| klass.name);
            (
                xmlSecTransformIdsIsEnabled(klass),
                listed.iter().any(|name| name == "added"),
            )
        };
        let ctx = xmlSecTransformCtxCreate();
        let href = c"urn:added".as_ptr().cast();
        let here = crate::ffi::errors::here!("test");
        let used = move || !super::ctx::enabled_klass(href, (*klass).usage, ctx, here).is_null();
        assert_eq!(enabled(), (0, false), "not registered");
        assert!(!used());
        assert_eq!(
            reports(),
            ["test||xmlSecTransformIdsFindByHref|1|href=urn:added"]
        );

        let size = xmlSecPtrListGetSize(xmlSecTransformIdsGet());
        for _ in 0..2 {
            assert_eq!(xmlSecTransformIdsRegisterDisabled(klass), 0);
            assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), size + 1);
            assert_eq!(enabled(), (0, false), "registered disabled");
        }
        assert!(!used());
        assert_eq!(
            reports(),
            [format!(
                "test|added||{}|href=urn:added",
                crate::ffi::errors::R_TRANSFORM_DISABLED
            )]
        );
        assert_eq!(xmlSecTransformCtxEnabledTransformsAdd(ctx, klass), 0);
        assert!(used());
        crate::ffi::list::xmlSecPtrListEmpty(&raw mut (*ctx).enabled_transforms);

        assert_eq!(xmlSecTransformIdsRegister(klass), 0);
        assert_eq!(enabled(), (1, true));
        assert!(used());
        // Registering an enabled klass as disabled does not take it away.
        assert_eq!(xmlSecTransformIdsRegisterDisabled(klass), 0);
        assert_eq!(enabled(), (1, true));
        assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), size + 1);
        xmlSecTransformCtxDestroy(ctx);

        assert_eq!(xmlSecTransformIdsIsEnabled(std::ptr::null()), -1);
        assert_eq!(xmlSecTransformIdsRegisterDisabled(std::ptr::null()), -1);
    }
}

#[test]
fn a_klass_the_registry_cannot_describe_is_refused() {
    use super::XmlSecTransformKlass;
    crate::ffi::tests::own_process();
    // SAFETY: the registry is this test's alone; the klasses are refused
    // before they are kept.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let size = xmlSecPtrListGetSize(xmlSecTransformIdsGet());
        for klass in [
            XmlSecTransformKlass {
                klass_size: size_of::<XmlSecTransformKlass>() - 1,
                ..*mem_buf()
            },
            XmlSecTransformKlass {
                obj_size: size_of::<super::XmlSecTransform>() - 1,
                ..*mem_buf()
            },
            XmlSecTransformKlass {
                name: std::ptr::null(),
                ..*mem_buf()
            },
        ] {
            assert_eq!(super::xmlSecTransformIdsRegister(&raw const klass), -1);
            assert_eq!(
                super::xmlSecTransformIdsRegisterDisabled(&raw const klass),
                -1
            );
        }
        assert_eq!(xmlSecPtrListGetSize(xmlSecTransformIdsGet()), size);
    }
}

/// The registry holds libxmlsec1's defaults in its order, and lookups by
/// href and name respect the usage mask.
#[test]
fn registry_holds_the_defaults_in_order() {
    // SAFETY: the registry is used by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let ids = xmlSecTransformIdsGet();
        let names: Vec<String> = (0..xmlSecPtrListGetSize(ids))
            .map(|pos| name(xmlSecPtrListGetItem(ids, pos).cast()))
            .collect();
        assert_eq!(
            names,
            [
                "base64",
                "enveloped-signature",
                "c14n",
                "c14n-with-comments",
                "c14n11",
                "c14n11-with-comments",
                "exc-c14n",
                "exc-c14n-with-comments",
                "xpath",
                "xpath2",
                "xpointer",
                "xpointer-legacy",
                "Visa3DHackTransform",
                "relationship",
                "xslt",
            ]
        );
        let href = c"http://www.w3.org/2000/09/xmldsig#base64".as_ptr().cast();
        assert_eq!(
            xmlSecTransformIdListFindByHref(ids, href, USAGE_DSIG_TRANSFORM),
            base64()
        );
        assert!(xmlSecTransformIdListFindByHref(ids, href, 0x0004).is_null());
        assert_eq!(
            xmlSecTransformIdListFindByName(ids, c"base64".as_ptr().cast(), USAGE_DSIG_TRANSFORM),
            base64()
        );
        xmlSecTransformIdsShutdown();
        assert_eq!(xmlSecPtrListGetSize(ids), 0);
    }
}

/// A reset drops the parent key info context with the run: it belongs to the
/// caller that set it for one run and must not reach the next one.
#[test]
fn a_reset_forgets_the_parent_key_info_context() {
    // SAFETY: the context is created and destroyed here; the parent pointer
    // is only stored, never dereferenced.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let mut parent = 0_u8;
        (*ctx).parent_key_info_ctx = (&raw mut parent).cast();
        super::ctx::xmlSecTransformCtxReset(ctx);
        assert!((*ctx).parent_key_info_ctx.is_null());
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// A binary chain through Base64 encoding runs through the default push
/// methods into the memory-buffer terminal that becomes the result.
#[test]
fn binary_chain_encodes_base64() {
    // SAFETY: the context and its transforms are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null());
        let encoder = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        assert!(!encoder.is_null());
        (*encoder).operation = OPERATION_ENCODE;
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, b"foobar".as_ptr(), 6),
            0
        );
        let result = (*ctx).result;
        let text =
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result));
        assert_eq!(text, b"Zm9vYmFy");
        assert!(std::ptr::eq((*(*ctx).last).id, mem_buf()));
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// Base64 first in a chain receives the text of the input node set, not its
/// canonical XML (`XMLDSig` 1.1 section 6.6.2), as it does after a node-set
/// transform.
#[test]
fn base64_first_decodes_the_text_of_xml_input() {
    let xml = b"<r>Zm9v<s>YmFy</s></r>";
    // SAFETY: the document, node set and context are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let nodes = crate::ffi::nodeset::xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 1, 0);
        let ctx = xmlSecTransformCtxCreate();
        assert!(!xmlSecTransformCtxCreateAndAppend(ctx, base64()).is_null());
        assert_eq!(super::ctx::xmlSecTransformCtxXmlExecute(ctx, nodes), 0);
        let result = (*ctx).result;
        let text =
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result));
        assert_eq!(text, b"foobar");
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(nodes);
        xml_sec_libxml2::document::free(doc);
    }
}

/// Canonicalization serializes one node set: a second push is refused and
/// fails the transform, as libxmlsec1 marks it.
#[test]
fn a_second_node_set_fails_canonicalization() {
    let xml = b"<r/>";
    // SAFETY: the document, node set and context are used while live; the
    // getter returns a static klass.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let nodes = crate::ffi::nodeset::xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 1, 0);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(
            ctx,
            super::builtin::xmlSecTransformExclC14NGetKlass(),
        );
        assert_eq!(super::ctx::xmlSecTransformCtxXmlExecute(ctx, nodes), 0);
        assert_eq!(super::xmlSecTransformPushXml(transform, nodes, ctx), -1);
        assert_eq!((*transform).status, super::STATUS_FAIL);
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(nodes);
        xml_sec_libxml2::document::free(doc);
    }
}

/// The prefixes an exclusive C14N transform reads from `inclusive`, the
/// attributes of its `InclusiveNamespaces` child; `None` when it is refused.
fn exclusive_prefixes(inclusive: &str) -> Option<Vec<String>> {
    let xml = format!(
        "<Transform xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
         Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
         <ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" \
         xmlns:p=\"urn:p\" {inclusive}/></Transform>"
    );
    // SAFETY: the document and context are used while live; the list holds
    // NUL-terminated prefixes ended by a null item.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        let transform = super::ctx::xmlSecTransformCtxNodeRead(
            ctx,
            nodes::first_child(doc),
            USAGE_DSIG_TRANSFORM,
        );
        let prefixes = (!transform.is_null()).then(|| {
            let list = super::builtin::c14n_list(transform, crate::ffi::errors::here!("test"))
                .expect("an exclusive C14N transform");
            (0..xmlSecPtrListGetSize(list))
                .filter_map(|pos| {
                    let item = xmlSecPtrListGetItem(list, pos);
                    (!item.is_null())
                        .then(|| CStr::from_ptr(item.cast()).to_string_lossy().into_owned())
                })
                .collect()
        });
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(doc);
        prefixes
    }
}

/// An operation whose policy refuses an absent `PrefixList` refuses the
/// transform, as the core refuses its own; the library's compatible profile
/// reads one as naming no prefix.
#[test]
fn an_absent_prefix_list_follows_the_operations_policy() {
    crate::ffi::tests::own_process();
    xml_sec_libxml2::policy::republish(
        |verification| {
            verification.xml.absent_prefix_list = xml_sec::policy::AbsentPrefixList::Refuse;
        },
        |_| {},
    )
    .expect("the library policy compiles");
    assert_eq!(exclusive_prefixes(""), None);
    assert_eq!(exclusive_prefixes("p:PrefixList=\"a\""), None);
    assert_eq!(
        exclusive_prefixes("PrefixList=\"a\""),
        Some(vec!["a".to_owned()])
    );
}

/// The exclusive C14N `PrefixList` is an unqualified attribute of XML
/// whitespace separated prefixes; under the library's compatible profile a
/// missing one includes no prefix, as libxmlsec1 reads it, and a namespaced
/// `p:PrefixList` is not it.
#[test]
fn an_exclusive_prefix_list_is_unqualified_optional_and_whitespace_separated() {
    assert_eq!(exclusive_prefixes(""), Some(vec![]));
    assert_eq!(
        exclusive_prefixes("PrefixList=\" a&#9;b&#10; #default \""),
        Some(vec!["a".to_owned(), "b".to_owned(), "#default".to_owned()])
    );
    assert_eq!(exclusive_prefixes("p:PrefixList=\"a\""), Some(vec![]));
}

/// A transform read from its node keeps the operation its klass's
/// initializer chose: the public readers name none, so a Base64 transform
/// read from XML decodes, as libxmlsec1's reader leaves it.
#[test]
fn a_transform_read_from_xml_keeps_its_klass_operation() {
    let xml = br#"<Transform xmlns="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2000/09/xmldsig#base64"/>"#;
    // SAFETY: the document and context are used while live.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        let transform = super::ctx::xmlSecTransformCtxNodeRead(
            ctx,
            nodes::first_child(doc),
            USAGE_DSIG_TRANSFORM,
        );
        assert!(!transform.is_null());
        assert_eq!((*transform).operation, OPERATION_DECODE);
        assert_eq!(xmlSecTransformCtxBinaryExecute(ctx, b"QQ==".as_ptr(), 4), 0);
        let result = (*ctx).result;
        let text =
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result));
        assert_eq!(text, b"A");
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(doc);
        xmlSecTransformIdsShutdown();
    }
}

/// Adjacent text and CDATA nodes of a tree are one text node in the
/// canonical form (Canonical XML 1.0 section 2.1): the whole document
/// canonicalizes, and a node set selecting only part of that text is refused
/// rather than canonicalized as all of it or none of it.
#[test]
fn adjacent_text_and_cdata_canonicalize_as_one_text() {
    let xml = b"<r>a<![CDATA[b]]>c</r>";
    // SAFETY: the document, node sets and contexts are used while live.
    unsafe {
        // The core keeps the CDATA section as its own node.
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let run = |nodes| {
            let ctx = xmlSecTransformCtxCreate();
            assert!(!xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n()).is_null());
            let status = super::ctx::xmlSecTransformCtxXmlExecute(ctx, nodes);
            let output = if status == 0 {
                let result = (*ctx).result;
                std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                    .to_vec()
            } else {
                Vec::new()
            };
            xmlSecTransformCtxDestroy(ctx);
            (status, output)
        };
        let whole = crate::ffi::nodeset::xmlSecNodeSetGetChildren(doc, std::ptr::null_mut(), 1, 0);
        assert_eq!(run(whole), (0, b"<r>abc</r>".to_vec()));
        crate::ffi::nodeset::xmlSecNodeSetDestroy(whole);
        let root = nodes::first_child(doc);
        let listed = nodes::node_set(root);
        nodes::node_set_add(listed, nodes::first_child(root)).expect("a live node");
        let part =
            crate::ffi::nodeset::xmlSecNodeSetCreate(doc, listed, crate::ffi::nodeset::NORMAL);
        assert_eq!(run(part).0, -1);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(part);
        xml_sec_libxml2::document::free(doc);
    }
}

/// A chunk size of 0, written by a caller into the public context field,
/// fails the push instead of appending nothing forever.
#[test]
fn zero_chunk_size_fails_the_default_push() {
    // SAFETY: the context and its transform are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        (*ctx).binary_chunk_size = 0;
        let pushed = super::xmlSecTransformDefaultPushBin(transform, b"Zm9v".as_ptr(), 4, 1, ctx);
        assert_eq!(pushed, -1);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// The same chunk size of 0 fails a default pop before it reads anything,
/// as libxmlsec1 asserts it.
#[test]
fn zero_chunk_size_fails_the_default_pop() {
    // SAFETY: the context and its transforms are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        assert!(!xmlSecTransformCtxCreateAndAppend(ctx, base64()).is_null());
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        (*ctx).binary_chunk_size = 0;
        let mut out = [0_u8; 16];
        let mut size = 0;
        REASONS.lock().expect("one test thread").clear();
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
        let popped = super::xmlSecTransformDefaultPopBin(
            transform,
            out.as_mut_ptr(),
            out.len(),
            &raw mut size,
            ctx,
        );
        crate::ffi::errors::xmlSecErrorsClearCallback();
        let reasons = REASONS.lock().expect("one test thread").clone();
        assert_eq!(popped, -1);
        // The pop refuses on its own assertion, not through the previous
        // transform's failure.
        assert_eq!(reasons, [crate::ffi::errors::R_ASSERTION], "{reasons:?}");
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// A chain longer than the policy's transforms-per-reference limit is
/// refused before it runs, as the core refuses such a reference; one at the
/// limit runs.
#[test]
fn a_chain_beyond_the_policy_limit_is_refused() {
    let limit = crate::ffi::policy::verification()
        .expect("the library policy compiles")
        .resources
        .max_transforms_per_reference;
    // Decoders over empty input: every stage passes on nothing, so the run
    // costs the chain alone.
    let run = |transforms: usize| {
        // SAFETY: the context and its transforms are used while live.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            for _ in 0..transforms {
                assert!(!xmlSecTransformCtxCreateAndAppend(ctx, base64()).is_null());
            }
            let status = xmlSecTransformCtxBinaryExecute(ctx, b"".as_ptr(), 0);
            xmlSecTransformCtxDestroy(ctx);
            status
        }
    };
    assert_eq!(run(limit), 0);
    assert_eq!(run(limit + 1), -1);
}

/// An element of `size` octets: whitespace runs within libxml2's text-node
/// ceiling between empty elements, so only the octet count matters.
fn document_of(size: usize) -> Vec<u8> {
    const UNIT: usize = 1024;
    let mut xml = b"<r>".to_vec();
    while size - 4 - xml.len() >= UNIT {
        xml.resize(xml.len() + UNIT - 4, b' ');
        xml.extend_from_slice(b"<a/>");
    }
    xml.resize(size - 4, b' ');
    xml.extend_from_slice(b"</r>");
    xml
}

/// The parser klass parses at most the policy's document size, counted
/// over every push of one document; the halves of a document one octet
/// over the limit are refused although each fits.
#[test]
fn xml_parser_push_is_bounded_by_the_document_limit() {
    let limit = crate::ffi::policy::verification()
        .expect("the library policy compiles")
        .resources
        .max_xml_document_bytes;
    let run = |xml: &[u8]| {
        // SAFETY: the context and its transform are used while live.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
            let (head, tail) = xml.split_at(xml.len() / 2);
            let first = super::xmlSecTransformPushBin(parser, head.as_ptr(), head.len(), 0, ctx);
            let status = if first < 0 {
                first
            } else {
                super::xmlSecTransformPushBin(parser, tail.as_ptr(), tail.len(), 1, ctx)
            };
            xmlSecTransformCtxDestroy(ctx);
            status
        }
    };
    assert_eq!(run(&document_of(limit)), 0);
    assert_eq!(run(&document_of(limit + 1)), -1);
}

/// Data pushed to a finished XML parser is refused and fails the transform,
/// as libxmlsec1 marks it, so the chain cannot go on as if it were finished.
#[test]
fn data_pushed_after_the_parser_finished_fails_it() {
    let xml = b"<a/>";
    // SAFETY: the context and its transform are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        assert_eq!(
            super::xmlSecTransformPushBin(parser, xml.as_ptr(), xml.len(), 1, ctx),
            0
        );
        assert_eq!((*parser).status, super::STATUS_FINISHED);
        assert_eq!(
            super::xmlSecTransformPushBin(parser, xml.as_ptr(), xml.len(), 1, ctx),
            -1
        );
        assert_eq!((*parser).status, super::STATUS_FAIL);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// The parse work a document costs is its decoding and the decoded text the
/// parser reads, not its encoded length: a UTF-16 document of 2016 octets
/// that decodes to 3007 octets of UTF-8 costs more than a 4000-octet
/// allowance, though its encoded length fits it.
#[test]
fn xml_parser_charges_the_decoded_text_it_parses() {
    crate::ffi::tests::own_process();
    crate::ffi::policy::republish(
        |verification| verification.resources.max_xml_parse_work_bytes = 4000,
        |_| {},
    )
    .expect("the library policy compiles");
    let mut xml = vec![0xff, 0xfe];
    let text: String = core::iter::once("<r>")
        .chain(core::iter::repeat_n("\u{0800}", 1000))
        .chain(core::iter::once("</r>"))
        .collect();
    xml.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(xml.len(), 2016);
    // SAFETY: the context and its transform are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let status = super::xmlSecTransformPushBin(parser, xml.as_ptr(), xml.len(), 1, ctx);
        xmlSecTransformCtxDestroy(ctx);
        assert_eq!(status, -1);
    }
}

/// The parser klass popping its input reads at most the policy's document
/// size from the previous transform.
#[test]
fn xml_parser_pop_is_bounded_by_the_document_limit() {
    let limit = crate::ffi::policy::verification()
        .expect("the library policy compiles")
        .resources
        .max_xml_document_bytes;
    let run = |xml: &[u8]| {
        // SAFETY: the context, its transforms and the popped node set are
        // used while live.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            let source = xmlSecTransformCtxCreateAndAppend(ctx, mem_buf());
            let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
            assert_eq!(
                crate::ffi::buffer::xmlSecBufferAppend(
                    &raw mut (*source).in_buf,
                    xml.as_ptr(),
                    xml.len()
                ),
                0
            );
            let mut nodes = std::ptr::null_mut();
            let status = super::xmlSecTransformPopXml(parser, &raw mut nodes, ctx);
            if !nodes.is_null() {
                crate::ffi::nodeset::xmlSecNodeSetDestroy(nodes);
            }
            xmlSecTransformCtxDestroy(ctx);
            status
        }
    };
    assert_eq!(run(&document_of(limit)), 0);
    assert_eq!(run(&document_of(limit + 1)), -1);
}

/// The parser klass parses under the library policy, whose depth limit stays
/// in force while the core builds the tree.
#[test]
fn xml_parser_keeps_the_policy_depth_limit() {
    let mut xml = b"<a>".repeat(1000);
    xml.extend(b"</a>".repeat(1000));
    // SAFETY: the context and its transform are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let status = super::xmlSecTransformPushBin(parser, xml.as_ptr(), xml.len(), 1, ctx);
        assert_eq!(status, -1);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// Base64 output of one run is bounded by the policy, shared by every
/// Base64 transform of the chain as the core shares it across a reference's
/// transforms: output at the limit passes, one group more is refused, and
/// an encoder and a decoder that each fit are refused together.
#[test]
fn base64_output_is_bounded_per_run() {
    let limit = crate::ffi::policy::verification()
        .expect("the library policy compiles")
        .resources
        .max_base64_transform_output_bytes;
    let run = |operations: &[c_int], input: &[u8]| {
        // SAFETY: the context and its transforms are used while live.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            for operation in operations {
                let transform = xmlSecTransformCtxCreateAndAppend(ctx, base64());
                (*transform).operation = *operation;
            }
            let status = xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len());
            xmlSecTransformCtxDestroy(ctx);
            status
        }
    };
    let groups = limit / 3;
    assert_eq!(run(&[OPERATION_DECODE], &b"AAAA".repeat(groups)), 0);
    assert_eq!(run(&[OPERATION_DECODE], &b"AAAA".repeat(groups + 1)), -1);
    // 4/3 of the raw input encoded plus the raw input decoded again.
    let raw = vec![0u8; limit / 9 * 4];
    assert_eq!(run(&[OPERATION_ENCODE], &raw), 0);
    assert_eq!(run(&[OPERATION_ENCODE, OPERATION_DECODE], &raw), -1);
}

/// A Base64 limit refusing work spends the operation's budget: the run is
/// marked so the work it is part of (a key read trying recipients in turn)
/// ends rather than trying more under the same allowance.
#[test]
fn a_base64_limit_refusal_ends_the_operation() {
    // A two-octet output limit under a far larger input limit: `AAAA` asks
    // for three octets, so the output limit alone refuses it.
    crate::ffi::tests::own_process();
    let limit = 2;
    crate::ffi::policy::republish(
        |verification| {
            verification.resources.max_base64_transform_output_bytes = limit;
            verification.resources.max_base64_transform_input_bytes = 1024;
        },
        |_| {},
    )
    .expect("the library policy compiles");
    // SAFETY: the context and its transform are used while live.
    unsafe {
        let ctx = xmlSecTransformCtxCreate();
        assert!(!xmlSecTransformCtxCreateAndAppend(ctx, base64()).is_null());
        let input = b"AAAA";
        assert_eq!(
            xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len()),
            -1
        );
        assert_eq!(
            super::ctx::run_budget(ctx).refused_by,
            Some(super::ctx::Limit {
                name: "max_base64_transform_output_bytes",
                max: limit,
            }),
            "the refusal ends the operation, naming its limit"
        );
        xmlSecTransformCtxDestroy(ctx);
    }
}

/// Base64 input of one run is bounded by the policy even when it decodes
/// to nothing.
#[test]
fn base64_input_is_bounded_per_run() {
    let limit = crate::ffi::policy::verification()
        .expect("the library policy compiles")
        .resources
        .max_base64_transform_input_bytes;
    let run = |input: &[u8]| {
        // SAFETY: the context and its transform are used while live.
        unsafe {
            let ctx = xmlSecTransformCtxCreate();
            assert!(!xmlSecTransformCtxCreateAndAppend(ctx, base64()).is_null());
            let status = xmlSecTransformCtxBinaryExecute(ctx, input.as_ptr(), input.len());
            xmlSecTransformCtxDestroy(ctx);
            status
        }
    };
    assert_eq!(run(&vec![b'\n'; limit]), 0);
    assert_eq!(run(&vec![b'\n'; limit + 1]), -1);
}

/// An `XPointer` expression a document writes is held to the context's enabled
/// list as a `Transform` element is: refused while the list leaves the
/// transform out, selected while the list is empty or names it. The transform
/// the library itself selects an id with is not.
#[test]
fn only_a_written_xpointer_needs_the_transform_enabled() {
    crate::ffi::tests::own_process();
    let xml = b"<r/>";
    // SAFETY: the document and contexts are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let set_uri = |uri: &CStr, enabled: &[*const super::XmlSecTransformKlass]| {
            let ctx = xmlSecTransformCtxCreate();
            (*ctx).enabled_uris = 0xFFFF;
            for klass in enabled {
                assert_eq!(
                    crate::ffi::list::xmlSecPtrListAdd(
                        &raw mut (*ctx).enabled_transforms,
                        klass.cast_mut().cast()
                    ),
                    0
                );
            }
            let status = super::ctx::xmlSecTransformCtxSetUri(
                ctx,
                uri.as_ptr().cast(),
                nodes::first_child(doc),
            );
            if status == 0 {
                assert_eq!((*(*ctx).first).id, super::xpath::xpointer());
            }
            xmlSecTransformCtxDestroy(ctx);
            status
        };
        let set = |enabled: &[_]| set_uri(c"#xpointer(id('x'))", enabled);
        // A context without a list of its own takes the registry's, where the
        // transform is only once the registry is filled.
        assert_eq!(set(&[]), -1);
        assert_eq!(xmlSecTransformIdsInit(), 0);
        assert_eq!(set(&[]), 0);
        assert_eq!(set(&[super::xpath::xpointer()]), 0);
        assert_eq!(set(&[super::xpath::xpath()]), -1);
        let others = [super::xpath::xpath()];
        assert_eq!(set_uri(c"#xmlns(a=urn:a)xpointer(//a:b)", &others), -1);
        for bare in [c"#chapter1", c"other.xml#chapter1"] {
            assert_eq!(set_uri(bare, &others), 0, "{bare:?}");
        }
        xml_sec_libxml2::document::free(doc);
    }
}

/// Chains [`rejecting`] was asked about.
static REJECTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A pre-execute callback that rejects the chain, counting each.
unsafe extern "C" fn rejecting(_: *mut super::ctx::XmlSecTransformCtx) -> std::ffi::c_int {
    REJECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    -1
}

/// Bytes the caller added for a resource keep their reservation until a run
/// reads them: a chain its pre-execute callback rejects before reading reads
/// nothing, so a stylesheet still reads around them.
#[test]
fn supplied_bytes_stay_reserved_until_read() {
    crate::ffi::tests::own_process();
    let xml = b"<r/>";
    let supplied = crate::ffi::resources::Supplied::from([("doc.xml".to_owned(), vec![b' '; 6])]);
    let reservation = xml_sec::xmldsig::SuppliedReservation::reserving(&supplied);
    let pinned = crate::ffi::policy::Pinned::current(crate::ffi::transforms::here!("test"))
        .expect("the library policy compiles");
    // SAFETY: the document, context, bytes and reservation are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).enabled_uris = 0xFFFF;
        super::ctx::pin_run(ctx, &pinned);
        super::ctx::run_budget(ctx).supplied = Some(
            crate::ffi::resources::SuppliedBytes::of_map_reserved(&supplied, &reservation),
        );
        assert_eq!(
            super::ctx::xmlSecTransformCtxSetUri(
                ctx,
                c"doc.xml".as_ptr().cast(),
                nodes::first_child(doc)
            ),
            0
        );
        (*ctx).pre_exec_callback = Some(rejecting);
        REJECTED.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(super::ctx::xmlSecTransformCtxExecute(ctx, doc), -1);
        // The chain reached its callback with the added bytes found, rather
        // than failing earlier for want of a source.
        assert_eq!(REJECTED.load(std::sync::atomic::Ordering::Relaxed), 1);
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(doc);
    }
    assert_eq!(reservation.bytes(), 6);
}

/// A bare-name fragment is an id inside an `id('...')` literal, so a name
/// that would close the literal or change the pointer's scheme data is
/// refused instead of selecting more than one element; numeric ids, which
/// an `XPointer` shorthand cannot name, still select.
#[test]
fn bare_fragment_cannot_break_out_of_the_id_literal() {
    crate::ffi::tests::own_process();
    crate::ffi::registry::tests::start();
    let xml = b"<r/>";
    // SAFETY: the document and contexts are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!doc.is_null());
        let set = |uri: &CStr| {
            let ctx = xmlSecTransformCtxCreate();
            let status = super::ctx::xmlSecTransformCtxSetUri(
                ctx,
                uri.as_ptr().cast(),
                nodes::first_child(doc),
            );
            xmlSecTransformCtxDestroy(ctx);
            status
        };
        assert_eq!(set(c"#111"), 0);
        assert_eq!(set(c"#x')|//Secret|id('"), -1);
        assert_eq!(set(c"#x)"), -1);
        assert_eq!(set(c"#x^"), -1);
        xml_sec_libxml2::document::free(doc);
    }
}

/// The relationship klass transforms the node set it receives, as the core
/// canonicalizes its node-set input first: a relationship a preceding
/// filter removed stays removed although a selector names it. The chain
/// canonicalizes the output next, as ISO/IEC 29500-2 requires.
#[test]
fn relationship_transform_keeps_the_incoming_selection() {
    let xml =
        b"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId1' Type='urn:t:a' Target='a.xml'/>\
        <Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/>\
        </Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId1'/><m:RelationshipReference SourceId='rId3'/>\
        </Transform>";
    // SAFETY: the documents, node set and context are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        assert!(!doc.is_null() && !template.is_null());
        let root = nodes::first_child(doc);
        let first = crate::ffi::xmltree::next_element(nodes::first_child(root));
        let excluded = crate::ffi::xmltree::next_element(nodes::next(first));
        // Everything but the rId3 relationship.
        let selection = crate::ffi::nodeset::xmlSecNodeSetGetChildren(doc, excluded, 0, 1);
        let ctx = xmlSecTransformCtxCreate();
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
        let read = (*super::relationship::relationship())
            .read_node
            .expect("the klass reads its node");
        assert_eq!(read(transform, nodes::first_child(template), ctx), 0);
        assert!(!xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n()).is_null());
        assert_eq!(super::ctx::xmlSecTransformCtxXmlExecute(ctx, selection), 0);
        let result = (*ctx).result;
        let output = String::from_utf8(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec(),
        )
        .expect("UTF-8");
        assert!(output.contains("rId1"), "{output}");
        assert!(!output.contains("rId3"), "{output}");
        // The serialization is one shot: a second node set fails the
        // transform, as libxmlsec1 marks it, rather than being dropped.
        assert_eq!(super::xmlSecTransformPushXml(transform, selection, ctx), -1);
        assert_eq!((*transform).status, super::STATUS_FAIL);
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(selection);
        xml_sec_libxml2::document::free(template);
        xml_sec_libxml2::document::free(doc);
    }
}

/// A binary pop from the C14N that ends a chain an XML push already ran
/// finds the push's octets in that C14N's buffer, which libxmlsec1's C14N
/// refuses to pop from a finished transform. A historical Relationship fused
/// with that C14N behaves as the plain chain does, never reporting success
/// with no octets while its output stays unread.
#[test]
fn a_pop_after_a_fused_push_is_refused_as_after_a_plain_push() {
    let xml =
        b"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/></Relationships>";
    let transforms = b"<t:Transforms xmlns:t='http://www.w3.org/2000/09/xmldsig#'>\
        <t:Transform Algorithm='http://schemas.openxmlformats.org/package/2006/RelationshipTransform'>\
        <r:RelationshipReference xmlns:r='http://schemas.openxmlformats.org/package/2006/digital-signature' SourceId='rId3'/>\
        </t:Transform><t:Transform Algorithm='http://www.w3.org/TR/2001/REC-xml-c14n-20010315'/></t:Transforms>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, node set and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(transforms.as_ptr(), transforms.len(), 0);
        let whole = crate::ffi::nodeset::xmlSecNodeSetCreate(
            doc,
            std::ptr::null_mut(),
            crate::ffi::nodeset::TREE,
        );
        // The pop's status and octets after a push, plain or historical.
        let pop_after_push = |flags: std::ffi::c_uint| {
            let ctx = xmlSecTransformCtxCreate();
            (*ctx).flags |= flags;
            assert_eq!(
                super::ctx::xmlSecTransformCtxNodesListRead(
                    ctx,
                    nodes::first_child(template),
                    super::USAGE_DSIG_TRANSFORM
                ),
                0
            );
            assert_eq!(super::xmlSecTransformPushXml((*ctx).first, whole, ctx), 0);
            let mut chunk = [0u8; 4096];
            let mut size = 0;
            let status = super::xmlSecTransformPopBin(
                (*ctx).last,
                chunk.as_mut_ptr(),
                chunk.len(),
                &raw mut size,
                ctx,
            );
            xmlSecTransformCtxDestroy(ctx);
            (status, size)
        };
        let plain = pop_after_push(0);
        assert_eq!(plain.0, -1, "{plain:?}");
        let historical = pop_after_push(crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY);
        assert_eq!(historical, plain);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(whole);
        xml_sec_libxml2::document::free(template);
        xml_sec_libxml2::document::free(doc);
    }
}

/// A pulled chain whose Relationship transform is first, with no source to
/// read a part from, gives the parser before the canonicalization an empty
/// stream it refuses. A historical Relationship fused with that
/// canonicalization refuses the pull as the plain chain does, never
/// reporting an empty success.
#[test]
fn a_historical_pull_that_never_received_a_document_is_refused() {
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId3'/></Transform>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, transforms and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        let pull = |flags: std::ffi::c_uint| {
            let ctx = xmlSecTransformCtxCreate();
            (*ctx).flags |= flags;
            let relationship =
                xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
            let read = (*super::relationship::relationship())
                .read_node
                .expect("the klass reads its node");
            assert_eq!(read(relationship, nodes::first_child(template), ctx), 0);
            let adapter = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
            let c14n = xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n());
            assert!(!adapter.is_null() && !c14n.is_null());
            let mut chunk = [0u8; 64];
            let mut size = 0;
            let status = super::xmlSecTransformPopBin(
                c14n,
                chunk.as_mut_ptr(),
                chunk.len(),
                &raw mut size,
                ctx,
            );
            xmlSecTransformCtxDestroy(ctx);
            status
        };
        assert_eq!(pull(0), -1);
        assert_eq!(
            pull(crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY),
            -1
        );
        xml_sec_libxml2::document::free(template);
    }
}

/// The historical output reads the document's dump, whose escaping can make
/// it several times the document's own size: a dump past the policy's
/// document size is refused as that limit while it is written, though the
/// document it comes from fits.
#[test]
fn a_historical_dump_past_the_document_limit_is_refused_as_that_limit() {
    let quotes = "\"".repeat(200);
    let xml = format!(
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId3' Type='urn:t:c' Target='c.xml' q='{quotes}'/></Relationships>"
    );
    let transforms = b"<t:Transforms xmlns:t='http://www.w3.org/2000/09/xmldsig#'>\
        <t:Transform Algorithm='http://schemas.openxmlformats.org/package/2006/RelationshipTransform'>\
        <r:RelationshipReference xmlns:r='http://schemas.openxmlformats.org/package/2006/digital-signature' SourceId='rId3'/>\
        </t:Transform><t:Transform Algorithm='http://www.w3.org/TR/2001/REC-xml-c14n-20010315'/></t:Transforms>";
    crate::ffi::tests::own_process();
    // Each `"` of the attribute is written `&quot;`: the dump is over a
    // thousand octets while the document is under 600.
    assert!(xml.len() < 600);
    crate::ffi::policy::republish(
        |verification| verification.resources.max_xml_document_bytes = 600,
        |signing| signing.resources.max_xml_document_bytes = 600,
    )
    .expect("the library policy compiles");
    // SAFETY: the registry, documents, node set and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(record_message));
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(transforms.as_ptr(), transforms.len(), 0);
        assert!(!doc.is_null() && !template.is_null());
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
        assert_eq!(
            super::ctx::xmlSecTransformCtxNodesListRead(
                ctx,
                nodes::first_child(template),
                super::USAGE_DSIG_TRANSFORM
            ),
            0
        );
        let whole = crate::ffi::nodeset::xmlSecNodeSetCreate(
            doc,
            std::ptr::null_mut(),
            crate::ffi::nodeset::TREE,
        );
        let status = super::ctx::xmlSecTransformCtxXmlExecute(ctx, whole);
        crate::ffi::errors::xmlSecErrorsSetCallback(None);
        let messages = std::mem::take(&mut *MESSAGES.lock().expect("one test thread"));
        assert_eq!(status, -1);
        assert!(
            messages
                .iter()
                .any(|message| message.contains("max_xml_document_bytes")),
            "{messages:?}"
        );
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(whole);
        xml_sec_libxml2::document::free(template);
        xml_sec_libxml2::document::free(doc);
    }
}

/// The messages reported while the historical Relationship test runs.
static MESSAGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record_message(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    _subject: *const std::ffi::c_char,
    _reason: std::ffi::c_int,
    message: *const std::ffi::c_char,
) {
    let text = |text: *const std::ffi::c_char| {
        if text.is_null() {
            String::new()
        } else {
            // SAFETY: the error machinery passes NUL-terminated strings.
            unsafe { CStr::from_ptr(text) }
                .to_string_lossy()
                .into_owned()
        }
    };
    MESSAGES
        .lock()
        .expect("one test thread")
        .push(format!("{}: {}", text(func), text(message)));
}

/// `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY` selects libxmlsec1's
/// historical output of the whole document, in a chain whose explicit
/// canonicalization follows as libxmlsec1 master's `parser.c` example has it.
#[test]
fn the_context_flag_selects_the_historical_relationship_output() {
    let xml = b"<Relationships xmlns:f='urn:f' xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <!-- c --><f:x f:a='1'/><Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/></Relationships>";
    let transforms = b"<t:Transforms xmlns:t='http://www.w3.org/2000/09/xmldsig#'>\
        <t:Transform Algorithm='http://schemas.openxmlformats.org/package/2006/RelationshipTransform'>\
        <r:RelationshipReference xmlns:r='http://schemas.openxmlformats.org/package/2006/digital-signature' SourceId='rId3'/>\
        </t:Transform><t:Transform Algorithm='http://www.w3.org/TR/2001/REC-xml-c14n-20010315'/></t:Transforms>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, node set and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(record_message));
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(transforms.as_ptr(), transforms.len(), 0);
        assert!(!doc.is_null() && !template.is_null());
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
        assert_eq!(
            super::ctx::xmlSecTransformCtxNodesListRead(
                ctx,
                nodes::first_child(template),
                super::USAGE_DSIG_TRANSFORM
            ),
            0,
            "{:?}",
            MESSAGES.lock().expect("one test thread")
        );
        let whole = crate::ffi::nodeset::xmlSecNodeSetCreate(
            doc,
            std::ptr::null_mut(),
            crate::ffi::nodeset::TREE,
        );
        let status = super::ctx::xmlSecTransformCtxXmlExecute(ctx, whole);
        crate::ffi::errors::xmlSecErrorsSetCallback(None);
        let messages = std::mem::take(&mut *MESSAGES.lock().expect("one test thread"));
        assert_eq!(status, 0, "{messages:?}");
        let result = (*ctx).result;
        let output = String::from_utf8(
            std::slice::from_raw_parts(xmlSecBufferGetData(result), xmlSecBufferGetSize(result))
                .to_vec(),
        )
        .expect("UTF-8");
        assert_eq!(
            output,
            "<Relationships xmlns=\"urn:f\"><comment></comment><x f:a=\"1\"></x><Relationship Id=\"rId3\" Target=\"c.xml\" TargetMode=\"Internal\" Type=\"urn:t:c\"></Relationship></Relationships>"
        );
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(whole);
        xml_sec_libxml2::document::free(template);
        xml_sec_libxml2::document::free(doc);
    }
}

/// An exclusive canonicalization after the Relationship transform is refused,
/// not replaced by the historical output's inclusive octets: ISO/IEC 29500-2
/// section 13.2.4.4 admits only inclusive C14N 1.0 there, in every edition.
#[test]
fn a_pulled_exclusive_canonicalization_is_not_replaced_by_the_historical_output() {
    let xml = b"<Relationships xmlns:f='urn:f' xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <f:x f:a='1'/><Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/></Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId3'/></Transform>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, transforms and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
        let decoder = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let relationship =
            xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
        let read = (*super::relationship::relationship())
            .read_node
            .expect("the klass reads its node");
        assert_eq!(read(relationship, nodes::first_child(template), ctx), 0);
        let adapter = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let exclusive = xmlSecTransformCtxCreateAndAppend(
            ctx,
            super::builtin::xmlSecTransformExclC14NGetKlass(),
        );
        assert!(!parser.is_null() && !adapter.is_null() && !exclusive.is_null());
        let encoded = structured_base64::STANDARD
            .encode(xml)
            .expect("test encoding");
        assert_eq!(
            crate::ffi::buffer::xmlSecBufferSetData(
                &raw mut (*decoder).in_buf,
                encoded.as_ptr(),
                encoded.len()
            ),
            0
        );
        let mut chunk = [0u8; 4096];
        let mut size = 0;
        assert_eq!(
            super::xmlSecTransformPopBin(
                exclusive,
                chunk.as_mut_ptr(),
                chunk.len(),
                &raw mut size,
                ctx
            ),
            -1,
            "an exclusive method after the transform gave {:?}",
            String::from_utf8_lossy(&chunk[..size])
        );
        crate::ffi::nodeset::xmlSecNodeSetDestroy((*relationship).in_nodes);
        (*relationship).in_nodes = std::ptr::null_mut();
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(template);
    }
}

/// A pulled chain reaches the historical output as a pushed one does: the
/// explicit canonicalization takes it from the Relationship transform, past
/// the parser that would refuse its undeclared attribute prefix, in chunks.
#[test]
fn a_pulled_chain_reads_the_historical_relationship_output() {
    let xml = b"<Relationships xmlns:f='urn:f' xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <f:x f:a='1'/><Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/></Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId3'/></Transform>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, transforms and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
        (*ctx).binary_chunk_size = 16;
        // The part comes from a Base64 transform the parser pulls, as a
        // libxmlsec1 caller feeds a pulled chain its octets.
        let decoder = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let relationship =
            xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
        let read = (*super::relationship::relationship())
            .read_node
            .expect("the klass reads its node");
        assert_eq!(read(relationship, nodes::first_child(template), ctx), 0);
        let adapter = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let c14n = xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n());
        assert!(!decoder.is_null() && !parser.is_null() && !adapter.is_null() && !c14n.is_null());
        let encoded = structured_base64::STANDARD
            .encode(xml)
            .expect("test encoding");
        assert_eq!(
            crate::ffi::buffer::xmlSecBufferSetData(
                &raw mut (*decoder).in_buf,
                encoded.as_ptr(),
                encoded.len()
            ),
            0
        );
        let mut output = Vec::new();
        let mut chunk = [0u8; 64];
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(record_message));
        // An empty request takes nothing and finishes nothing: the output
        // stays buffered in the Relationship transform.
        let mut size = 0;
        assert_eq!(
            super::xmlSecTransformPopBin(c14n, chunk.as_mut_ptr(), 0, &raw mut size, ctx),
            0
        );
        assert_eq!(size, 0);
        assert_eq!((*c14n).status, super::STATUS_WORKING);
        loop {
            let mut size = 0;
            assert_eq!(
                super::xmlSecTransformPopBin(
                    c14n,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    &raw mut size,
                    ctx
                ),
                0,
                "{:?}",
                MESSAGES.lock().expect("one test thread")
            );
            if size == 0 {
                break;
            }
            assert!(size <= 16, "a chunk at most the context's size");
            output.extend_from_slice(&chunk[..size]);
        }
        assert_eq!(
            String::from_utf8(output).expect("UTF-8"),
            "<Relationships xmlns=\"urn:f\"><x f:a=\"1\"></x><Relationship Id=\"rId3\" Target=\"c.xml\" TargetMode=\"Internal\" Type=\"urn:t:c\"></Relationship></Relationships>"
        );
        assert_eq!((*c14n).status, super::STATUS_FINISHED);
        assert_eq!((*adapter).status, super::STATUS_FINISHED);
        // A transform never destroys its input nodes (libxmlsec1's
        // xmlSecTransformDestroy): the node set the parser handed the
        // Relationship transform, with its document, is the caller's.
        crate::ffi::nodeset::xmlSecNodeSetDestroy((*relationship).in_nodes);
        (*relationship).in_nodes = std::ptr::null_mut();
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(template);
    }
}

/// A Relationship transform no canonicalization follows is refused, here
/// with a Base64 decode (its tag-removing adapter) next: ISO/IEC 29500-2
/// section 13.2.4.24 follows the transform with canonicalization. libxmlsec1
/// writes its output on without that check.
#[test]
fn a_relationship_transform_no_canonicalization_follows_is_refused() {
    let xml =
        b"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/></Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId3'/></Transform>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, transforms and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
        let decoder = xmlSecTransformCtxCreateAndAppend(ctx, base64());
        let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let relationship =
            xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
        let read = (*super::relationship::relationship())
            .read_node
            .expect("the klass reads its node");
        assert_eq!(read(relationship, nodes::first_child(template), ctx), 0);
        let adapter = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
        let text = xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::remove_xml_tags_c14n());
        assert!(!parser.is_null() && !adapter.is_null() && !text.is_null());
        let encoded = structured_base64::STANDARD
            .encode(xml)
            .expect("test encoding");
        assert_eq!(
            crate::ffi::buffer::xmlSecBufferSetData(
                &raw mut (*decoder).in_buf,
                encoded.as_ptr(),
                encoded.len()
            ),
            0
        );
        let mut chunk = [0u8; 64];
        let mut size = 0;
        assert_eq!(
            super::xmlSecTransformPopBin(text, chunk.as_mut_ptr(), chunk.len(), &raw mut size, ctx),
            -1,
            "{:?}",
            String::from_utf8_lossy(&chunk[..size])
        );
        crate::ffi::nodeset::xmlSecNodeSetDestroy((*relationship).in_nodes);
        (*relationship).in_nodes = std::ptr::null_mut();
        crate::ffi::nodeset::xmlSecNodeSetDestroy((*text).in_nodes);
        (*text).in_nodes = std::ptr::null_mut();
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(template);
    }
}

/// The context's `maxDepth` bounds the Relationship walk, as libxmlsec1's
/// does: the selected Relationship's child list is at depth 2, so a depth of
/// 1 refuses the part and the default of 16 reads it.
#[test]
fn the_context_max_depth_bounds_the_relationship_walk() {
    let xml =
        b"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId3' Type='urn:t:c' Target='c.xml'><x/></Relationship></Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId3'/></Transform>";
    crate::ffi::tests::own_process();
    // SAFETY: the registry, documents, transforms and context are used while
    // live, by this test alone (one process per test).
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let pull = |max_depth: std::ffi::c_uint| {
            let template =
                crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
            let ctx = xmlSecTransformCtxCreate();
            (*ctx).flags |= crate::ffi::xmldsig::TRANSFORMCTX_RELATIONSHIP_LEGACY;
            (*ctx).max_depth = max_depth;
            let decoder = xmlSecTransformCtxCreateAndAppend(ctx, base64());
            let parser = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
            let relationship =
                xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
            let read = (*super::relationship::relationship())
                .read_node
                .expect("the klass reads its node");
            assert_eq!(read(relationship, nodes::first_child(template), ctx), 0);
            let adapter = xmlSecTransformCtxCreateAndAppend(ctx, super::parser::xml_parser());
            let c14n = xmlSecTransformCtxCreateAndAppend(ctx, super::builtin::incl_c14n());
            assert!(!parser.is_null() && !adapter.is_null() && !c14n.is_null());
            let encoded = structured_base64::STANDARD
                .encode(xml)
                .expect("test encoding");
            assert_eq!(
                crate::ffi::buffer::xmlSecBufferSetData(
                    &raw mut (*decoder).in_buf,
                    encoded.as_ptr(),
                    encoded.len()
                ),
                0
            );
            let mut chunk = [0u8; 4096];
            let mut size = 0;
            let status = super::xmlSecTransformPopBin(
                c14n,
                chunk.as_mut_ptr(),
                chunk.len(),
                &raw mut size,
                ctx,
            );
            crate::ffi::nodeset::xmlSecNodeSetDestroy((*relationship).in_nodes);
            (*relationship).in_nodes = std::ptr::null_mut();
            xmlSecTransformCtxDestroy(ctx);
            xml_sec_libxml2::document::free(template);
            status
        };
        assert_eq!(pull(16), 0);
        assert_eq!(pull(1), -1);
    }
}

/// The reasons reported while a test runs.
static REASONS: std::sync::Mutex<Vec<std::ffi::c_int>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn record(
    _file: *const std::ffi::c_char,
    _line: std::ffi::c_int,
    _func: *const std::ffi::c_char,
    _object: *const std::ffi::c_char,
    _subject: *const std::ffi::c_char,
    reason: std::ffi::c_int,
    _message: *const std::ffi::c_char,
) {
    REASONS.lock().expect("one test thread").push(reason);
}

/// Reads three `Transform` children with a context whose `maxTransforms` is
/// `limit`: the result and the reasons reported.
fn read_three_transforms(limit: usize) -> (std::ffi::c_int, Vec<std::ffi::c_int>) {
    let xml = b"<t:Transforms xmlns:t='http://www.w3.org/2000/09/xmldsig#'>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/></t:Transforms>";
    // SAFETY: the document and context are used while live.
    unsafe {
        let template = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!template.is_null());
        let ctx = xmlSecTransformCtxCreate();
        (*ctx).max_transforms = limit;
        REASONS.lock().expect("one test thread").clear();
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
        let read = super::ctx::xmlSecTransformCtxNodesListRead(
            ctx,
            nodes::first_child(template),
            super::USAGE_DSIG_TRANSFORM,
        );
        crate::ffi::errors::xmlSecErrorsClearCallback();
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(template);
        (read, REASONS.lock().expect("one test thread").clone())
    }
}

/// A list read reaches at most the context's `maxTransforms` children: the
/// limit itself passes, one below refuses as that limit and zero sets none.
#[test]
fn a_transforms_list_read_stops_at_the_contexts_limit() {
    crate::ffi::tests::own_process();
    let over = crate::ffi::errors::R_MAX_TRANSFORMS_CHILDREN;
    // SAFETY: the registry is this test's alone (one process per test).
    assert_eq!(unsafe { xmlSecTransformIdsInit() }, 0);
    assert_eq!(read_three_transforms(3), (0, vec![]));
    assert_eq!(read_three_transforms(0), (0, vec![]));
    assert_eq!(read_three_transforms(2), (-1, vec![over]));
}

/// The context's `maxTransforms` only narrows the policy's limit: a list past
/// the policy's is refused as it is read, before its transforms are built,
/// whether the context sets a larger limit or none.
#[test]
fn the_contexts_max_transforms_only_narrows_the_policy_limit() {
    crate::ffi::tests::own_process();
    let over = crate::ffi::errors::R_MAX_TRANSFORMS_CHILDREN;
    // SAFETY: the registry is this test's alone (one process per test).
    assert_eq!(unsafe { xmlSecTransformIdsInit() }, 0);
    for (policy_limit, own, refused) in [
        (2, 10, true),
        (2, 0, true),
        (3, 10, false),
        (3, 0, false),
        (3, 2, true),
    ] {
        crate::ffi::policy::republish(
            |verification| verification.resources.max_transforms_per_reference = policy_limit,
            |signing| signing.resources.max_transforms_per_reference = policy_limit,
        )
        .expect("the library policy compiles");
        xml_sec_libxml2::policy::republish_encryption(
            |encryption| encryption.resources.max_transforms_per_reference = policy_limit,
            |decryption| decryption.resources.max_transforms_per_reference = policy_limit,
        )
        .expect("the library policy compiles");
        let expected = if refused {
            (-1, vec![over])
        } else {
            (0, vec![])
        };
        assert_eq!(
            read_three_transforms(own),
            expected,
            "policy {policy_limit}, context {own}"
        );
    }
}

/// A list read before the chain names its operation is not held to
/// verification's limit: the operation appended after it decides when the
/// chain is prepared, so what signing allows signs and what verification
/// refuses does not verify. A context already serving verification refuses
/// the list as it is read.
#[test]
fn a_list_read_before_the_operation_is_known_is_held_to_that_operations_limit() {
    use super::ctx::{
        serve_side, xmlSecTransformCtxNodesListRead, xmlSecTransformCtxPrepare as prepare,
    };
    crate::ffi::tests::own_process();
    // The run counts the whole chain: the three transforms, the digest and
    // the XML parser joining each canonicalization to the next.
    crate::ffi::policy::republish(
        |verification| verification.resources.max_transforms_per_reference = 2,
        |signing| signing.resources.max_transforms_per_reference = 6,
    )
    .expect("the library policy compiles");
    let xml = b"<t:Transforms xmlns:t='http://www.w3.org/2000/09/xmldsig#'>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>\
        <t:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/></t:Transforms>";
    // SAFETY: the registry is this test's alone (one process per test); the
    // document and contexts are used while live.
    unsafe {
        assert_eq!(xmlSecTransformIdsInit(), 0);
        let template = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        assert!(!template.is_null());
        let list = nodes::first_child(template);
        for (operation, prepared) in [(super::OPERATION_SIGN, 0), (super::OPERATION_VERIFY, -1)] {
            let ctx = xmlSecTransformCtxCreate();
            assert_eq!(
                xmlSecTransformCtxNodesListRead(ctx, list, USAGE_DSIG_TRANSFORM),
                0,
                "operation {operation} is not known yet"
            );
            let digest = xmlSecTransformCtxCreateAndAppend(ctx, super::digests::sha256());
            assert!(!digest.is_null(), "the digest is appended");
            (*digest).operation = operation;
            assert_eq!(
                prepare(ctx, super::DATA_BIN),
                prepared,
                "operation {operation}"
            );
            xmlSecTransformCtxDestroy(ctx);
        }
        let ctx = xmlSecTransformCtxCreate();
        serve_side(ctx, crate::ffi::policy::Side::Verify);
        assert_eq!(
            xmlSecTransformCtxNodesListRead(ctx, list, USAGE_DSIG_TRANSFORM),
            -1
        );
        xmlSecTransformCtxDestroy(ctx);
        xml_sec_libxml2::document::free(template);
    }
}

/// New contexts start from the settable default, 10 initially, and a copy
/// of the preferences carries a context's own value.
#[test]
fn new_transform_contexts_take_the_default_max_transforms() {
    use super::ctx::{
        xmlSecTransformCtxCopyUserPref, xmlSecTransformCtxGetDefaultMaxTransforms as default,
        xmlSecTransformCtxSetDefaultMaxTransforms as set_default,
    };
    crate::ffi::tests::own_process();
    // SAFETY: contexts created and destroyed here; the default is this
    // process's alone.
    unsafe {
        assert_eq!(default(), 10);
        let first = xmlSecTransformCtxCreate();
        assert_eq!((*first).max_transforms, 10);
        set_default(4);
        assert_eq!(default(), 4);
        let second = xmlSecTransformCtxCreate();
        assert_eq!((*second).max_transforms, 4);
        assert_eq!(
            (*first).max_transforms,
            10,
            "an existing context keeps its own"
        );
        (*first).max_transforms = 7;
        assert_eq!(xmlSecTransformCtxCopyUserPref(second, first), 0);
        assert_eq!((*second).max_transforms, 7);
        xmlSecTransformCtxDestroy(second);
        xmlSecTransformCtxDestroy(first);
    }
}

/// The Relationship transform is an XML Signature transform: a chain that
/// encrypts what it produces is refused as not implemented when it runs,
/// the first point at which the chain knows it encrypts.
#[test]
fn an_encryption_chain_refuses_the_relationship_transform() {
    let xml =
        b"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
        <Relationship Id='rId1' Type='urn:t:a' Target='a.xml'/></Relationships>";
    let selectors =
        b"<Transform xmlns:m='http://schemas.openxmlformats.org/package/2006/digital-signature'>\
        <m:RelationshipReference SourceId='rId1'/></Transform>";
    // SAFETY: the documents, node set, key and context are used while live.
    unsafe {
        let doc = crate::ffi::parser::xmlSecParseMemory(xml.as_ptr(), xml.len(), 0);
        let template =
            crate::ffi::parser::xmlSecParseMemory(selectors.as_ptr(), selectors.len(), 0);
        assert!(!doc.is_null() && !template.is_null());
        let selection =
            crate::ffi::nodeset::xmlSecNodeSetGetChildren(doc, nodes::first_child(doc), 0, 0);
        let ctx = xmlSecTransformCtxCreate();
        assert!(!ctx.is_null(), "the transform context is created");
        let transform = xmlSecTransformCtxCreateAndAppend(ctx, super::relationship::relationship());
        assert!(
            !transform.is_null(),
            "the Relationship transform is appended"
        );
        let read = (*super::relationship::relationship())
            .read_node
            .expect("the klass reads its node");
        assert_eq!(read(transform, nodes::first_child(template), ctx), 0);
        let cipher = xmlSecTransformCtxCreateAndAppend(ctx, super::ciphers::aes128_cbc());
        assert!(!cipher.is_null(), "the cipher is appended");
        (*cipher).operation = super::OPERATION_ENCRYPT;
        let info = crate::ffi::keyinfo::xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let key = crate::ffi::keys::xmlSecKeyCreate();
        let bytes = [0x5a_u8; 16];
        assert_eq!(
            crate::ffi::keysdata::xmlSecKeyDataBinRead(
                crate::ffi::symkeys::aes(),
                key.cast(),
                bytes.as_ptr(),
                bytes.len(),
                info.cast(),
            ),
            0
        );
        assert_eq!(super::xmlSecTransformSetKey(cipher, key.cast()), 0);
        REASONS.lock().expect("one test thread").clear();
        crate::ffi::errors::xmlSecErrorsSetCallback(Some(
            record as crate::ffi::errors::ErrorsCallback,
        ));
        let executed = super::ctx::xmlSecTransformCtxXmlExecute(ctx, selection);
        crate::ffi::errors::xmlSecErrorsClearCallback();
        let reasons = REASONS.lock().expect("one test thread").clone();
        assert_eq!(executed, -1, "{reasons:?}");
        assert!(
            reasons.contains(&crate::ffi::errors::R_NOT_IMPLEMENTED),
            "{reasons:?}"
        );
        crate::ffi::keys::xmlSecKeyDestroy(key);
        crate::ffi::keyinfo::xmlSecKeyInfoCtxDestroy(info);
        xmlSecTransformCtxDestroy(ctx);
        crate::ffi::nodeset::xmlSecNodeSetDestroy(selection);
        xml_sec_libxml2::document::free(template);
        xml_sec_libxml2::document::free(doc);
    }
}

/// The library's policy runs the core's OPC relationship transform: the
/// selected relationships, sorted by Id, with the default `TargetMode` and
/// without comments (ISO/IEC 29500-2 section 13.2.4.24, step 3), where
/// libxmlsec1 writes a comment as an empty `comment` element.
#[test]
fn library_policy_runs_the_relationship_transform() {
    use xml_sec::xmldsig::transforms::{
        RelationshipSelector, Transform, execute_transforms_with_policy,
    };
    use xml_sec::xmldsig::types::{NodeSet, TransformData};

    let policy = crate::ffi::policy::verification().expect("the library policy compiles");
    let document = xml_sec::XmlDocument::parse(
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
         <Relationship Id='rId3' Type='urn:t:c' Target='c.xml'/><!-- note -->\
         <Relationship Id='rId1' Type='urn:t:a' Target='a.xml' TargetMode='External'/>\
         <Relationship Id='rId2' Type='urn:t:b' Target='b.xml'/>\
         </Relationships>",
    )
    .expect("parse");
    let transforms = [
        Transform::Relationship(vec![
            RelationshipSelector::SourceId("rId3".into()),
            RelationshipSelector::SourceId("rId1".into()),
        ]),
        Transform::C14n(xml_sec::c14n::C14nAlgorithm::new(
            xml_sec::c14n::C14nMode::Inclusive1_0,
            false,
        )),
    ];
    let output = document.with_view(|view| {
        let document = view.document();
        execute_transforms_with_policy(
            document.root(),
            TransformData::NodeSet(NodeSet::entire_document_without_comments(document)?),
            &transforms,
            &*policy,
        )
    });
    let output = String::from_utf8(output.expect("relationship transform")).expect("UTF-8");
    assert_eq!(
        output,
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"rId1\" Target=\"a.xml\" TargetMode=\"External\" Type=\"urn:t:a\">\
         </Relationship><Relationship Id=\"rId3\" Target=\"c.xml\" TargetMode=\"Internal\" \
         Type=\"urn:t:c\"></Relationship></Relationships>"
    );
}

/// The library reads a Relationships-namespace `TargetMode` as libxmlsec1
/// does: as `TargetMode`, written unprefixed, an unprefixed one winning.
#[test]
fn library_policy_reads_a_qualified_target_mode_as_libxmlsec1() {
    use xml_sec::xmldsig::transforms::{
        RelationshipSelector, Transform, execute_transforms_with_policy,
    };
    use xml_sec::xmldsig::types::{NodeSet, TransformData};

    let policy = crate::ffi::policy::verification().expect("the library policy compiles");
    let run = |modes: &str| {
        let document = xml_sec::XmlDocument::parse(format!(
            "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships' \
             xmlns:rel='http://schemas.openxmlformats.org/package/2006/relationships'>\
             <Relationship Id='rId1' {modes} Type='urn:t:a' Target='a.xml'/></Relationships>"
        ))
        .expect("parse");
        let transforms = [
            Transform::Relationship(vec![RelationshipSelector::SourceId("rId1".into())]),
            Transform::C14n(xml_sec::c14n::C14nAlgorithm::new(
                xml_sec::c14n::C14nMode::Inclusive1_0,
                false,
            )),
        ];
        let output = document.with_view(|view| {
            let document = view.document();
            execute_transforms_with_policy(
                document.root(),
                TransformData::NodeSet(NodeSet::entire_document_without_comments(document)?),
                &transforms,
                &*policy,
            )
        });
        String::from_utf8(output.expect("relationship transform")).expect("UTF-8")
    };
    let expected = |mode: &str| {
        format!(
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Target=\"a.xml\" TargetMode=\"{mode}\" Type=\"urn:t:a\">\
             </Relationship></Relationships>"
        )
    };
    assert_eq!(run("rel:TargetMode='External'"), expected("External"));
    assert_eq!(
        run("TargetMode='Internal' rel:TargetMode='External'"),
        expected("Internal")
    );
}

#[test]
fn key_derivation_and_agreement_transforms_hold_secrets_in_both_buffers() {
    // libxmlsec1 creates a key derivation or agreement transform with both
    // buffers marked as holding secrets (the shared secret in, the derived
    // key out); a transform of any other usage keeps them unmarked.
    static DERIVATION: XmlSecTransformKlass = super::builtin::klass(
        size_of::<super::XmlSecTransform>(),
        c"derivation".as_ptr().cast(),
        std::ptr::null(),
        USAGE_KEY_DERIVATION_METHOD,
    );
    static AGREEMENT: XmlSecTransformKlass = super::builtin::klass(
        size_of::<super::XmlSecTransform>(),
        c"agreement".as_ptr().cast(),
        std::ptr::null(),
        USAGE_AGREEMENT_METHOD,
    );
    for (klass, secure) in [
        (&raw const DERIVATION, 1),
        (&raw const AGREEMENT, 1),
        (base64(), 0),
    ] {
        // SAFETY: a transform of a static klass, created and destroyed here.
        unsafe {
            let transform = xmlSecTransformCreate(klass);
            assert!(!transform.is_null(), "{}", name(klass));
            assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).in_buf), secure);
            assert_eq!(xmlSecBufferIsSecure(&raw mut (*transform).out_buf), secure);
            xmlSecTransformDestroy(transform);
        }
    }
}
