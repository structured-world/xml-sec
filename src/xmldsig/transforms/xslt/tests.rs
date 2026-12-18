#![expect(
    clippy::expect_used,
    reason = "the stylesheets and inputs these tests transform are valid; an unexpected outcome is the test's failure"
)]

use super::super::{
    StylesheetBinding, Transform, TransformData, TransformError, TransformExecutionBudget,
    TransformOptions, execute_transforms_with_options_and_budget,
};
use super::XsltStylesheet;
use crate::policy::{PolicyViolation, ResourcePolicy, XsltStylesheetSemantics, resource_name};
use crate::xml::dom::Document;
use std::fmt::Write as _;

const XSL: &str = "http://www.w3.org/1999/XSL/Transform";

type Native = crate::xml::dom::storage::Native;

/// Octet input in storage the transform does not hold.
const fn octets(bytes: &[u8]) -> super::Input<'_, '_, Native> {
    super::Input::Octets {
        bytes,
        storage: 0,
        base_uri: None,
    }
}

/// A resumed allowance keeps each work kind's own count: work an earlier
/// part did of one kind leaves another kind's allowance whole, so a chain
/// split into parts fits the policy exactly when it fits in one.
#[test]
fn a_resumed_allowance_keeps_each_kind_apart() {
    let resources = ResourcePolicy {
        max_xslt_work: 10,
        ..ResourcePolicy::default()
    };
    let earlier = super::Allowance::new(&resources);
    let mut spent = super::super::XsltUsage::default();
    // XPath evaluations, the first counter, spent 8 of 10.
    spent.work[0] = 8;
    earlier.resume(&spent).expect("within the limit");
    let budget = earlier.execution_budget(0, 0);
    assert_eq!(budget.xpath_evaluations, 2);
    assert_eq!(budget.xpath_operations, 10);
    assert_eq!(earlier.spent(), spent);
    spent.work[0] = 11;
    assert!(matches!(
        earlier.resume(&spent),
        Err(TransformError::Policy(PolicyViolation::ResourceLimit {
            resource: resource_name::XSLT_WORK,
            maximum: 10,
            actual: 11,
        }))
    ));
}

/// Work done outside any query: an owned transform is serialized once, when it is built.
fn unmetered() -> impl FnMut(usize) -> Result<(), TransformError> {
    |_| Ok(())
}

// Growing the list of copied bases moves its slots, so the old list lives
// beside the new one: a limit that holds the final copies but not that moment
// refuses them, and one slot more admits them.
#[test]
fn copied_bases_hold_the_list_growth_within_the_limit() {
    let document =
        Document::parse(r#"<a xml:base="x/"><b xml:base="y/"><t/></b></a>"#).expect("a document");
    let transform = document
        .root()
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "t")
        .expect("the transform element");
    let slot = std::mem::size_of::<String>();
    // Both two-byte copies and their two slots, then the one-slot list the
    // second copy grows from.
    let held = 2 * (2 + slot);
    assert!(matches!(
        super::inherited_bases(transform, held, &mut unmetered()),
        Err(super::Unavailable::Exceeds(_))
    ));
    let bases =
        super::inherited_bases(transform, held + slot, &mut unmetered()).expect("the growth fits");
    assert_eq!(bases, ["x/", "y/"]);
}

/// Concatenate `count` generated markup fragments.
fn concat(
    count: usize,
    mut fragment: impl FnMut(&mut String, usize) -> std::fmt::Result,
) -> String {
    let mut markup = String::new();
    for index in 0..count {
        fragment(&mut markup, index).expect("writing to a String cannot fail");
    }
    markup
}

#[test]
fn detached_input_retains_its_entity_declaration_base() {
    // XSLT 1.0 sections 3.3 and 12.4 resolve an NDATA system identifier
    // against the resource containing its declaration, not the Signature.
    let signature = Document::parse("<Signature/>").expect("signature document");
    let uri = "https://example.org/resources/input.xml";
    let resources = std::collections::BTreeMap::from([(
        uri.to_owned(),
        br#"<!DOCTYPE root [<!NOTATION image SYSTEM "image"><!ENTITY logo SYSTEM "images/logo.png" NDATA image>]><root/>"#.to_vec(),
    )]);
    let resolver = crate::xmldsig::uri::UriReferenceResolver::new(&signature)
        .with_external_resources(&resources);
    let sheet = stylesheet(
        r#"<xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="unparsed-entity-uri('logo')"/></xsl:template>"#,
    );
    let initial = resolver.dereference(uri).expect("caller-supplied resource");
    let output = execute_transforms_with_options_and_budget(
        signature.root_element(),
        initial,
        &[Transform::Xslt(sheet)],
        TransformOptions::default().allow_internal_dtd(true),
        &TransformExecutionBudget::default(),
    )
    .expect("detached XML XSLT");
    assert_eq!(output, b"https://example.org/resources/images/logo.png");
}

#[test]
fn namespace_prefix_growth_admits_both_blocks() {
    // Prefix metadata must remain inside the same workspace during realloc,
    // with no change to capacity or contents after a refused replacement.
    use crate::c14n::scratch::{List, Scratch};
    use structured_asn1::memory::{Memory, MemoryAccount};
    fn check(mut values: impl List<Option<&'static str>>) {
        let unit = std::mem::size_of::<Option<&str>>();
        for _ in 0..4 {
            super::push_declared_prefix(&mut values, Some("p"), 12 * unit)
                .expect("initial prefix block fits");
        }
        assert_eq!(values.capacity(), 4);
        assert!(matches!(
            super::push_declared_prefix(&mut values, Some("q"), 12 * unit - 1),
            Err(super::Unavailable::Exceeds(actual)) if actual == 12 * unit
        ));
        assert_eq!(values.capacity(), 4);
        assert_eq!(&*values, &[Some("p"); 4]);
        super::push_declared_prefix(&mut values, Some("q"), 12 * unit)
            .expect("exact old-plus-new prefix peak fits");
        assert_eq!(values.capacity(), 8);
        assert_eq!(values[4], Some("q"));
    }
    check(Vec::new());
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(4096, 1 << 20)));
    check(crate::c14n::scratch::Accounted(&memory).values());
    assert_eq!(memory.used(), 0);
}

#[test]
fn stylesheet_tag_staging_obeys_its_workspace_before_serialization() {
    // A generous query account must not hide start-tag or namespace-list
    // staging that already exceeds the much smaller XSLT workspace.
    use structured_asn1::memory::{Memory, MemoryAccount};
    for namespaces in [false, true] {
        let attributes = (0..128)
            .map(|i| {
                if namespaces {
                    format!(" xmlns:n{i}='urn:n{i}'")
                } else {
                    format!(" m:a{i}='value'")
                }
            })
            .collect::<String>();
        let xml = format!(
            r#"<Transform xmlns:xsl="{XSL}" xmlns:m="urn:metadata"><xsl:stylesheet version="1.0"{attributes}><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform>"#
        );
        let document = Document::parse(&xml).expect("valid stylesheet attributes");
        let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 28)));
        let scratch = crate::c14n::scratch::Accounted(&memory);
        let limit = 512;
        let mut peak = 0;
        let result = super::XsltParameter::Transform(document.root_element()).document_in(
            crate::policy::XsltStylesheetSemantics::Specification,
            limit,
            &scratch,
            &mut |_| {
                peak = peak.max(memory.used());
                Ok(())
            },
        );
        assert!(matches!(result, Err(super::Unavailable::Exceeds(_))));
        assert!(
            peak <= limit,
            "namespaces={namespaces}: staging held {peak} bytes before refusing {limit}"
        );
        assert_eq!(memory.used(), 0, "refusal releases serialization storage");
    }
}

#[test]
fn owned_binary_inputs_share_the_xslt_workspace() {
    // Every producer leaves its allocation live during the next transform.
    // A borrowed input's minimum workspace cannot also admit that allocation.
    let xml = format!("<root>{}</root>", "x".repeat(64 * 1024));
    let encoded = crate::base64::encode(xml.as_bytes());
    let document = Document::parse(&xml).expect("source XML");
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let producer = XsltStylesheet::new(format!(
        r#"<xsl:stylesheet xmlns:xsl="{XSL}" xmlns:s="http://exslt.org/strings" exclude-result-prefixes="s" version="1.0"><xsl:output omit-xml-declaration="yes"/><xsl:template match="/"><root><xsl:value-of select="s:padding(65536, 'x')"/></root></xsl:template></xsl:stylesheet>"#
    )).expect("buffer-producing stylesheet");
    let budget = |bytes| {
        TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: bytes,
            ..Default::default()
        })
    };
    let expected = run(&budget(1 << 24), &sheet, xml.as_bytes()).expect("borrowed input runs");
    let (mut refused, mut admitted) = (0, 1 << 24);
    while admitted - refused > 1 {
        let middle = refused + (admitted - refused) / 2;
        if run(&budget(middle), &sheet, xml.as_bytes()).is_ok() {
            admitted = middle;
        } else {
            refused = middle;
        }
    }
    // Leave room for producer serialization differences, but not a 64 KiB input.
    let workspace = admitted + 8192;
    let mut accepted = Vec::new();
    for case in ["owned", "base64", "c14n", "xslt"] {
        for maximum in [workspace, 1 << 24] {
            let mut transforms = Vec::new();
            let input = match case {
                "owned" => TransformData::Binary(xml.as_bytes().to_vec()),
                "base64" => {
                    transforms.push(Transform::Base64Decode);
                    TransformData::BorrowedBinary(encoded.as_bytes())
                }
                "c14n" => {
                    transforms.push(Transform::C14n(
                        crate::c14n::C14nAlgorithm::from_uri(
                            super::super::DEFAULT_IMPLICIT_C14N_URI,
                        )
                        .expect("constant C14N URI"),
                    ));
                    TransformData::NodeSet(
                        crate::xmldsig::types::NodeSet::entire_document_with_comments(&document)
                            .expect("source projection"),
                    )
                }
                "xslt" => {
                    transforms.push(Transform::Xslt(producer.clone()));
                    TransformData::BorrowedBinary(b"<doc/>")
                }
                _ => unreachable!("fixed cases"),
            };
            transforms.push(Transform::Xslt(sheet.clone()));
            let result = execute_transforms_with_options_and_budget(
                document.root_element(),
                input,
                &transforms,
                TransformOptions::default(),
                &budget(maximum),
            );
            if maximum == workspace {
                match result {
                    Ok(_) => accepted.push(case),
                    Err(TransformError::Policy(PolicyViolation::ResourceLimit {
                        resource: resource_name::XSLT_WORKSPACE_BYTES,
                        ..
                    })) => {}
                    Err(error) => panic!("{case}: unexpected refusal: {error:?}"),
                }
            } else {
                assert_eq!(
                    result.expect("chain fits generous workspace"),
                    expected,
                    "{case}"
                );
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "owned input was not held in workspace: {accepted:?}"
    );
}

#[test]
fn parsed_source_round_trips_inherited_namespaces() {
    // Public source markup must stand alone, including prefixes that the
    // original stylesheet inherited from its enclosing signature.
    let xml = format!(
        r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#" xmlns:xsl="{XSL}" xmlns:r="urn:result"><Transform Algorithm="{}"><xsl:stylesheet version="1.0"><xsl:output omit-xml-declaration="yes"/><xsl:template match="/"><r:out/></xsl:template></xsl:stylesheet></Transform></Transforms>"#,
        super::super::XSLT_TRANSFORM_URI
    );
    let document = Document::parse(&xml).expect("valid enclosing namespaces");
    let Some(Transform::Xslt(parsed)) = super::super::parse_transforms(document.root_element())
        .expect("parse inherited stylesheet")
        .pop()
    else {
        panic!("expected XSLT stylesheet");
    };
    let recreated =
        XsltStylesheet::new(parsed.source()).expect("public source is self-contained markup");
    let budget = TransformExecutionBudget::default();
    assert_eq!(
        run(&budget, &recreated, b"<doc/>").expect("recreated stylesheet executes"),
        run(&TransformExecutionBudget::default(), &parsed, b"<doc/>")
            .expect("original stylesheet executes")
    );
}

/// An XSLT `<Transform>` under `depth` ancestors that each declare a relative
/// `xml:base`, below one absolute one.
fn transform_under_bases(depth: usize) -> String {
    let mut xml = String::from(r#"<r xml:base="https://example.org/">"#);
    for _ in 0..depth {
        xml.push_str(r#"<a xml:base="d/">"#);
    }
    write!(
        xml,
        r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"><Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></Transforms>"#,
        super::super::XSLT_TRANSFORM_URI
    )
    .expect("writing to a string");
    for _ in 0..depth {
        xml.push_str("</a>");
    }
    xml.push_str("</r>");
    xml
}

fn parsed_under(xml: &str) -> Result<XsltStylesheet, TransformError> {
    let document = Document::parse(xml).expect("valid markup");
    let transforms = document
        .descendants()
        .find(|node| node.tag_name().name() == "Transforms")
        .expect("a Transforms element");
    let Some(Transform::Xslt(parsed)) = super::super::parse_transforms(transforms)?.pop() else {
        panic!("expected XSLT stylesheet");
    };
    Ok(parsed)
}

#[test]
fn an_inherited_base_is_resolved_under_the_operations_limits_when_it_is_used() {
    // Reading the stylesheet does not resolve its inherited XML Base: a chain
    // past the implementation's component ceiling still parses, since the
    // libxmlsec1 semantics never use it. Executing under the specification
    // semantics resolves it within the operation's own XML Base limits.
    parsed_under(&transform_under_bases(
        crate::hard_limits::XML_BASE_COMPONENT_CEILING + 1,
    ))
    .expect("reading the stylesheet resolves no base");

    let parsed = parsed_under(&transform_under_bases(2)).expect("a short chain parses");
    run(&TransformExecutionBudget::default(), &parsed, b"<doc/>")
        .expect("the default limits admit the chain");
    let resources = ResourcePolicy {
        max_xml_base_components: 2,
        ..ResourcePolicy::default()
    };
    let error = run(
        &TransformExecutionBudget::from_resources(&resources),
        &parsed,
        b"<doc/>",
    )
    .expect_err("three inherited bases are past the operation's limit");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_BASE_COMPONENTS,
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn a_stylesheets_own_bases_count_after_those_its_transform_inherits() {
    // The stylesheet's xml:base continues the chain its Transform inherits:
    // one inherited value and one on the stylesheet are two components, past a
    // one-component limit, however the chain is split between them.
    let xml = |own: &str| {
        format!(
            r#"<r xml:base="https://example.org/a/"><Transforms xmlns="{}"><Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"{own}><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></Transforms></r>"#,
            super::super::XMLDSIG_NS,
            super::super::XSLT_TRANSFORM_URI
        )
    };
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xml_base_components: 1,
        ..ResourcePolicy::default()
    });
    let inherited = parsed_under(&xml("")).expect("the stylesheet parses");
    run(&budget, &inherited, b"<doc/>").expect("one component is within the limit");
    let continued = parsed_under(&xml(r#" xml:base="b/""#)).expect("the stylesheet parses");
    let error = run(&budget, &continued, b"<doc/>")
        .expect_err("the stylesheet's xml:base is the second component");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_BASE_COMPONENTS,
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn copying_the_inherited_bases_is_paid_as_serialization_work() {
    // Reading a stylesheet copies the xml:base values its Transform
    // inherits; the copy is work of the serialization like the markup it
    // writes, so the least XSLT work that reads it grows with the copy.
    let parse_within =
        |base: &str, work: usize| parse_under(XsltStylesheetSemantics::Specification, base, work);
    let least = |base: &str| least_work(&parse_within, base);
    let length = 4096;
    let grown = least(&"p".repeat(length)) - least("");
    assert!(grown >= length, "the copied base grew the work by {grown}");
}

#[test]
fn libxmlsec1_semantics_copy_no_inherited_base() {
    // libxmlsec1 compiles the content alone, without an inherited base, so
    // reading a stylesheet for it copies none and pays nothing for one: an
    // ancestor's long xml:base cannot make a self-contained stylesheet fail.
    let parse_within =
        |base: &str, work: usize| parse_under(XsltStylesheetSemantics::Libxmlsec1, base, work);
    let least = |base: &str| least_work(&parse_within, base);
    assert_eq!(least(&"p".repeat(4096)), least(""));
}

#[test]
fn verification_reads_stylesheets_under_the_policys_semantics() {
    // A verification policy compiling stylesheets as libxmlsec1 does reads a
    // reference's stylesheet as signing under it did: without the ancestor's
    // long xml:base, so XSLT work that fits the stylesheet alone admits it.
    let base = "p".repeat(4096);
    let work = least_work(
        &|base: &str, work: usize| parse_under(XsltStylesheetSemantics::Libxmlsec1, base, work),
        "",
    ) + 1024;
    let xml = format!(
        r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xml:base="https://example.org/{base}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
        super::super::XSLT_TRANSFORM_URI
    );
    let document = Document::parse(&xml).expect("valid markup");
    let mut policy = crate::policy::VerificationPolicy::default();
    policy.resources.max_xslt_work = work;
    policy.transforms.xslt_stylesheet_semantics = XsltStylesheetSemantics::Libxmlsec1;
    crate::xmldsig::parse::parse_signed_info_with_policy(document.root_element(), &policy)
        .expect("the stylesheet alone fits the work");
}

#[test]
fn a_stylesheet_read_without_its_base_does_not_run_under_the_specification() {
    // Read under the libxmlsec1 semantics, the stylesheet keeps no inherited
    // xml:base; run under the specification's, it would resolve its include
    // against no base at all. It is refused instead; without an inherited
    // base, the same reading runs under either semantics.
    let signed_info = |base: &str| {
        format!(
            r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"{base}><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><r/></xsl:template></xsl:stylesheet></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
            super::super::XSLT_TRANSFORM_URI
        )
    };
    let run = |base: &str| {
        let xml = signed_info(base);
        let document = Document::parse(&xml).expect("valid markup");
        let mut reading = crate::policy::VerificationPolicy::default();
        reading.transforms.xslt_stylesheet_semantics = XsltStylesheetSemantics::Libxmlsec1;
        let parsed =
            crate::xmldsig::parse::parse_signed_info_with_policy(document.root_element(), &reading)
                .expect("the SignedInfo parses");
        let mut running = crate::policy::VerificationPolicy::default();
        running.transforms.xslt_stylesheet_semantics = XsltStylesheetSemantics::Specification;
        super::super::execute_transforms_resuming(
            document.root_element(),
            crate::xmldsig::types::TransformData::BorrowedBinary(b"<doc/>"),
            &parsed.references[0].transforms,
            &running,
            &mut super::super::ChainUsage::default(),
            None,
        )
    };
    let refused = run(r#" xml:base="https://example.org/styles/""#)
        .expect_err("the stylesheet's base was not kept");
    assert!(
        matches!(refused, TransformError::UnsupportedTransform(_)),
        "{refused:?}"
    );
    run("").expect("a stylesheet without an inherited base runs");
}

/// Whether the stylesheet of a Transform under an ancestor `xml:base` ending
/// in `base` is read under `semantics` within `work` XSLT work.
fn parse_under(semantics: XsltStylesheetSemantics, base: &str, work: usize) -> bool {
    let xml = format!(
        r#"<r xml:base="https://example.org/{base}"><Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"/></Transform></r>"#,
        super::super::XSLT_TRANSFORM_URI
    );
    let document = Document::parse(&xml).expect("valid markup");
    let transform = document
        .root_element()
        .first_child()
        .expect("the Transform element");
    let allowance = super::Allowance::new(&ResourcePolicy {
        max_xslt_work: work,
        ..ResourcePolicy::default()
    });
    XsltStylesheet::from_parsed(transform, &allowance, semantics).is_ok()
}

/// The least work `parse_within` reads the stylesheet under `base` with.
fn least_work(parse_within: &impl Fn(&str, usize) -> bool, base: &str) -> usize {
    let (mut low, mut high) = (0usize, 1usize << 20);
    assert!(parse_within(base, high), "ample work reads the stylesheet");
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if parse_within(base, middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

#[test]
fn the_resolved_base_is_held_in_the_workspace() {
    // The base a stylesheet compiles under is a copy the transform holds from
    // its start, beside what the parameter carries: a workspace one byte short
    // of both refuses the transform before anything else is held, and reports
    // both.
    let base = format!("https://example.org/{}", "p".repeat(4096));
    let xml = format!(
        r#"<r xml:base="{base}"><Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"><Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></Transforms></r>"#,
        super::super::XSLT_TRANSFORM_URI
    );
    let parsed = parsed_under(&xml).expect("the stylesheet parses");
    let carried = super::XsltParameter::Stylesheet(&parsed).carried_bytes();
    let resources = ResourcePolicy {
        max_xslt_workspace_bytes: carried + base.len() - 1,
        ..ResourcePolicy::default()
    };
    let error = run(
        &TransformExecutionBudget::from_resources(&resources),
        &parsed,
        b"<doc/>",
    )
    .expect_err("the base does not fit beside what the stylesheet carries");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                actual,
                ..
            // The copy holds the base, with at most its growth's spare room.
            }) if actual >= carried + base.len() && actual < carried + 2 * base.len()
        ),
        "{error:?} (carried {carried}, base {})",
        base.len()
    );
}

#[test]
fn a_query_account_holds_the_resolved_base_once() {
    // The kept base is reserved from the query before the engine's lease, so
    // the lease is granted without it. Where the query's memory, not the
    // workspace limit, bounds the transform, the base must cost the query what
    // it costs the workspace, not that again on top.
    let parsed_with = |length: usize| {
        let base = format!("https://example.org/{}", "p".repeat(length));
        parsed_under(&format!(
            r#"<r xml:base="{base}"><Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"><Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></Transforms></r>"#,
            super::super::XSLT_TRANSFORM_URI
        ))
        .expect("the stylesheet parses")
    };
    let least = |fits: &dyn Fn(usize) -> bool| {
        let (mut refused, mut admitted) = (0usize, 1usize << 24);
        assert!(fits(admitted), "ample room runs the transform");
        while admitted - refused > 1 {
            let middle = refused + (admitted - refused) / 2;
            if fits(middle) {
                admitted = middle;
            } else {
                refused = middle;
            }
        }
        admitted
    };
    let workspace = |parsed: &XsltStylesheet| {
        least(&|bytes| {
            let resources = ResourcePolicy {
                max_xslt_workspace_bytes: bytes,
                ..ResourcePolicy::default()
            };
            run(
                &TransformExecutionBudget::from_resources(&resources),
                parsed,
                b"<doc/>",
            )
            .is_ok()
        })
    };
    let memory = |parsed: &XsltStylesheet| {
        least(&|bytes| query_run(parsed, b"<doc/>", 1 << 26, bytes).outcome.is_ok())
    };
    let length = 64 * 1024;
    let (short, long) = (parsed_with(1), parsed_with(length));
    let workspace_growth = workspace(&long) - workspace(&short);
    let memory_growth = memory(&long) - memory(&short);
    // The resolved base stays held once it is resolved: a transform that
    // resolves it and runs on is still charged for it, in both counts.
    assert!(
        workspace_growth >= length && memory_growth >= length,
        "a {length}-byte base raised the workspace by {workspace_growth} and the query by {memory_growth}"
    );
    assert!(
        memory_growth < workspace_growth + length / 2,
        "a {length}-byte base raised the workspace by {workspace_growth} and the query by {memory_growth}"
    );
}

#[test]
fn implicit_c14n_input_holds_no_octets_in_the_xslt_workspace() {
    use structured_asn1::memory::{Memory, MemoryAccount};
    // The engine receives a node-set's canonical structure, not its octets, so
    // the node-set runs in exactly the workspace its borrowed canonical octets
    // need: no conversion buffer takes engine space, and the source tree is
    // charged the same either way.
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let xml = format!("<root>{}</root>", "x".repeat(64 * 1024));
    let budget = |bytes| {
        TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: bytes,
            ..Default::default()
        })
    };
    let (mut refused, mut admitted) = (0, 1 << 22);
    run(&budget(admitted), &sheet, xml.as_bytes()).expect("octets fit upper bound");
    while admitted - refused > 1 {
        let middle = refused + (admitted - refused) / 2;
        if run(&budget(middle), &sheet, xml.as_bytes()).is_ok() {
            admitted = middle;
        } else {
            refused = middle;
        }
    }
    let document = Document::parse(&xml).expect("source document parses");
    let node_set = |workspace| {
        execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(
                crate::xmldsig::types::NodeSet::entire_document_with_comments(&document)
                    .expect("source projection"),
            ),
            &[Transform::Xslt(sheet.clone())],
            TransformOptions::default(),
            &budget(workspace),
        )
    };
    node_set(admitted).expect("the node-set fits the least octet workspace");
    let result = node_set(refused);
    assert!(
        matches!(
            result,
            Err(TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                ..
            }))
        ),
        "the node-set must not fit where its octets do not: {result:?}"
    );

    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 28)));
    let scratch = crate::c14n::scratch::Accounted(&memory);
    let nodes = crate::xmldsig::types::NodeSet::entire_document_with_comments(&document)
        .expect("accounted conversion projection");
    for workspace in [refused, admitted] {
        let budget = budget(workspace);
        let result = super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            super::Input::Nodes {
                document: &document,
                visibility: &nodes.projection,
                base_uri: None,
            },
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &scratch,
        );
        assert_eq!(
            result.as_ref().err().map(ToString::to_string),
            (workspace == refused).then(|| {
                TransformError::from(PolicyViolation::ResourceLimit {
                    resource: resource_name::XSLT_WORKSPACE_BYTES,
                    maximum: refused,
                    actual: admitted,
                })
                .to_string()
            })
        );
        drop(result);
        assert_eq!(memory.used(), 0, "the query releases all its allocations");
    }
}

#[test]
fn a_node_set_converts_in_a_query_account_below_the_workspace() {
    use structured_asn1::memory::{Memory, MemoryAccount};
    // A query whose memory is below the XSLT workspace gives the engine's lease
    // all of it. The node-set's conversion still needs query storage for its
    // own canonicalization, so it must take that before the lease does, as
    // octet input decodes before it.
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let xml = r#"<root a="1"/>"#;
    let memory = 1 << 20;
    assert!(memory < ResourcePolicy::default().max_xslt_workspace_bytes);
    query_run(&sheet, xml.as_bytes(), 1 << 24, memory)
        .outcome
        .expect("the octets run in this account");
    let document = Document::parse(xml).expect("source document parses");
    let nodes = crate::xmldsig::types::NodeSet::entire_document_with_comments(&document)
        .expect("source projection");
    let account = Memory::new(std::sync::Arc::new(MemoryAccount::new(memory, 1 << 26)));
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
    let result = super::execute::<_, Native, Native>(
        super::XsltParameter::Stylesheet(&sheet),
        super::Input::Nodes {
            document: &document,
            visibility: &nodes.projection,
            base_uri: None,
        },
        crate::policy::XsltStylesheetSemantics::Specification,
        false,
        StylesheetBinding::default(),
        &budget,
        budget.xml_parse_work(),
        &crate::c14n::scratch::Accounted(&account),
    );
    let expected = run(&budget, &sheet, xml.as_bytes()).expect("native octet run");
    match result.expect("the node-set runs in the same account") {
        super::ExecutionData::Accounted(bytes) => assert_eq!(&*bytes, &expected),
        _ => panic!("accounted output expected"),
    }
}

#[test]
fn conversion_buffer_admits_old_and_new_capacity_before_growth() {
    // Both storage strategies must refuse before replacing a live block, not
    // after a serializer has already exceeded the XSLT workspace.
    use crate::c14n::scratch::{Bytes, Scratch};
    use structured_asn1::memory::{Memory, MemoryAccount};
    fn check<B: Bytes>(bytes: B) {
        let mut buffer = super::QueryMarkup { bytes, limit: 96 };
        buffer.append(&[b'x'; 32]).expect("initial allocation");
        assert_eq!(buffer.bytes.capacity(), 32);
        buffer.limit = 95;
        assert!(matches!(
            buffer.append(b"y"),
            Err(super::Unavailable::Exceeds(96))
        ));
        assert_eq!(buffer.bytes.capacity(), 32, "refusal precedes growth");
        assert_eq!(buffer.bytes.len(), 32, "refusal preserves content");
        buffer.limit = 96;
        buffer.append(b"y").expect("exact old-plus-new peak fits");
        assert_eq!(buffer.bytes.capacity(), 64);
        assert_eq!(&*buffer.bytes, &[&[b'x'; 32][..], b"y"].concat());
    }
    check(Vec::new());
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1024, 4096)));
    check(crate::c14n::scratch::Accounted(&memory).bytes());
    assert_eq!(memory.used(), 0);
}

#[test]
fn replay_output_copy_obeys_xslt_workspace_peak() {
    // Escaping expands a compact result tree into a large serialized buffer.
    // Replay must admit that buffer and its accounted copy together, even when
    // the general query account has ample room after the engine trees drop.
    use structured_asn1::memory::{Memory, MemoryAccount};
    let sheet = XsltStylesheet::new(format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="{XSL}" xmlns:s="http://exslt.org/strings" exclude-result-prefixes="s"><xsl:output omit-xml-declaration="yes"/><xsl:template match="/"><out><xsl:value-of select="s:padding(90000, '&amp;')"/></out></xsl:template></xsl:stylesheet>"#
    ))
    .expect("valid amplification stylesheet");
    let native =
        run(&TransformExecutionBudget::default(), &sheet, b"<doc/>").expect("native execution");
    let peak = native.capacity() + native.len();
    let expected = native.clone();
    drop(native);
    for limit in [peak - 1, peak] {
        let resources = ResourcePolicy {
            max_xslt_workspace_bytes: limit,
            ..Default::default()
        };
        run(
            &TransformExecutionBudget::from_resources(&resources),
            &sheet,
            b"<doc/>",
        )
        .expect("the engine itself fits below the copy peak");
        let budget = TransformExecutionBudget::from_resources(&resources);
        let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 28)));
        let result = super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Accounted(&memory),
        );
        if limit < peak {
            assert!(
                result.is_err(),
                "replay admitted both copies above the XSLT workspace"
            );
            assert!(
                matches!(
                    result,
                    Err(TransformError::Policy(PolicyViolation::ResourceLimit {
                        resource: resource_name::XSLT_WORKSPACE_BYTES, maximum, actual,
                    })) if maximum == limit && actual == peak
                ),
                "replay must refuse the simultaneous output copies"
            );
        } else {
            match result.expect("exact copy peak fits") {
                super::ExecutionData::Accounted(bytes) => assert_eq!(&*bytes, &expected),
                _ => panic!("expected accounted replay output"),
            }
        }
        assert_eq!(memory.used(), 0, "all temporary output charges released");
    }
}

#[test]
fn replay_accepts_referenced_whitespace_beside_stylesheet() {
    // The in-place query path must apply the same root-node model as native
    // stylesheet capture, without emitting a character reference outside root.
    let xml = format!(
        r#"<Transform>&#13;<xsl:stylesheet xmlns:xsl="{XSL}" version="1.0"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>&#13;</Transform>"#
    );
    let document = Document::parse(&xml).expect("accepted Transform whitespace");
    query_run_with(
        super::XsltParameter::Transform(document.root_element()),
        b"<doc/>",
        1 << 24,
        1 << 28,
    )
    .outcome
    .expect("replay ignores root-level whitespace");
}

#[test]
fn transcoded_input_refuses_growth_before_consuming_the_document() {
    // Native decoding must not materialize a document-sized allocation before
    // discovering that only a much smaller XSLT workspace is permitted.
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let text = format!("<doc>{}</doc>", "x".repeat(1 << 20));
    let mut input = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        input.extend_from_slice(&unit.to_le_bytes());
    }
    let limit = 1 << 16;
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xslt_workspace_bytes: limit,
        ..Default::default()
    });
    let error = run(&budget, &sheet, &input).expect_err("decode exceeds workspace");
    assert!(
        matches!(error, TransformError::Policy(PolicyViolation::ResourceLimit {
        resource: resource_name::XSLT_WORKSPACE_BYTES, maximum, actual
    }) if maximum == limit && actual <= 2 * limit),
        "{error:?}"
    );
}

#[test]
fn resolving_an_inherited_base_stays_within_the_workspace() {
    // Resolving the base a `<Transform>` inherits copies the outer xml:base
    // before the inner one replaces its path: a long intermediate for a short
    // result. A workspace below that copy refuses the transform as its
    // workspace limit, rather than admitting what the copy already exceeded.
    let xml = |outer: &str| {
        format!(
            r#"<r xml:base="https://example.org/{outer}/"><Transform xml:base="/x/"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></r>"#
        )
    };
    let run = |xml: &str, workspace: usize| {
        let document = Document::parse(xml).expect("fixed XML parses");
        let transform = document
            .root_element()
            .first_child()
            .expect("the Transform element");
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: workspace,
            ..ResourcePolicy::default()
        });
        super::execute::<_, Native, Native>(
            super::XsltParameter::Transform(transform),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Native,
        )
        .map(drop)
    };
    // The least workspace the transform needs when the outer base is short:
    // the same stylesheet, input and resolved base.
    let short = xml("p");
    let (mut low, mut high) = (0usize, 1usize << 22);
    run(&short, high).expect("an ample workspace runs the transform");
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if run(&short, middle).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    // An outer base longer than that whole workspace: the copy cannot fit even
    // before anything else is held, while the resolved base stays short.
    let limit = high + 512;
    let error = run(&xml(&"p".repeat(limit)), limit).expect_err("the copy exceeds the workspace");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                maximum,
                ..
            }) if maximum == limit
        ),
        "{error:?}"
    );
}

#[test]
fn resolving_an_inherited_base_shares_the_workspace_with_the_input() {
    // Owned input octets stay live while the inherited base is resolved: a
    // copy that fits the workspace alone but not beside them refuses the
    // transform, though what it resolves to fits beside them.
    let xml = |outer: &str| {
        format!(
            r#"<r xml:base="https://example.org/{outer}/"><Transform xml:base="/x/"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform></r>"#
        )
    };
    let held = 64 * 1024;
    let run = |xml: &str, workspace: usize| {
        let document = Document::parse(xml).expect("fixed XML parses");
        let transform = document
            .root_element()
            .first_child()
            .expect("the Transform element");
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: workspace,
            ..ResourcePolicy::default()
        });
        super::execute::<_, Native, Native>(
            super::XsltParameter::Transform(transform),
            super::Input::Octets {
                bytes: b"<doc/>",
                storage: held,
                base_uri: None,
            },
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Native,
        )
        .map(drop)
    };
    // The least workspace the transform needs beside the input when the outer
    // base is short.
    let short = xml("p");
    let (mut low, mut high) = (0usize, 1usize << 22);
    run(&short, high).expect("an ample workspace runs the transform");
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if run(&short, middle).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    let limit = high + 512;
    // A copy longer than what the input leaves of the workspace, though far
    // shorter than the workspace itself.
    let outer = "p".repeat(limit - held + 1024);
    let error = run(&xml(&outer), limit).expect_err("the copy does not fit beside the input");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                maximum,
                ..
            }) if maximum == limit
        ),
        "{error:?}"
    );
}

#[test]
fn in_place_stylesheet_preserves_document_siblings() {
    // XSLT 1.0 section 12.1: document('') observes the stylesheet document,
    // including accepted top-level processing instructions and comments.
    let xml = format!(
        r#"<Transform><?before alpha?><!--one--><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="concat(count(document('')/processing-instruction()), ':', count(document('')/comment()))"/></xsl:template></xsl:stylesheet><!--two--><?after beta?></Transform>"#
    );
    let document = Document::parse(&xml).expect("stylesheet siblings are well-formed XML");
    for semantics in [
        crate::policy::XsltStylesheetSemantics::Specification,
        crate::policy::XsltStylesheetSemantics::Libxmlsec1,
    ] {
        let budget = TransformExecutionBudget::default();
        let result = super::execute::<_, Native, Native>(
            super::XsltParameter::Transform(document.root_element()),
            octets(b"<doc/>"),
            semantics,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Native,
        )
        .expect("both semantics execute the complete stylesheet document");
        let super::ExecutionData::NativeBinary(bytes) = result else {
            panic!("expected bytes")
        };
        assert_eq!(bytes, b"2:2", "{semantics:?}");
    }
}

#[test]
fn entity_child_does_not_hide_repeated_namespace_declarations() {
    // XML 1.0 section 4.4.2 includes entity replacement children without
    // moving the containing start tag into that entity's source range.
    for backend in [
        #[cfg(feature = "xml-backend-roxmltree")]
        crate::XmlBackend::Roxmltree,
        #[cfg(feature = "xml-backend-xmloxide")]
        crate::XmlBackend::Xmloxide,
    ] {
        for child in ["<!--comment-->", "&comment;"] {
            let xml = format!(
                r#"<!DOCTYPE Transform [<!ENTITY comment "<!--comment-->">]><Transform xmlns:xsl="{XSL}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}" xmlns:m="urn:meta" m:note="a > b">{child}<xsl:template match="/"><out/></xsl:template></xsl:stylesheet></Transform>"#
            );
            let document = Document::parse_with_options_and_backend(
                &xml,
                crate::xml::dom::ParsingOptions {
                    allow_dtd: true,
                    ..Default::default()
                },
                backend,
            )
            .expect("entity fixture parses");
            let parsed = super::ParsedStylesheet::from_transform(
                document.root_element(),
                usize::MAX,
                (super::Inheritance::Omit, false),
                &mut unmetered(),
            )
            .expect("stylesheet serializes");
            assert!(
                parsed.document.contains(&format!(r#"xmlns:xsl="{XSL}""#)),
                "{backend:?}: {child}"
            );
            crate::xslt::Compiler::new(
                std::sync::Arc::new(crate::xslt::NoResolver),
                crate::xslt::CompileBudget::new(1 << 20, 0, 64, 1 << 24),
            )
            .compile(&parsed.document, None)
            .expect("explicit stylesheet namespace survives");
        }
    }
}

fn stylesheet(body: &str) -> XsltStylesheet {
    XsltStylesheet::new(format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="{XSL}">{body}</xsl:stylesheet>"#
    ))
    .expect("test stylesheet is valid markup")
}

fn run(
    budget: &TransformExecutionBudget,
    stylesheet: &XsltStylesheet,
    input: &[u8],
) -> Result<Vec<u8>, TransformError> {
    let signature = Document::parse("<Signature/>").expect("fixed XML parses");
    execute_transforms_with_options_and_budget(
        signature.root_element(),
        TransformData::BorrowedBinary(input),
        &[Transform::Xslt(stylesheet.clone())],
        TransformOptions::default(),
        budget,
    )
}

#[test]
fn stylesheets_are_serialized_from_the_parsed_tree() {
    // The stylesheet compiles from the tree: references are replaced, the declarations
    // written on its elements stay where they are, and every binding in scope at the
    // `<Transform>` that its element does not make itself is kept apart for insertion.
    let xml = concat!(
        r#"<root xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:p="urn:p">"#,
        r#"<Transform xmlns="urn:default"><xsl:stylesheet version="1.0" xmlns:in="urn:in">"#,
        r#"<xsl:template match="/"><out a="&#112;&lt;&#9;">x&amp;y<!--c--></out>"#,
        r#"<inner xmlns="" b="1"/></xsl:template></xsl:stylesheet></Transform></root>"#
    );
    let document = Document::parse(xml).expect("fixed XML parses");
    let transform = document
        .root_element()
        .first_child()
        .expect("the Transform element");
    let parsed = super::ParsedStylesheet::from_transform(
        transform,
        usize::MAX,
        (super::Inheritance::Separate, true),
        &mut unmetered(),
    )
    .expect("a stylesheet");
    assert_eq!(
        parsed.document,
        concat!(
            r#"<xsl:stylesheet xmlns:in="urn:in" version="1.0"><xsl:template match="/">"#,
            r#"<out a="p&lt;&#9;">x&amp;y<!--c--></out><inner xmlns="" b="1"/>"#,
            r#"</xsl:template></xsl:stylesheet>"#
        )
    );
    assert_eq!(parsed.at, "<xsl:stylesheet".len());
    let mut inherited = parsed
        .inherited
        .split(' ')
        .filter(|declaration| !declaration.is_empty())
        .collect::<Vec<_>>();
    inherited.sort_unstable();
    assert_eq!(
        inherited,
        [
            r#"xmlns:p="urn:p""#,
            r#"xmlns:xsl="http://www.w3.org/1999/XSL/Transform""#,
            r#"xmlns="urn:default""#
        ]
    );
}

#[test]
fn stylesheet_serialization_stays_within_the_workspace() {
    // A stylesheet serialized from a parsed `<Transform>` is text in the workspace. It is
    // refused before its allocation would exceed the bytes granted, not after a full copy.
    let body = "<xsl:template match=\"/\"><out>x</out></xsl:template>".repeat(100);
    let xml = format!(
        r#"<Transform><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}">{body}</xsl:stylesheet></Transform>"#
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let transform = document.root_element();
    let serialize = |limit| {
        super::ParsedStylesheet::from_transform(
            transform,
            limit,
            (super::Inheritance::Inline, true),
            &mut unmetered(),
        )
    };
    let full = serialize(usize::MAX).expect("a stylesheet").document.len();
    let limit = full / 2;
    match serialize(limit) {
        Err(super::Unavailable::Exceeds(needed)) => assert!(needed > limit && needed <= full),
        _ => panic!("half the serialized size is refused"),
    }

    let mut text = super::Bounded::new(limit);
    while text.push_str("<a/>").is_ok() {}
    assert!(
        text.text.capacity() <= limit,
        "capacity {} over {limit}",
        text.text.capacity()
    );
}

#[test]
fn stylesheet_growth_admits_old_and_new_blocks() {
    // Reallocation may move a buffer: its replacement must fit while the old
    // allocation is still live, not merely after realloc releases it.
    let mut text = super::Bounded::new(100);
    text.push_str(&"a".repeat(60))
        .expect("first allocation fits");
    assert!(
        text.push_str(&"b".repeat(20)).is_err(),
        "growth hides its old live block"
    );
    assert_eq!(text.text.len(), 60);
}

#[test]
fn every_parser_pass_is_charged_to_the_operation() {
    // The stylesheet is preflighted, then read by three compiler passes; the input is
    // decoded, preflighted and scanned once. Its text additionally pays for
    // line-ending normalization and copying into the retained tree.
    let stylesheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = b"<doc><item>a</item></doc>";
    let text = b"a";
    let charged = 4 * stylesheet.source().len() + 3 * input.len() + 2 * text.len();
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
    run(&budget, &stylesheet, input).expect("transform succeeds");
    assert_eq!(budget.xml_parse_work().consumed(), charged);

    let short = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xml_parse_work_bytes: charged - 1,
        ..ResourcePolicy::default()
    });
    let error = run(&short, &stylesheet, input).expect_err("one byte short");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_PARSE_WORK_BYTES,
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn input_namespace_bindings_follow_the_operation_policy() {
    // C14N and XPath refuse transform output with more active bindings than the policy
    // allows; the XSLT input parser must apply the same limit.
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xml_namespace_bindings: 1,
        ..ResourcePolicy::default()
    });
    let error = run(
        &budget,
        &stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#),
        br#"<root xmlns:a="urn:a" xmlns:b="urn:b"/>"#,
    )
    .expect_err("two bindings exceed the limit of one");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_NAMESPACE_BINDINGS,
                maximum: 1,
                actual: 2,
            })
        ),
        "{error:?}"
    );
}

#[test]
fn input_octets_are_bounded_before_decoding() {
    // max_xml_document_bytes bounds the octets received; UTF-16 input occupies twice the
    // bytes of the UTF-8 text it decodes to.
    let text = format!("<doc>{}</doc>", "a".repeat(400));
    let mut input = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        input.extend_from_slice(&unit.to_le_bytes());
    }
    let maximum = text.len() + 100;
    assert!(input.len() > maximum);
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xml_document_bytes: maximum,
        ..ResourcePolicy::default()
    });
    let error = run(
        &budget,
        &stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#),
        &input,
    )
    .expect_err("the encoded input exceeds the document limit");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_DOCUMENT,
                maximum: refused,
                actual,
            }) if refused == maximum && actual == input.len()
        ),
        "{error:?}"
    );
}

#[test]
fn the_parsed_input_shares_the_workspace() {
    // Twenty thousand empty elements take about eighty kilobytes of text and several
    // megabytes as a tree. The workspace bounds the tree while it is built, not only the
    // execution that follows it: the refusal comes when the tree's growth crosses the
    // limit (one doubling of its arena at most), not after the whole tree exists.
    let input = format!("<root>{}</root>", "<n/>".repeat(20_000));
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xslt_workspace_bytes: 256 * 1024,
        ..ResourcePolicy::default()
    });
    let error = run(
        &budget,
        &stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#),
        input.as_bytes(),
    )
    .expect_err("the tree exceeds the workspace");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                maximum: 262_144,
                actual,
            }) if actual > 262_144 && actual <= 2 * 262_144
        ),
        "{error:?}"
    );
}

#[test]
fn workspace_refusals_report_what_every_stage_holds() {
    // Execution receives the workspace less the compiled stylesheet and the parsed
    // input. When it is refused, the reported total includes what those stages hold,
    // so it exceeds the workspace limit it names.
    use crate::xslt::{CompileBudget, Compiler, Document as Tree, NoResolver, ParseBudget};
    let stylesheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = format!("<root>{}</root>", "a".repeat(4096));
    let compiled = Compiler::new(
        std::sync::Arc::new(NoResolver),
        CompileBudget::new(usize::MAX, 0, 64, usize::MAX),
    )
    .compile(&stylesheet.source(), None)
    .expect("stylesheet compiles")
    .retained_bytes();
    let unbounded = ParseBudget::new(
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
    );
    let tree = Tree::parse_with_budget(&input, None, unbounded.with_owned_bytes(usize::MAX))
        .expect("input parses")
        .retained_bytes();
    // Execution first holds a copy of the input text, which this workspace cannot fit.
    let workspace = compiled + tree + input.len() / 2;
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xslt_workspace_bytes: workspace,
        ..ResourcePolicy::default()
    });
    let error = run(&budget, &stylesheet, input.as_bytes()).expect_err("execution is refused");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                maximum,
                actual,
            }) if maximum == workspace && actual > workspace
        ),
        "{error:?}"
    );
}

/// What one transform did inside a query.
struct QueryRun {
    outcome: Result<(), TransformError>,
    /// Engine work the operation allowance admitted.
    executed: usize,
    /// Work the query paid.
    paid: usize,
    /// Parse work the operation was charged.
    scanned: usize,
}

/// Run `stylesheet` in a query with `remaining` work units and `memory` bytes left.
fn query_run(
    stylesheet: &XsltStylesheet,
    input: &[u8],
    remaining: usize,
    memory: usize,
) -> QueryRun {
    query_run_with(
        super::XsltParameter::Stylesheet(stylesheet),
        input,
        remaining,
        memory,
    )
}

/// [`query_run`] for any stylesheet parameter.
fn query_run_with(
    parameter: super::XsltParameter<'_>,
    input: &[u8],
    remaining: usize,
    memory: usize,
) -> QueryRun {
    use structured_asn1::memory::{Memory, MemoryAccount};
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
    let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(memory, 1 << 26)));
    work.charge_work(
        u64::try_from(work.work_remaining() - remaining).expect("the fixture's work fits"),
    )
    .expect("leave the remainder");
    let before = work.work_used();
    let scratch = crate::c14n::scratch::Accounted(&work);
    let outcome = super::execute::<_, Native, Native>(
        parameter,
        octets(input),
        crate::policy::XsltStylesheetSemantics::Specification,
        false,
        StylesheetBinding::default(),
        &budget,
        budget.xml_parse_work(),
        &scratch,
    )
    .map(drop);
    QueryRun {
        outcome,
        executed: super::WORK_KINDS
            .into_iter()
            .map(|kind| budget.xslt.work_used(kind))
            .sum(),
        paid: work.work_used() - before,
        scanned: budget.xml_parse_work().consumed(),
    }
}

/// A source holding one document under every URI.
struct Always(Vec<u8>);

impl super::super::StylesheetResources for Always {
    fn read(
        &self,
        _uri: &str,
        _purpose: super::super::StylesheetResourcePurpose,
        _most: usize,
    ) -> Result<super::super::StylesheetResource, super::super::StylesheetResourceRefused> {
        Ok(super::super::StylesheetResource::Found(self.0.clone()))
    }
}

#[test]
fn xml_base_resolution_is_paid_by_the_query() {
    // Resolving xml:base is work of the query, as canonicalization's xml:base
    // fixup is: two stylesheets of the same length that differ only in
    // whether their nested attributes are xml:base pay at least the bytes
    // the base resolution took apart.
    use structured_asn1::memory::{Memory, MemoryAccount};
    /// What the query paid, and the xml:base bytes resolved, compiling and
    /// running the stylesheet whose nested attributes are named `name`.
    fn run(name: &str) -> (usize, usize) {
        let value = "segment/".repeat(64);
        let sheet = stylesheet(&format!(
            r#"<xsl:template match="/"><out xml:{name}="{value}"><a xml:{name}="{value}"><b xml:{name}="{value}"/></a></out></xsl:template>"#
        ));
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 26)));
        let before = work.work_used();
        let base_before = budget.xml_base_resolution().remaining().bytes;
        super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .expect("the stylesheet runs");
        (
            work.work_used() - before,
            base_before - budget.xml_base_resolution().remaining().bytes,
        )
    }
    let (paid, resolved) = run("base");
    let (paid_other, resolved_other) = run("bxse");
    assert_eq!(resolved_other, 0);
    assert!(resolved > 0);
    assert!(
        paid.checked_sub(paid_other)
            .is_some_and(|more| more >= resolved),
        "the query paid {paid} with xml:base and {paid_other} without for {resolved} \
         resolved xml:base bytes"
    );
}

#[test]
fn a_read_resources_checks_are_paid_by_the_query() {
    // Admitting a resource the stylesheet reads, and parsing it, are parser
    // passes of the current query as much as of the operation: the query pays
    // for every pass the operation is charged.
    // Against a run whose document is missing, reading it adds at least one
    // parser pass over the resource to the operation, and the query pays for
    // all that added work beyond the execution's own work and output, which
    // differ between the runs and would otherwise cover a shortfall: a
    // resource whose passes neither counter saw fails the first check, one
    // the query paid less for than the operation the second.
    use structured_asn1::memory::{Memory, MemoryAccount};
    /// What the query paid beyond the execution's own work and output, and
    /// the operation's parser work, of a run over `source`.
    fn run(source: &std::sync::Arc<dyn super::super::StylesheetResources>) -> (usize, usize) {
        let sheet = stylesheet(
            r#"<xsl:template match="/"><out><xsl:value-of select="count(document('names.xml')//name)"/></out></xsl:template>"#,
        );
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
        let resources = crate::xmldsig::uri::ExternalResourceBudget::with_limits(1 << 26, 1 << 26);
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 26)));
        let before = work.work_used();
        let base_before = budget.xml_base_resolution().remaining().bytes;
        super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding {
                source: Some(source),
                locations: crate::xmldsig::UriTypeSet::NONE.with_external_locations(true, true),
                budget: Some(&resources),
                document_base: None,
            },
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .expect("the stylesheet runs");
        // The execution's work and serialization, which the query pays as one.
        let executed: usize = budget.xslt.spent().work.iter().sum();
        // The parser settlement: parse work and the xml:base bytes resolved.
        let xml_base = base_before - budget.xml_base_resolution().remaining().bytes;
        (
            work.work_used() - before - executed,
            budget.xml_parse_work().consumed() + xml_base,
        )
    }
    /// A source holding nothing.
    struct Nothing;
    impl super::super::StylesheetResources for Nothing {
        fn read(
            &self,
            _uri: &str,
            _purpose: super::super::StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<super::super::StylesheetResource, super::super::StylesheetResourceRefused>
        {
            Ok(super::super::StylesheetResource::Missing { read: 0 })
        }
    }
    let names = format!("<names>{}</names>", "<name>a</name>".repeat(4000));
    let length = names.len();
    let (paid, scanned) = run(&(std::sync::Arc::new(Always(names.into_bytes())) as _));
    let (paid_missing, scanned_missing) = run(&(std::sync::Arc::new(Nothing) as _));
    let added = scanned - scanned_missing;
    assert!(
        added >= length,
        "reading a {length}-octet resource added {added} of the operation's parser work"
    );
    assert!(
        paid.checked_sub(paid_missing)
            .is_some_and(|more| more >= added),
        "beyond the execution, the query paid {paid} with the resource and \
         {paid_missing} without for {added} of the operation's added parser work"
    );
}

/// [`query_run`] with ample memory; returns the outcome, the executed and the paid work.
fn run_in_query(
    stylesheet: &XsltStylesheet,
    input: &[u8],
    remaining: usize,
) -> (Result<(), TransformError>, usize, usize) {
    let run = query_run(stylesheet, input, remaining, 1 << 26);
    (run.outcome, run.executed, run.paid)
}

#[test]
fn adapter_scans_are_paid_by_the_query_before_they_run() {
    // The adapter checks the stylesheet and the input against the XML input policy in
    // its own lexical passes. A query with the work to decode the input but not to scan
    // it is refused before any lexical pass runs: only decoding is charged.
    use structured_asn1::memory::MemoryError;
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = b"<doc/>";
    let run = query_run(&sheet, input, 10, 1 << 26);
    assert!(
        matches!(
            run.outcome,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ),
        "{:?}",
        run.outcome
    );
    assert_eq!(
        run.scanned,
        input.len(),
        "a text was scanned before it was paid for"
    );
}

#[test]
fn stylesheet_serialization_is_paid_before_it_runs() {
    // A stylesheet read from its `<Transform>` is serialized from the tree, and each of its
    // elements compares its in-scope bindings with its parent's. Many bindings and many
    // elements make that walk far more work than the text it writes, so a query without
    // the work is refused during the walk instead of paying only for the text afterwards.
    use structured_asn1::memory::MemoryError;
    let declarations = concat(100, |out, index| {
        write!(out, r#" xmlns:p{index}="urn:p{index}""#)
    });
    let templates = concat(150, |out, index| {
        write!(out, r#"<xsl:template name="t{index}"/>"#)
    });
    let xml = format!(
        r#"<root{declarations}><Transform><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}">{templates}</xsl:stylesheet></Transform></root>"#
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let transform = super::XsltParameter::Transform(
        document
            .root_element()
            .first_child()
            .expect("the Transform element"),
    );
    query_run_with(transform, b"<doc/>", 1 << 26, 1 << 26)
        .outcome
        .expect("an ample remainder admits the transform");

    // About a hundred comparisons per binding of each of 151 elements, and a few
    // thousand units of text.
    let remaining = 1 << 19;
    let run = query_run_with(transform, b"<doc/>", remaining, 1 << 26);
    assert!(
        matches!(
            run.outcome,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ),
        "{:?}",
        run.outcome
    );
    assert!(run.paid <= remaining);
}

#[test]
fn native_stylesheet_capture_obeys_operation_work() {
    // Namespace fan-out during native parameter capture must be refused before
    // serialization, even though this path has no replay query account.
    let declarations = concat(100, |out, index| {
        write!(out, r#" xmlns:p{index}="urn:p{index}""#)
    });
    let templates = "<xsl:template match=\"/\"><out/></xsl:template>";
    let xml = format!(
        r#"<ds:Transforms xmlns:ds="{}"{declarations}><ds:Transform Algorithm="{}"><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}">{templates}</xsl:stylesheet></ds:Transform></ds:Transforms>"#,
        super::super::XMLDSIG_NS,
        super::super::XSLT_TRANSFORM_URI,
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let resources = ResourcePolicy {
        max_xslt_work: 1000,
        ..Default::default()
    };
    let mut parse = super::super::XPathSignatureParseBudget::from_resources(
        &resources,
        crate::policy::XmlInputPolicy::default(),
        XsltStylesheetSemantics::default(),
    );
    let result = super::super::parse_transforms_with_budget(document.root_element(), &mut parse);
    assert!(
        matches!(
            result,
            Err(TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORK,
                ..
            }))
        ),
        "{result:?}"
    );
}

#[test]
fn each_input_scan_is_paid_before_it_runs() {
    // Without DTDs the input is scanned twice before the engine parses it: once for a
    // document type declaration and once against the XML input policy. A query with the
    // work to decode it and scan it one and a half times is refused before the second
    // scan, so the policy preflight never charges the operation.
    use structured_asn1::memory::MemoryError;
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = format!("<!--{}--><doc/>", "a".repeat(100_000));
    let length = input.len();
    // Decoding admits the octets and then validates them: two input lengths.
    let run = query_run(&sheet, input.as_bytes(), 3 * length + length / 2, 1 << 26);
    assert!(
        matches!(
            run.outcome,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ),
        "{:?}",
        run.outcome
    );
    assert_eq!(
        run.scanned, length,
        "the second scan ran before it was paid for"
    );
}

#[test]
fn stylesheet_preflight_stops_at_the_current_query_remainder() {
    // Namespace bookkeeping is part of the current query, not just the later
    // compiler pass. The namespace-heavy preflight must exhaust the query
    // before the compiler's three additional text scans can be admitted.
    let sheet = stylesheet(&format!(
        "<xsl:template match=\"/\"><out {} /></xsl:template>",
        (0..1000)
            .map(|i| format!("xmlns:p{i}=\"urn:{i}\""))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    let run = query_run(&sheet, b"<doc/>", 4 * sheet.source().len() + 1024, 1 << 26);
    assert!(run.outcome.is_err(), "the query cannot afford preflight");
    assert_eq!(run.executed, 0);
    assert!(
        run.scanned < 2 * sheet.source().len(),
        "stylesheet preflight ran without query admission: {}, paid {}, outcome {:?}",
        run.scanned,
        run.paid,
        run.outcome
    );
}

#[test]
fn entity_preflight_stops_at_the_current_query_remainder() {
    // A compact DTD can multiply preflight scans before the engine is entered.
    // Exhausting this query must stop that expansion, not merely the later parse.
    use structured_asn1::memory::{Memory, MemoryAccount};
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 25_000)));
    let scratch = crate::c14n::scratch::Accounted(&memory);
    let budget = TransformExecutionBudget::default();
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = format!(
        "<!DOCTYPE doc [<!ENTITY e '{}'>]><doc>{}</doc>",
        "x".repeat(2000),
        "&e;".repeat(100)
    );
    let result = super::execute::<_, Native, Native>(
        super::XsltParameter::Stylesheet(&sheet),
        octets(input.as_bytes()),
        crate::policy::XsltStylesheetSemantics::Specification,
        true,
        StylesheetBinding::default(),
        &budget,
        budget.xml_parse_work(),
        &scratch,
    );
    assert!(
        result.is_err(),
        "the current query cannot afford expanded input"
    );
    assert!(
        budget.xml_parse_work().consumed() < 100_000,
        "preflight traversed the expansion before query admission: {}",
        budget.xml_parse_work().consumed()
    );
}

#[test]
fn decoded_input_is_admitted_before_the_workspace() {
    // A query whose memory is no more than the workspace limit still decodes UTF-16
    // input: decoding takes what it needs first and the workspace gets the rest, instead
    // of the workspace taking everything and decoding being refused.
    let text = "<doc><item>a</item></doc>";
    let mut input = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        input.extend_from_slice(&unit.to_le_bytes());
    }
    let memory = 1 << 20;
    assert!(memory <= ResourcePolicy::default().max_xslt_workspace_bytes);
    let sheet = stylesheet(
        r#"<xsl:template match="/"><out><xsl:value-of select="//item"/></out></xsl:template>"#,
    );
    let run = query_run(&sheet, &input, 1 << 24, memory);
    run.outcome
        .expect("the decoded input and the transform fit the query");
}

#[test]
fn inherited_xml_space_preserves_stylesheet_whitespace() {
    // XSLT 1.0 section 3.4 keeps a whitespace-only text node of the stylesheet when an
    // ancestor element has xml:space="preserve"; the stylesheet's ancestors in the signed
    // document count. libxmlsec1 compiles the element alone and strips it.
    let xml = format!(
        concat!(
            r#"<root xml:space="preserve"><Transform><xsl:stylesheet version="1.0" xmlns:xsl="{xsl}">"#,
            r#"<xsl:template match="/"><out><xsl:value-of select="'a'"/> <xsl:value-of select="'b'"/>"#,
            r#"</out></xsl:template></xsl:stylesheet></Transform></root>"#
        ),
        xsl = XSL
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let transform = document
        .root_element()
        .first_child()
        .expect("the Transform element");
    let output = |semantics| {
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
        match super::execute::<_, Native, Native>(
            super::XsltParameter::Transform(transform),
            octets(b"<doc/>"),
            semantics,
            false,
            StylesheetBinding::default(),
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Native,
        )
        .expect("the transform runs")
        {
            super::super::ExecutionData::NativeBinary(bytes) => {
                String::from_utf8(bytes).expect("serialized output is UTF-8")
            }
            _ => panic!("XSLT output is binary"),
        }
    };
    assert_eq!(
        output(crate::policy::XsltStylesheetSemantics::Specification),
        "<?xml version=\"1.0\"?>\n<out>a b</out>\n"
    );
    assert_eq!(
        output(crate::policy::XsltStylesheetSemantics::Libxmlsec1),
        "<?xml version=\"1.0\"?>\n<out>ab</out>\n"
    );
}

#[test]
fn query_work_bounds_the_engine_while_it_runs() {
    // A query replaying a reference may have little work left. The engine must stop
    // when it crosses that remainder, not after doing all the work the policy allows;
    // parsing the stylesheet and the input is paid from the same remainder first.
    // The stylesheet evaluates a test per input element and writes almost nothing, so
    // nearly all the work the query pays for a successful run is the engine's.
    use structured_asn1::memory::MemoryError;
    let input = format!("<root>{}</root>", "<n/>".repeat(2000));
    let scanning = stylesheet(
        r#"<xsl:template match="/"><out><xsl:for-each select="/root/n"><xsl:if test="@a"><x/></xsl:if></xsl:for-each></out></xsl:template>"#,
    );
    let (outcome, ample, paid) = run_in_query(&scanning, input.as_bytes(), 1 << 24);
    outcome.expect("an ample remainder admits the transform");
    assert!(ample > 4000);
    // Everything but the execution, plus a hundred units for it.
    let remaining = paid - ample + 100;
    let (outcome, executed, paid) = run_in_query(&scanning, input.as_bytes(), remaining);
    assert!(
        matches!(
            outcome,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ),
        "{outcome:?}"
    );
    // The hundred units, and what the successful run paid after execution, which this
    // run never reaches.
    assert!(
        executed < ample / 10,
        "the engine ran {executed} of {ample} units past the query"
    );
    assert!(paid <= remaining);

    // Too little for the parser passes: refused before any execution.
    let (outcome, executed, _) = run_in_query(&scanning, input.as_bytes(), 10);
    assert!(
        matches!(
            outcome,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ),
        "{outcome:?}"
    );
    assert_eq!(executed, 0);
}

#[test]
fn parsing_and_xml_base_share_the_query_remainder() {
    // Parsing a stylesheet and resolving its xml:base are both work of the
    // query and draw on one remainder. The least remainder that lets a
    // stylesheet without xml:base reach its module is spent by parsing it, so
    // the same stylesheet resolving an xml:base is refused before it reads
    // the module, not after it fetched it with work the query cannot pay.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use structured_asn1::memory::{Memory, MemoryAccount};
    /// A source that counts its reads and holds one empty module.
    struct Counting(AtomicUsize);
    impl super::super::StylesheetResources for Counting {
        fn read(
            &self,
            _uri: &str,
            _purpose: super::super::StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<super::super::StylesheetResource, super::super::StylesheetResourceRefused>
        {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(super::super::StylesheetResource::Found(
                format!(r#"<xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"/>"#).into_bytes(),
            ))
        }
    }
    /// Whether a run with `remaining` query work read the module, for the
    /// stylesheet whose root attribute is named `name`.
    fn reads(name: &str, remaining: usize) -> bool {
        // Parsing the padding costs more than resolving the base, so either
        // alone fits a remainder that admits the parse.
        let sheet = XsltStylesheet::new(format!(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="{XSL}" xml:{name}="https://example.org/{}"><!--{}--><xsl:include href="https://example.org/module.xsl"/><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#,
            "segment/".repeat(64),
            "x".repeat(4096),
        ))
        .expect("test stylesheet is valid markup");
        let counting = std::sync::Arc::new(Counting(AtomicUsize::new(0)));
        let source: std::sync::Arc<dyn super::super::StylesheetResources> = counting.clone();
        let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
        let resources = crate::xmldsig::uri::ExternalResourceBudget::with_limits(1 << 26, 1 << 26);
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 26)));
        work.charge_work(
            u64::try_from(work.work_remaining() - remaining).expect("the fixture's work fits"),
        )
        .expect("leave the remainder");
        // Refused or not, only whether the module was read matters here.
        let _outcome = super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding {
                source: Some(&source),
                locations: crate::xmldsig::UriTypeSet::NONE.with_external_locations(true, true),
                budget: Some(&resources),
                document_base: None,
            },
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Accounted(&work),
        );
        counting.0.load(Ordering::Relaxed) > 0
    }
    let ample = 1 << 24;
    assert!(reads("bxse", ample) && reads("base", ample));
    // The least remainder at which the stylesheet without xml:base reads.
    let (mut short, mut enough) = (0, ample);
    while enough - short > 1 {
        let middle = short + (enough - short) / 2;
        if reads("bxse", middle) {
            enough = middle;
        } else {
            short = middle;
        }
    }
    assert!(
        !reads("base", enough),
        "a remainder of {enough} paid parsing and resolving xml:base before the module was read"
    );
}

#[test]
fn reads_a_transform_made_before_it_unwound_stay_charged() {
    // The source gives the module, then panics on the document() read. A
    // caller that catches the panic may go on with the operation, so what
    // the reads transferred before the panic is charged to its budget all
    // the same, as a transform that failed has its reads charged.
    use structured_asn1::memory::{Memory, MemoryAccount};
    const MODULE: &str =
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>"#;
    /// Serves the module and panics on any other read.
    struct ModuleThenPanic;
    impl super::super::StylesheetResources for ModuleThenPanic {
        fn read(
            &self,
            uri: &str,
            _purpose: super::super::StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<super::super::StylesheetResource, super::super::StylesheetResourceRefused>
        {
            assert!(uri.ends_with("module.xsl"), "the source fails on {uri}");
            Ok(super::super::StylesheetResource::Found(
                MODULE.as_bytes().to_vec(),
            ))
        }
    }
    let sheet = XsltStylesheet::new(format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"><xsl:include href="https://example.org/module.xsl"/><xsl:template match="/"><out><xsl:value-of select="count(document('https://example.org/doc.xml'))"/></out></xsl:template></xsl:stylesheet>"#
    ))
    .expect("test stylesheet is valid markup");
    let source: std::sync::Arc<dyn super::super::StylesheetResources> =
        std::sync::Arc::new(ModuleThenPanic);
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy::default());
    let resources = crate::xmldsig::uri::ExternalResourceBudget::with_limits(1 << 26, 1 << 26);
    let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 26, 1 << 26)));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::execute::<_, Native, Native>(
            super::XsltParameter::Stylesheet(&sheet),
            octets(b"<doc/>"),
            crate::policy::XsltStylesheetSemantics::Specification,
            false,
            StylesheetBinding {
                source: Some(&source),
                locations: crate::xmldsig::UriTypeSet::NONE.with_external_locations(true, true),
                budget: Some(&resources),
                document_base: None,
            },
            &budget,
            budget.xml_parse_work(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .map(drop)
    }));
    assert!(unwound.is_err(), "the source panicked");
    assert_eq!(resources.used_total(), MODULE.len());
}

#[test]
fn the_parsed_input_is_charged_to_the_workspace_once() {
    // The adapter holds the compiled stylesheet and the parsed input, counted in the
    // workspace. The engine opens its owned-byte count with the input's text length,
    // which that held tree already covers, so the workspace needs the held bytes plus
    // what execution needs beyond its opening charge, not that charge a second time.
    use crate::xslt::{
        CompileBudget, Compiler, Document as Tree, ExecutionEnvironment, ExecutionOptions,
        NoResolver, Parameters, ParseBudget,
    };
    let sheet = stylesheet(r#"<xsl:template match="/"><out/></xsl:template>"#);
    let input = format!("<root>{}</root>", "a".repeat(65_536));
    let compiled = Compiler::new(
        std::sync::Arc::new(NoResolver),
        CompileBudget::new(usize::MAX, 0, 64, usize::MAX),
    )
    .compile(&sheet.source(), None)
    .expect("stylesheet compiles");
    let unbounded = ParseBudget::new(
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
    );
    let tree = Tree::parse_with_budget(&input, None, unbounded.with_owned_bytes(usize::MAX))
        .expect("input parses");
    let allowance = super::Allowance::new(&ResourcePolicy::default());
    let executes = |owned: usize| {
        compiled
            .execute_owned_reported(
                tree.clone(),
                &Parameters::new(),
                ExecutionEnvironment::new(std::sync::Arc::new(NoResolver)),
                ExecutionOptions {
                    budget: allowance.execution_budget(owned, 0),
                    initial_mode: None,
                    initial_template: None,
                },
            )
            .outcome
            .is_ok()
    };
    // The least owned-byte budget the engine runs this execution in.
    let (mut refused, mut admitted) = (0, 1 << 24);
    while admitted - refused > 1 {
        let middle = refused + (admitted - refused) / 2;
        if executes(middle) {
            admitted = middle;
        } else {
            refused = middle;
        }
    }
    let held = compiled.retained_bytes() + tree.retained_bytes();
    let exact = held + admitted - tree.source_bytes();
    let workspace = |bytes| {
        TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: bytes,
            ..ResourcePolicy::default()
        })
    };
    run(&workspace(exact), &sheet, input.as_bytes()).expect("the transform fits its workspace");
    assert!(run(&workspace(exact - 1), &sheet, input.as_bytes()).is_err());
}

#[test]
fn parsed_stylesheet_copies_count_against_the_workspace() {
    // A stylesheet parsed from a signature keeps its serialization for
    // the whole transform. With the least workspace in which the same markup given to
    // `XsltStylesheet::new` runs, the parsed one, which owns that copy, is refused.
    let filler = "x".repeat(32 * 1024);
    let body = format!(
        r#"<xsl:variable name="v" select="'{filler}'"/><xsl:template match="/"><out/></xsl:template>"#
    );
    let given = stylesheet(&body);
    let xml = format!(
        concat!(
            r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<Transform Algorithm="{xslt}">{markup}</Transform></Transforms>"#
        ),
        xslt = super::super::XSLT_TRANSFORM_URI,
        markup = given.source()
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let Some(Transform::Xslt(parsed)) = super::super::parse_transforms(document.root_element())
        .expect("the transform parses")
        .pop()
    else {
        panic!("one XSLT transform");
    };
    let workspace = |bytes| {
        TransformExecutionBudget::from_resources(&ResourcePolicy {
            max_xslt_workspace_bytes: bytes,
            ..ResourcePolicy::default()
        })
    };
    let input = b"<doc/>";
    let (mut refused, mut admitted) = (0, 1 << 24);
    while admitted - refused > 1 {
        let middle = refused + (admitted - refused) / 2;
        if run(&workspace(middle), &given, input).is_ok() {
            admitted = middle;
        } else {
            refused = middle;
        }
    }
    // Room for serialization to differ from the given markup, far less than the
    // retained copy of the filler the parsed stylesheet holds.
    let error = run(&workspace(admitted + 4096), &parsed, input)
        .expect_err("the parsed copies do not fit beside the transform");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                ..
            })
        ),
        "{error:?}"
    );
}

#[test]
fn compatibility_serialization_holds_no_inherited_declarations() {
    // Under libxmlsec1 semantics a stylesheet read from its `<Transform>` keeps only
    // what it declares itself, so the bindings of its ancestors are neither written nor
    // counted against the workspace.
    let namespace = "x".repeat(64);
    let declarations = concat(64, |out, index| {
        write!(out, r#" xmlns:p{index}="urn:{namespace}""#)
    });
    let xml = format!(
        r#"<root{declarations}><Transform><xsl:stylesheet version="1.0" xmlns:xsl="{XSL}"/></Transform></root>"#
    );
    let document = Document::parse(&xml).expect("fixed XML parses");
    let transform = document
        .root_element()
        .first_child()
        .expect("the Transform element");
    let serialize = |limit, inheritance| {
        super::ParsedStylesheet::from_transform(
            transform,
            limit,
            (inheritance, true),
            &mut unmetered(),
        )
    };
    let own = serialize(usize::MAX, super::Inheritance::Omit)
        .expect("a stylesheet")
        .document
        .len();
    // The old and replacement buffer may coexist during growth. This covers
    // that peak but remains far smaller than the inherited declarations.
    let workspace = 2 * own;
    assert!(
        serialize(workspace, super::Inheritance::Omit).is_ok(),
        "the stylesheet's own text fits"
    );
    assert!(matches!(
        serialize(workspace, super::Inheritance::Inline),
        Err(super::Unavailable::Exceeds(_))
    ));
}

#[test]
fn failed_executions_consume_the_shared_allowance() {
    // A Manifest keeps verifying after one reference fails. Work a failed execution did
    // must leave the operation's allowance, or each failing reference spends it anew.
    // Each execution creates five result nodes per input element: 4000 of the 6000 the
    // allowance admits, while every other kind of work stays well below it.
    let input = format!("<root>{}</root>", "<n/>".repeat(800));
    let budget = TransformExecutionBudget::from_resources(&ResourcePolicy {
        max_xslt_work: 6000,
        ..ResourcePolicy::default()
    });
    let copy = r#"<xsl:for-each select="/root/n"><x/><x/><x/><x/><x/></xsl:for-each>"#;
    let failing = stylesheet(&format!(
        r#"<xsl:template match="/"><out>{copy}<xsl:message terminate="yes">stop</xsl:message></out></xsl:template>"#
    ));
    let error = run(&budget, &failing, input.as_bytes()).expect_err("the stylesheet terminates");
    assert!(matches!(error, TransformError::Xslt(_)), "{error:?}");

    let copying = stylesheet(&format!(
        r#"<xsl:template match="/"><out>{copy}</out></xsl:template>"#
    ));
    let error = run(&budget, &copying, input.as_bytes())
        .expect_err("the first execution already spent most of the allowance");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORK,
                maximum: 6000,
                ..
            })
        ),
        "{error:?}"
    );
}
