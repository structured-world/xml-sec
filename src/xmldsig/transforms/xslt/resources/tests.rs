//! A stylesheet's reads through the operation's source, on the public path of
//! a standalone chain.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::policy::{PolicyViolation, VerificationPolicy, resource_name};
use crate::xmldsig::transforms::{
    ChainUsage, StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused,
    StylesheetResources, Transform, XsltStylesheet, execute_transforms_resuming,
};
use crate::xmldsig::types::TransformData;
use crate::xmldsig::{ExternalUriLocation, TransformError, UriTypeSet};

/// A source over a map of resources that records every read.
#[derive(Default)]
struct Catalog {
    resources: BTreeMap<String, Vec<u8>>,
    /// Resources whose read fails after transferring this many octets.
    failing: BTreeMap<String, usize>,
    refuse: bool,
    reads: AtomicUsize,
    last: std::sync::Mutex<Option<(String, StylesheetResourcePurpose, usize)>>,
}

impl Catalog {
    fn with(uri: &str, bytes: &str) -> Self {
        Self {
            resources: BTreeMap::from([(uri.to_owned(), bytes.as_bytes().to_vec())]),
            ..Self::default()
        }
    }
}

impl StylesheetResources for Catalog {
    fn read(
        &self,
        uri: &str,
        purpose: StylesheetResourcePurpose,
        most: usize,
    ) -> Result<StylesheetResource, StylesheetResourceRefused> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().expect("the catalog's own record") =
            Some((uri.to_owned(), purpose, most));
        if self.refuse {
            return Err(StylesheetResourceRefused);
        }
        if let Some(&read) = self.failing.get(uri) {
            return Ok(StylesheetResource::Missing { read });
        }
        Ok(self.resources.get(uri).cloned().map_or(
            StylesheetResource::Missing { read: 0 },
            StylesheetResource::Found,
        ))
    }
}

/// A stylesheet copying the `name` elements of `document(href)` into `<out>`.
fn reading(href: &str) -> Transform {
    Transform::Xslt(
        XsltStylesheet::new(format!(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:template match="/"><out><xsl:copy-of select="document('{href}')//name"/></out></xsl:template>
               </xsl:stylesheet>"#
        ))
        .expect("a valid stylesheet"),
    )
}

/// A policy granting `locations` to stylesheets.
fn granting(locations: UriTypeSet) -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.uris.stylesheet_resources = locations;
    policy
}

const EXTERNAL: UriTypeSet = UriTypeSet::NONE.with_external_locations(true, true);
const NAMES: &str = "<names><name>a</name><name>b</name></names>";

/// The chain `transform` over `<doc/>` under `policy`, reading from `source`.
fn run(
    transform: Transform,
    policy: &VerificationPolicy,
    spent: ChainUsage,
    source: Option<&Arc<dyn StylesheetResources>>,
) -> Result<(String, ChainUsage), TransformError> {
    let document = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    execute_transforms_resuming(
        document.root(),
        TransformData::BorrowedBinary(b"<doc/>"),
        &[transform],
        policy,
        spent,
        source,
    )
    .map(|(output, usage)| (String::from_utf8(output).expect("UTF-8 output"), usage))
}

/// The XML output method's serialization of the result element `element`.
fn serialized(element: &str) -> String {
    format!("<?xml version=\"1.0\"?>\n{element}\n")
}

fn uri_refusal(error: &TransformError) -> Option<&'static str> {
    match error {
        TransformError::Policy(PolicyViolation::Uri { reason, .. }) => Some(reason),
        _ => None,
    }
}

// With the policy's grant and a source, document() reads the resource the
// source holds under the URI as written (no base), for document(), with the
// operation's external limits as its most, and the octets count as read.
#[test]
fn a_granted_document_reads_through_the_source() {
    let catalog = Arc::new(Catalog::with("names.xml", NAMES));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let policy = granting(EXTERNAL);
    let (output, usage) = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect("the chain runs");
    assert_eq!(
        output,
        serialized("<out><name>a</name><name>b</name></out>")
    );
    assert_eq!(usage.external_resource_bytes, NAMES.len());
    let resources = &policy.resources;
    assert_eq!(
        *catalog.last.lock().expect("the catalog's own record"),
        Some((
            "names.xml".to_owned(),
            StylesheetResourcePurpose::Document,
            resources
                .max_external_resource_bytes
                .min(resources.max_external_resource_total_bytes),
        ))
    );
}

// Without the policy's grant the source is never asked and the transform is
// refused with the typed URI refusal; without a source the same.
#[test]
fn without_a_grant_or_a_source_nothing_is_read() {
    let catalog = Arc::new(Catalog::with("names.xml", NAMES));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let error = run(
        reading("names.xml"),
        &VerificationPolicy::default(),
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the stylesheet's read is refused");
    assert!(uri_refusal(&error).is_some(), "{error:?}");
    let error = run(
        reading("names.xml"),
        &granting(EXTERNAL),
        ChainUsage::default(),
        None,
    )
    .expect_err("the stylesheet's read is refused");
    assert!(uri_refusal(&error).is_some(), "{error:?}");
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 0);
}

// A location the grant does not list is refused before the source is asked:
// a local file under a remote-only grant, a remote URL under a local one.
#[test]
fn a_location_outside_the_grant_is_refused_before_the_source_is_asked() {
    for (href, grant) in [
        (
            "names.xml",
            UriTypeSet::NONE.with_external_locations(false, true),
        ),
        (
            "https://example.org/names.xml",
            UriTypeSet::NONE.with_external_locations(true, false),
        ),
    ] {
        let catalog = Arc::new(Catalog::with(href, NAMES));
        let source: Arc<dyn StylesheetResources> = catalog.clone();
        let error = run(
            reading(href),
            &granting(grant),
            ChainUsage::default(),
            Some(&source),
        )
        .expect_err("the stylesheet's read is refused");
        assert_eq!(
            uri_refusal(&error),
            Some("the stylesheet resource's location is not permitted"),
            "{href}: {error:?}"
        );
        assert_eq!(catalog.reads.load(Ordering::SeqCst), 0, "{href}");
        assert!(
            !grant.allows_location(ExternalUriLocation::of(href)),
            "the case is outside its grant"
        );
    }
}

// The caller's refusal fails the transform with its own typed refusal; it
// never becomes a document() that selects nothing.
#[test]
fn the_callers_refusal_fails_the_transform() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog {
        refuse: true,
        ..Catalog::with("names.xml", NAMES)
    });
    let error = run(
        reading("names.xml"),
        &granting(EXTERNAL),
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the stylesheet's read is refused");
    assert_eq!(
        uri_refusal(&error),
        Some("the caller refused the stylesheet resource")
    );
}

// A document() of a resource the source does not have selects nothing (XSLT
// 1.0 section 12.1 lets the processor recover with the empty node-set, as
// libxslt does); an imported module the source lacks fails the stylesheet.
#[test]
fn an_unavailable_document_selects_nothing_and_an_unavailable_module_fails() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::default());
    let (output, usage) = run(
        reading("missing.xml"),
        &granting(EXTERNAL),
        ChainUsage::default(),
        Some(&source),
    )
    .expect("the chain runs");
    assert_eq!(output, serialized("<out/>"));
    assert_eq!(usage.external_resource_bytes, 0);
    let importing = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:import href="module.xsl"/>
               </xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let error = run(
        importing,
        &granting(EXTERNAL),
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the stylesheet's read is refused");
    assert!(
        matches!(&error, TransformError::ExternalResourceUnavailable(uri) if uri == "module.xsl"),
        "{error:?}"
    );
}

// An imported module is read for xsl:import and its templates apply.
#[test]
fn an_imported_module_is_read_through_the_source() {
    let module = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                      <xsl:template match="/"><imported/></xsl:template>
                    </xsl:stylesheet>"#;
    let catalog = Arc::new(Catalog::with("module.xsl", module));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let importing = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:import href="module.xsl"/>
               </xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let (output, usage) = run(
        importing,
        &granting(EXTERNAL),
        ChainUsage::default(),
        Some(&source),
    )
    .expect("the chain runs");
    assert_eq!(output, serialized("<imported/>"));
    assert_eq!(usage.external_resource_bytes, module.len());
    assert_eq!(
        catalog
            .last
            .lock()
            .expect("the catalog's own record")
            .as_ref()
            .map(|(_, purpose, _)| *purpose),
        Some(StylesheetResourcePurpose::Import)
    );
}

// A resource longer than one resource may be is refused by that limit; one
// that fits it but not what the operation's earlier parts left of the total
// is refused by the total. Either way the source was told the remainder.
#[test]
fn resources_are_bounded_by_the_external_limits() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = NAMES.len() - 1;
    let error = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the stylesheet's read is refused");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::EXTERNAL_RESOURCE_BYTES,
                ..
            })
        ),
        "{error:?}"
    );

    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_total_bytes = 100;
    let spent = ChainUsage {
        external_resource_bytes: 100 - NAMES.len() + 1,
        ..ChainUsage::default()
    };
    let error = run(reading("names.xml"), &policy, spent, Some(&source))
        .expect_err("the stylesheet's read is refused");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                ..
            })
        ),
        "{error:?}"
    );

    // Exactly what remains is taken, and the total comes back.
    let spent = ChainUsage {
        external_resource_bytes: 100 - NAMES.len(),
        ..ChainUsage::default()
    };
    let (_, usage) =
        run(reading("names.xml"), &policy, spent, Some(&source)).expect("the chain runs");
    assert_eq!(usage.external_resource_bytes, 100);

    // A part that starts past the total is refused before it runs.
    let spent = ChainUsage {
        external_resource_bytes: 101,
        ..ChainUsage::default()
    };
    let error = run(reading("names.xml"), &policy, spent, Some(&source))
        .expect_err("the stylesheet's read is refused");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                actual: 101,
                ..
            })
        ),
        "{error:?}"
    );
}

// Each resource is held to the per-resource limit on its own; together they
// are held only to the total. Two resources that each fit the per-resource
// limit, whose sum does not, are both read.
#[test]
fn resources_together_are_held_to_the_total_only() {
    let mut catalog = Catalog::with("a.xml", NAMES);
    catalog
        .resources
        .insert("b.xml".to_owned(), NAMES.as_bytes().to_vec());
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog);
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = NAMES.len();
    policy.resources.max_external_resource_total_bytes = 4 * NAMES.len();
    let both = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:template match="/"><out><xsl:copy-of select="document('a.xml')//name"/><xsl:copy-of select="document('b.xml')//name"/></out></xsl:template>
               </xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let (output, usage) = run(both, &policy, ChainUsage::default(), Some(&source))
        .expect("each resource fits its own limit");
    assert_eq!(
        output,
        serialized("<out><name>a</name><name>b</name><name>a</name><name>b</name></out>")
    );
    assert_eq!(usage.external_resource_bytes, 2 * NAMES.len());
}

// Octets a source transferred before its read failed are spent: the missing
// resource selects nothing, but the octets count against the total, so a
// later read is offered only what remains and repeated failing reads cannot
// transfer more than the total.
#[test]
fn octets_of_a_failed_read_count_against_the_total() {
    let partial = 30;
    let mut catalog = Catalog::with("names.xml", NAMES);
    catalog.failing.insert("broken.xml".to_owned(), partial);
    let catalog = Arc::new(catalog);
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let mut policy = granting(EXTERNAL);
    let total = 4 * NAMES.len();
    policy.resources.max_external_resource_total_bytes = total;
    let both = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:template match="/"><out><xsl:copy-of select="document('broken.xml')//name"/><xsl:copy-of select="document('names.xml')//name"/></out></xsl:template>
               </xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let (output, usage) =
        run(both, &policy, ChainUsage::default(), Some(&source)).expect("the chain runs");
    assert_eq!(
        output,
        serialized("<out><name>a</name><name>b</name></out>")
    );
    assert_eq!(usage.external_resource_bytes, partial + NAMES.len());
    assert_eq!(
        catalog
            .last
            .lock()
            .expect("the catalog's own record")
            .as_ref()
            .map(|(_, _, most)| *most),
        Some(total - partial)
    );

    // A failed read that went past what the operation could take is the
    // resource being longer than that: refused by the limit.
    let mut catalog = Catalog::default();
    catalog
        .failing
        .insert("broken.xml".to_owned(), NAMES.len() + 1);
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog);
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = NAMES.len();
    let error = run(
        reading("broken.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the failed read went past the limit");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::EXTERNAL_RESOURCE_BYTES,
                ..
            })
        ),
        "{error:?}"
    );
}

// The document size limit bounds each XML document: a stylesheet and the
// module it imports, each within it, compile together though their sum is
// past it; the module's bytes are bounded by the external-resource limits.
#[test]
fn a_stylesheet_and_its_module_are_each_held_to_the_document_size() {
    let padding = "x".repeat(400);
    let module = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><!--{padding}--><xsl:template match="/"><imported/></xsl:template></xsl:stylesheet>"#
    );
    let principal = format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><!--{padding}--><xsl:import href="module.xsl"/></xsl:stylesheet>"#
    );
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("module.xsl", &module));
    let mut policy = granting(EXTERNAL);
    let limit = module.len().max(principal.len()) + 10;
    assert!(module.len() + principal.len() > limit, "the sum is past it");
    policy.resources.max_xml_document_bytes = limit;
    let importing =
        || Transform::Xslt(XsltStylesheet::new(principal.clone()).expect("a valid stylesheet"));
    let (output, _) = run(importing(), &policy, ChainUsage::default(), Some(&source))
        .expect("each document fits the size limit");
    assert_eq!(output, serialized("<imported/>"));

    // A module past the document size is still refused on its own.
    policy.resources.max_xml_document_bytes = principal.len() + 10;
    let large = module.replace(&padding, &"x".repeat(2 * principal.len()));
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("module.xsl", &large));
    let error = run(importing(), &policy, ChainUsage::default(), Some(&source))
        .expect_err("the module is past the document size");
    assert!(
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_DOCUMENT,
                ..
            })
        ),
        "{error:?}"
    );
}

/// A document whose internal subset declares the entity `n`.
const DECLARING: &str = "<!DOCTYPE names [<!ENTITY n 'a'>]><names><name>&n;</name></names>";

// A read resource is XML input of the operation: without the policy's
// allowance for internal DTDs a document type declaration in a document()
// target or an imported module is refused before any entity expands, as in
// the transform's own input.
#[test]
fn a_read_resource_follows_the_operations_xml_policy() {
    let mut catalog = Catalog::with("names.xml", DECLARING);
    let module = r#"<!DOCTYPE xsl:stylesheet [<!ENTITY n 'a'>]><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><imported>&n;</imported></xsl:template></xsl:stylesheet>"#;
    catalog
        .resources
        .insert("module.xsl".to_owned(), module.as_bytes().to_vec());
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog);
    let importing = || {
        Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:import href="module.xsl"/>
               </xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        )
    };
    let mut forbidding = granting(EXTERNAL);
    forbidding.xml.allow_internal_dtd = false;
    for transform in [reading("names.xml"), importing()] {
        let error = run(transform, &forbidding, ChainUsage::default(), Some(&source))
            .expect_err("the declaration is refused");
        assert!(
            matches!(
                error,
                TransformError::XmlParse(crate::document::XmlDocumentError::Parse(
                    crate::xml::dom::ParseError::DtdDetected
                ))
            ),
            "{error:?}"
        );
    }

    let mut allowing = granting(EXTERNAL);
    allowing.xml.allow_internal_dtd = true;
    let (output, _) = run(
        reading("names.xml"),
        &allowing,
        ChainUsage::default(),
        Some(&source),
    )
    .expect("the policy allows the declaration");
    assert_eq!(output, serialized("<out><name>a</name></out>"));
}

// Parsing a read resource is parse work of the operation: a document() target
// past what the operation's parse work still admits is refused by that limit.
#[test]
fn a_read_resource_is_charged_to_the_parse_work() {
    let large = format!("<names>{}</names>", "<name>a</name>".repeat(200));
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", &large));
    let mut policy = granting(EXTERNAL);
    let (_, spent) = run(
        reading("other.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect("a stylesheet reading nothing runs");
    // Room for the stylesheet and the input, not for reading the resource.
    policy.resources.max_xml_parse_work_bytes = spent.xml_parse_work_bytes + large.len();
    let error = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the resource's parse is refused");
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

// Checking a resource holds its decoded copy and the lexical pass's storage
// within what the reading stage has of the XSLT workspace: a UTF-16 target
// whose transcoding does not fit is refused before the engine receives it,
// and the same target is read when the stage has room.
#[test]
fn a_resource_past_the_stages_workspace_is_refused_before_the_engine_has_it() {
    use crate::xslt::{ResolvePurpose, ResolveRequest, Resolver as _};
    let xml = format!("<names>{}</names>", "<name>a</name>".repeat(500));
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog {
        resources: BTreeMap::from([("names.xml".to_owned(), utf16)]),
        ..Catalog::default()
    });
    let access = |workspace| {
        super::Access::new(
            Arc::clone(&source),
            EXTERNAL,
            (usize::MAX, usize::MAX),
            super::XmlInput {
                settings: crate::document::DocumentParseSettings::default(),
                maximum: usize::MAX,
                remaining: usize::MAX,
                workspace,
            },
        )
    };
    let request = ResolveRequest {
        uri: "names.xml",
        base_uri: None,
        purpose: ResolvePurpose::Document,
        accept: None,
        accept_language: None,
    };
    let roomy = access(1 << 20);
    roomy
        .resolve(request)
        .expect("the stage holds the transcoded copy");
    assert!(roomy.refusal().is_none());

    let narrow = access(xml.len() / 2);
    narrow
        .resolve(request)
        .expect_err("the transcoded copy does not fit the stage");
    assert!(
        matches!(narrow.refusal(), Some(super::Refusal::Xml(_))),
        "{:?}",
        narrow.refusal()
    );
}

// The engine's own parse of a document() target is charged as it really
// runs: a target whose internal entities expand is scanned again expanded,
// and that pass is parse work of the operation too, not only the length of
// the bytes read.
#[test]
fn the_engines_parse_of_a_read_resource_is_charged_as_it_runs() {
    let value = "x".repeat(2000);
    let expanding = format!(
        "<!DOCTYPE names [<!ENTITY e '{value}'>]><names><name>{}</name></names>",
        "&e;".repeat(10)
    );
    let expanded = 10 * value.len();
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", &expanding));
    let mut policy = granting(EXTERNAL);
    policy.xml.allow_internal_dtd = true;
    let spent = |href: &str| {
        run(reading(href), &policy, ChainUsage::default(), Some(&source))
            .expect("the chain runs")
            .1
            .xml_parse_work_bytes
    };
    let reading_nothing = spent("other.xml");
    let reading_target = spent("names.xml");
    // The lexical pass scans the expansion once; the engine's parse scans
    // the expanded document at least once more.
    assert!(
        reading_target - reading_nothing >= 2 * expanded,
        "{reading_target} - {reading_nothing} < 2 * {expanded}"
    );
}
