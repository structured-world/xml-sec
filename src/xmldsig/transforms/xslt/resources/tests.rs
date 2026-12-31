//! A stylesheet's reads through the operation's source, on the public path of
//! a standalone chain.
#![expect(
    clippy::expect_used,
    reason = "the chains and catalogs these tests run are valid; an unexpected outcome is the test's failure"
)]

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

/// The engine's request for the `document()` target `b.xml`, of which the run
/// can hold `most_bytes`.
const fn document_request(most_bytes: usize) -> xml_sec_xslt::ResolveRequest<'static> {
    xml_sec_xslt::ResolveRequest {
        uri: "b.xml",
        base_uri: None,
        purpose: xml_sec_xslt::ResolvePurpose::Document,
        accept: None,
        accept_language: None,
        most_bytes,
    }
}

/// A source over a map of resources that records every read.
#[derive(Default)]
struct Catalog {
    resources: BTreeMap<String, Vec<u8>>,
    /// Resources whose read fails after transferring this many octets.
    failing: BTreeMap<String, usize>,
    refuse: bool,
    /// One URI the caller refuses, the others read as usual.
    refused: Option<String>,
    /// The octets transferred before a refusal.
    refused_after: usize,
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

    /// The record of the last read.
    #[expect(
        clippy::expect_used,
        reason = "only the catalog's own reads take the lock, and none panics while holding it, so it is never poisoned"
    )]
    fn last(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<(String, StylesheetResourcePurpose, usize)>> {
        self.last.lock().expect("the catalog's own record")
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
        *self.last() = Some((uri.to_owned(), purpose, most));
        if self.refuse || self.refused.as_deref() == Some(uri) {
            return Err(StylesheetResourceRefused {
                read: self.refused_after,
            });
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

/// The chain `transform` over `<doc/>` under `policy` for an operation that
/// has spent `spent`, reading from `source`, with the operation's total.
fn run(
    transform: Transform,
    policy: &VerificationPolicy,
    mut spent: ChainUsage,
    source: Option<&Arc<dyn StylesheetResources>>,
) -> Result<(String, ChainUsage), TransformError> {
    let document = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    execute_transforms_resuming(
        document.root(),
        TransformData::BorrowedBinary(b"<doc/>"),
        &[transform],
        policy,
        &mut spent,
        source,
    )
    .map(|output| (String::from_utf8(output).expect("UTF-8 output"), spent))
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
        *catalog.last(),
        Some((
            "names.xml".to_owned(),
            StylesheetResourcePurpose::Document,
            resources
                .max_external_resource_bytes
                .min(resources.max_external_resource_total_bytes)
                .min(resources.max_xml_document_bytes),
        ))
    );
}

// A resource is XML input, so the source is offered no more than the
// document size admits even when the external limits admit more: a longer
// resource is not transferred whole, and is refused for its size.
#[test]
fn a_read_is_offered_no_more_than_the_document_size() {
    let long = format!("<names>{}</names>", "<name>a</name>".repeat(140));
    let catalog = Arc::new(Catalog::with("names.xml", &long));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let mut policy = granting(EXTERNAL);
    policy.resources.max_xml_document_bytes = 1000;
    policy.resources.max_external_resource_bytes = 4096;
    policy.resources.max_external_resource_total_bytes = 4096;
    assert!(long.len() > 1000);
    let error = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("the resource is longer than a document can be");
    let offered = catalog.last().as_ref().map(|(_, _, most)| *most);
    assert_eq!(offered, Some(1000), "{error:?}");
    assert!(document_size_refusal(&error), "{error:?}");
}

fn document_size_refusal(error: &TransformError) -> bool {
    matches!(
        error,
        TransformError::Policy(PolicyViolation::ResourceLimit {
            resource: resource_name::XML_DOCUMENT,
            maximum: 1000,
            ..
        })
    )
}

// A failed read is held to the document size it was offered as a found one
// is: past it the resource is refused for its size, not taken as missing;
// a failed read within it leaves the document missing.
#[test]
fn a_failed_read_past_the_document_size_is_refused_for_its_size() {
    let mut policy = granting(EXTERNAL);
    policy.resources.max_xml_document_bytes = 1000;
    policy.resources.max_external_resource_bytes = 4096;
    policy.resources.max_external_resource_total_bytes = 4096;
    let failing = |read: usize| -> Arc<dyn StylesheetResources> {
        Arc::new(Catalog {
            failing: BTreeMap::from([("names.xml".to_owned(), read)]),
            ..Catalog::default()
        })
    };
    let error = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&failing(1001)),
    )
    .expect_err("the failed read passed the document size");
    assert!(document_size_refusal(&error), "{error:?}");
    let (output, usage) = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&failing(1000)),
    )
    .expect("a failed read within the document size leaves it missing");
    assert_eq!(output, serialized("<out/>"));
    assert_eq!(usage.external_resource_bytes, 1000);
}

// A source that refuses after transferring more than it was offered sent a
// resource past the document size: it is refused for its size, as a failed
// read past it is, not taken as the caller's refusal, which would end the
// operation's stylesheet reads.
#[test]
fn a_refusal_past_the_document_size_is_refused_for_its_size() {
    let mut policy = granting(EXTERNAL);
    policy.resources.max_xml_document_bytes = 1000;
    policy.resources.max_external_resource_bytes = 4096;
    policy.resources.max_external_resource_total_bytes = 4096;
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog {
        refuse: true,
        refused_after: 1001,
        ..Catalog::default()
    });
    let mut spent = ChainUsage::default();
    let error = resume(reading("names.xml"), &policy, &mut spent, &source)
        .expect_err("the refused read passed the document size");
    assert!(document_size_refusal(&error), "{error:?}");
    assert_eq!(spent.external_resource_bytes, 1001);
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

/// The chain `transform` over `<doc/>` under `policy` for an operation that
/// has spent `spent`, which becomes the total whether the part succeeds or not.
fn resume(
    transform: Transform,
    policy: &VerificationPolicy,
    spent: &mut ChainUsage,
    source: &Arc<dyn StylesheetResources>,
) -> Result<Vec<u8>, TransformError> {
    let document = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    execute_transforms_resuming(
        document.root(),
        TransformData::BorrowedBinary(b"<doc/>"),
        &[transform],
        policy,
        spent,
        Some(source),
    )
}

// The source serves names.xml, then panics on the next read. A caller that
// catches the panic and goes on with the operation carries the usage the
// part left: what the execution did before the panic stays spent in it (the
// octets read, the parse of names.xml and the XSLT work over it), so the
// resumed part is not handed back the allowance it took. A source that
// panics on its first read leaves the baseline without that work.
#[test]
fn work_before_a_source_panic_stays_in_the_resumed_usage() {
    /// Serves names.xml unless `first` panics, and panics on any other read.
    struct ServesNames {
        first: bool,
    }
    impl StylesheetResources for ServesNames {
        fn read(
            &self,
            uri: &str,
            _purpose: StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<StylesheetResource, StylesheetResourceRefused> {
            assert!(
                !self.first && uri == "names.xml",
                "the source fails on {uri}"
            );
            Ok(StylesheetResource::Found(NAMES.as_bytes().to_vec()))
        }
    }
    let policy = granting(EXTERNAL);
    let unwound_usage = |first| {
        let stylesheet = Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:copy-of select="document('names.xml')//name"/><xsl:value-of select="count(document('other.xml'))"/></out></xsl:template></xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        );
        let source: Arc<dyn StylesheetResources> = Arc::new(ServesNames { first });
        let mut spent = ChainUsage::default();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resume(stylesheet, &policy, &mut spent, &source).map(drop)
        }));
        assert!(unwound.is_err(), "the source panicked");
        spent
    };
    let baseline = unwound_usage(true);
    let spent = unwound_usage(false);
    assert_eq!(baseline.external_resource_bytes, 0);
    assert_eq!(spent.external_resource_bytes, NAMES.len());
    assert!(
        spent.xml_parse_work_bytes >= baseline.xml_parse_work_bytes + NAMES.len(),
        "names.xml's parse stays spent: {} after {}",
        spent.xml_parse_work_bytes,
        baseline.xml_parse_work_bytes
    );
    assert!(
        spent.xslt.work() > baseline.xslt.work(),
        "the XSLT work over names.xml stays spent: {:?} after {:?}",
        spent.xslt,
        baseline.xslt
    );
}

// The same while compiling: the source serves module.xsl, then panics on the
// next include. The parse of module.xsl stays spent in the usage the caller
// resumes with, beyond a source that panics on its first include.
#[test]
fn compile_work_before_a_source_panic_stays_in_the_resumed_usage() {
    const MODULE: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template name="m"><m/></xsl:template></xsl:stylesheet>"#;
    /// Serves module.xsl unless `first` panics, and panics on any other read.
    struct ServesModule {
        first: bool,
    }
    impl StylesheetResources for ServesModule {
        fn read(
            &self,
            uri: &str,
            _purpose: StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<StylesheetResource, StylesheetResourceRefused> {
            assert!(
                !self.first && uri == "module.xsl",
                "the source fails on {uri}"
            );
            Ok(StylesheetResource::Found(MODULE.as_bytes().to_vec()))
        }
    }
    let policy = granting(EXTERNAL);
    let unwound_usage = |first| {
        let stylesheet = Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="module.xsl"/><xsl:include href="other.xsl"/><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        );
        let source: Arc<dyn StylesheetResources> = Arc::new(ServesModule { first });
        let mut spent = ChainUsage::default();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resume(stylesheet, &policy, &mut spent, &source).map(drop)
        }));
        assert!(unwound.is_err(), "the source panicked");
        spent
    };
    let baseline = unwound_usage(true);
    let spent = unwound_usage(false);
    assert_eq!(spent.external_resource_bytes, MODULE.len());
    assert!(
        spent.xml_parse_work_bytes >= baseline.xml_parse_work_bytes + MODULE.len(),
        "module.xsl's parse stays spent: {} after {}",
        spent.xml_parse_work_bytes,
        baseline.xml_parse_work_bytes
    );
}

// A source that refuses after transferring octets has them spent as a failed
// read's are: the refusal stays the caller's, and the usage the operation
// carries on with counts them, so a later read gets only what remains.
#[test]
fn octets_a_refused_read_transferred_are_spent() {
    let catalog = Arc::new(Catalog {
        refuse: true,
        refused_after: 5,
        ..Catalog::with("names.xml", NAMES)
    });
    let source: Arc<dyn StylesheetResources> = catalog;
    let policy = granting(EXTERNAL);
    let mut spent = ChainUsage::default();
    let error = resume(reading("names.xml"), &policy, &mut spent, &source)
        .expect_err("the read is refused");
    assert_eq!(
        uri_refusal(&error),
        Some("the caller refused the stylesheet resource")
    );
    assert_eq!(spent.external_resource_bytes, 5);
}

// A caller's refusal ends the operation's stylesheet reads across the parts
// it runs in: a part resumed after it reports the same refusal and does not
// ask the source again, as one call running both stylesheets would.
#[test]
fn a_refusal_carries_into_a_resumed_part() {
    // The resumed part reads another resource the source would serve, so
    // a refusal remembered for the refused URI alone would let it through.
    let mut catalog = Catalog {
        refused: Some("names.xml".to_owned()),
        ..Catalog::with("names.xml", NAMES)
    };
    catalog
        .resources
        .insert("other.xml".to_owned(), NAMES.as_bytes().to_vec());
    let catalog = Arc::new(catalog);
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let policy = granting(EXTERNAL);
    let mut spent = ChainUsage::default();
    resume(reading("names.xml"), &policy, &mut spent, &source).expect_err("the read is refused");
    let error = resume(reading("other.xml"), &policy, &mut spent, &source)
        .expect_err("the resumed part is refused too");
    assert_eq!(
        uri_refusal(&error),
        Some("the caller refused the stylesheet resource")
    );
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 1);
}

// A resource-limit refusal ends the operation's reads across its parts too:
// the resumed part reports the first refusal without reading.
#[test]
fn a_limit_refusal_carries_into_a_resumed_part() {
    // The resumed part reads a resource within every limit, so only the
    // operation's ended reads refuse it.
    let mut catalog = Catalog::with("names.xml", NAMES);
    catalog
        .resources
        .insert("short.xml".to_owned(), b"<names/>".to_vec());
    let catalog = Arc::new(catalog);
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = NAMES.len() - 1;
    let mut spent = ChainUsage::default();
    let first = resume(reading("names.xml"), &policy, &mut spent, &source)
        .expect_err("the resource is past the limit");
    let resumed = resume(reading("short.xml"), &policy, &mut spent, &source)
        .expect_err("the resumed part is refused too");
    assert_eq!(resumed.to_string(), first.to_string());
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 1);
}

// The octets a read transferred past what the operation could take are spent:
// the refusal ends the operation's reads, the usage reports the octets
// transferred, and the refusal stays the per-resource one.
#[test]
fn an_oversized_reads_octets_are_spent() {
    let limit = 16;
    let catalog = Arc::new(Catalog {
        failing: BTreeMap::from([("names.xml".to_owned(), limit + 1)]),
        ..Catalog::default()
    });
    let source: Arc<dyn StylesheetResources> = catalog;
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = limit;
    let mut spent = ChainUsage::default();
    let error = resume(reading("names.xml"), &policy, &mut spent, &source)
        .expect_err("the read is past the limit");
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
    assert_eq!(spent.external_resource_bytes, limit + 1);
    assert!(spent.reads_ended.limit().is_some());
}

// The nodes a fragment selects in an external resource keep the resource's
// URI as their base (XML Base section 4.2): a document() relative to one of
// them resolves beside the resource, as it does for the whole resource's
// octets, so a grant of remote locations alone admits the read.
#[test]
fn a_fragments_nodes_keep_their_resources_base() {
    let catalog = Arc::new(Catalog::with(
        "https://example.test/payload/side.xml",
        NAMES,
    ));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let resources = BTreeMap::from([(
        "https://example.test/payload/doc.xml".to_owned(),
        br#"<doc><selected xml:id="id"/></doc>"#.to_vec(),
    )]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver = crate::xmldsig::uri::UriReferenceResolver::new(&host)
        .with_external_resources(&resources)
        .with_external_resource_fragments(crate::policy::ExternalResourceFragments::Dereference);
    let data = resolver
        .dereference("https://example.test/payload/doc.xml#id")
        .expect("the fragment of the resource");
    let stylesheet = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:copy-of select="document('side.xml', /*)//name"/></out></xsl:template></xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let mut policy = granting(UriTypeSet::NONE.with_external_locations(false, true));
    policy.uris.references = UriTypeSet::ALL;
    let output = execute_transforms_resuming(
        host.root(),
        data,
        &[stylesheet],
        &policy,
        &mut ChainUsage::default(),
        Some(&source),
    )
    .expect("side.xml is read beside doc.xml");
    assert_eq!(
        String::from_utf8(output).expect("UTF-8 output"),
        serialized("<out><name>a</name><name>b</name></out>")
    );
}

// A whole external resource parsed into a node set for an XPath transform
// keeps its URI as its base: the stylesheet after it resolves a document()
// relative to one of its nodes beside the resource, as it does over the
// resource's octets.
#[test]
fn a_resource_parsed_for_xpath_keeps_its_base() {
    let catalog = Arc::new(Catalog::with(
        "https://example.test/payload/side.xml",
        NAMES,
    ));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let resources = BTreeMap::from([(
        "https://example.test/payload/doc.xml".to_owned(),
        b"<doc/>".to_vec(),
    )]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver
        .dereference("https://example.test/payload/doc.xml")
        .expect("the resource");
    let stylesheet = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><out><xsl:copy-of select="document('side.xml', /*)//name"/></out></xsl:template></xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let mut policy = granting(UriTypeSet::NONE.with_external_locations(false, true));
    policy.uris.references = UriTypeSet::ALL;
    let output = execute_transforms_resuming(
        host.root(),
        data,
        &[
            Transform::XPath(crate::xmldsig::XPathExpression::new("true()")),
            stylesheet,
        ],
        &policy,
        &mut ChainUsage::default(),
        Some(&source),
    )
    .expect("side.xml is read beside doc.xml");
    assert_eq!(
        String::from_utf8(output).expect("UTF-8 output"),
        serialized("<out><name>a</name><name>b</name></out>")
    );
}

// A chain over a dereferenced input starts from the resolver's usage, so the
// input and the stylesheet's reads share the aggregate total: one octet short
// of both refuses the stylesheet's read.
#[test]
fn a_dereferenced_input_counts_toward_the_stylesheets_total() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let input = b"<doc/>".to_vec();
    let resources = BTreeMap::from([("doc.xml".to_owned(), input.clone())]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver.dereference("doc.xml").expect("the resource");
    let mut spent = resolver.chain_usage();
    assert_eq!(spent.external_resource_bytes, input.len());
    let mut policy = granting(EXTERNAL);
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_external_resource_total_bytes = input.len() + NAMES.len() - 1;
    let error = execute_transforms_resuming(
        host.root(),
        data,
        &[reading("names.xml")],
        &policy,
        &mut spent,
        Some(&source),
    )
    .expect_err("the input and the read exceed the total");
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
}

// A supplied resource the resolver has not read yet stays reserved in the
// usage a chain resumes from: the stylesheet's read gets what the input and
// that reservation leave, as it would in the operation the resolver serves,
// so the reserved resource still fits the total when it is read later.
#[test]
fn a_resumed_chain_keeps_the_resolvers_reservation() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let input = b"<doc/>".to_vec();
    let other = vec![b' '; 6];
    let resources = BTreeMap::from([
        ("doc.xml".to_owned(), input.clone()),
        ("other.xml".to_owned(), other.clone()),
    ]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver.dereference("doc.xml").expect("the resource");
    let mut spent = resolver.chain_usage();
    assert_eq!(spent.external_resource_bytes, input.len());
    let mut policy = granting(EXTERNAL);
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_external_resource_total_bytes =
        input.len() + other.len() + NAMES.len() - 1;
    let error = execute_transforms_resuming(
        host.root(),
        data,
        &[reading("names.xml")],
        &policy,
        &mut spent,
        Some(&source),
    )
    .expect_err("the input, the reservation and the read exceed the total");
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
}

// The reservation a resumed chain keeps is the resolver's own, resource by
// resource: a stylesheet reading a supplied resource the resolver has not
// read yet takes that resource's own reserved room, so the input and the
// resource fit a total of exactly both.
#[test]
fn a_resumed_chain_reads_a_reserved_resource_in_its_own_room() {
    let names = NAMES.as_bytes().to_vec();
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let input = b"<doc/>".to_vec();
    let resources = BTreeMap::from([
        ("doc.xml".to_owned(), input.clone()),
        ("names.xml".to_owned(), names.clone()),
    ]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver.dereference("doc.xml").expect("the resource");
    let mut spent = resolver.chain_usage();
    let mut policy = granting(EXTERNAL);
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_external_resource_total_bytes = input.len() + names.len();
    let output = execute_transforms_resuming(
        host.root(),
        data,
        &[reading("names.xml")],
        &policy,
        &mut spent,
        Some(&source),
    )
    .expect("the input and the reserved resource fit the total");
    assert_eq!(
        String::from_utf8(output).expect("UTF-8 output"),
        serialized("<out><name>a</name><name>b</name></out>")
    );
    assert_eq!(spent.external_resource_bytes, input.len() + names.len());
}

// The usage a chain resumes from is one point in time: a read the resolver
// makes after handing it over is not part of the chain, and releasing that
// resource's reservation there does not give the chain room the input and
// the reservation held when the usage was taken.
#[test]
fn a_resolver_read_after_the_handoff_gives_the_chain_no_room() {
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let input = b"<doc/>".to_vec();
    let other = vec![b' '; 6];
    let resources = BTreeMap::from([
        ("doc.xml".to_owned(), input.clone()),
        ("other.xml".to_owned(), other.clone()),
    ]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver.dereference("doc.xml").expect("the resource");
    let mut spent = resolver.chain_usage();
    resolver
        .dereference("other.xml")
        .expect("the resolver reads on");
    let mut policy = granting(EXTERNAL);
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_external_resource_total_bytes =
        input.len() + other.len() + NAMES.len() - 1;
    let error = execute_transforms_resuming(
        host.root(),
        data,
        &[reading("names.xml")],
        &policy,
        &mut spent,
        Some(&source),
    )
    .expect_err("the handed-over usage still holds other.xml's room");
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
}

// A stylesheet reading a reserved resource takes its own room and no other's:
// with another resource still reserved, a total one octet short of the input,
// both resources and nothing more refuses the read, and the exact total
// admits it.
#[test]
fn a_reserved_read_leaves_its_siblings_room() {
    let names = NAMES.as_bytes().to_vec();
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog::with("names.xml", NAMES));
    let input = b"<doc/>".to_vec();
    let other = vec![b' '; 6];
    let resources = BTreeMap::from([
        ("doc.xml".to_owned(), input.clone()),
        ("names.xml".to_owned(), names.clone()),
        ("other.xml".to_owned(), other.clone()),
    ]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let total = input.len() + names.len() + other.len();
    for (limit, fits) in [(total - 1, false), (total, true)] {
        let resolver = crate::xmldsig::uri::UriReferenceResolver::new(&host)
            .with_external_resources(&resources);
        let data = resolver.dereference("doc.xml").expect("the resource");
        let mut spent = resolver.chain_usage();
        let mut policy = granting(EXTERNAL);
        policy.uris.references = UriTypeSet::ALL;
        policy.resources.max_external_resource_total_bytes = limit;
        let outcome = execute_transforms_resuming(
            host.root(),
            data,
            &[reading("names.xml")],
            &policy,
            &mut spent,
            Some(&source),
        );
        assert_eq!(outcome.is_ok(), fits, "total {limit}: {:?}", outcome.err());
    }
}

// A failed read of a reserved resource releases nothing, so its reservation
// stays beside the octets it transferred: with the input and the resource
// filling the total, two octets of a failed read leave the reservation
// uncovered, which the aggregate limit refuses rather than reporting the
// resource missing.
#[test]
fn a_failed_read_of_a_reserved_resource_keeps_its_reservation_covered() {
    let names = NAMES.as_bytes().to_vec();
    let mut catalog = Catalog::default();
    catalog.failing.insert("names.xml".to_owned(), 2);
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog);
    let input = b"<doc/>".to_vec();
    let resources = BTreeMap::from([
        ("doc.xml".to_owned(), input.clone()),
        ("names.xml".to_owned(), names.clone()),
    ]);
    let host = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let resolver =
        crate::xmldsig::uri::UriReferenceResolver::new(&host).with_external_resources(&resources);
    let data = resolver.dereference("doc.xml").expect("the resource");
    let mut spent = resolver.chain_usage();
    let mut policy = granting(EXTERNAL);
    policy.uris.references = UriTypeSet::ALL;
    policy.resources.max_external_resource_total_bytes = input.len() + names.len();
    let error = execute_transforms_resuming(
        host.root(),
        data,
        &[reading("names.xml")],
        &policy,
        &mut spent,
        Some(&source),
    )
    .expect_err("the failed read and the reservation exceed the total");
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
    assert!(spent.reads_ended.limit().is_some());
}

// The resource check's parser and its storage passes take one count of the
// offered work: a parser charge the passes left no room for is refused before
// it runs, and takes nothing, rather than refused only once both have run.
#[test]
fn the_checks_parser_and_passes_share_one_count() {
    use structured_asn1::memory::{Memory, MemoryAccount};
    let memory = Memory::new(Arc::new(MemoryAccount::new(usize::MAX, 10)));
    let budget = crate::document::XmlParseWorkBudget::within_shared(100, 10, memory.clone());
    memory.charge_work(6).expect("a pass within the offer");
    // The refusal names the operation's whole count past its maximum: the
    // ninety it spent before the offer, the six the passes took and the five
    // refused.
    assert_eq!(
        budget.charge_policy(5),
        Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: resource_name::XML_PARSE_WORK_BYTES,
            maximum: 100,
            actual: 101,
        }),
        "six and five are past ten"
    );
    assert_eq!(memory.work_used(), 6);
    let memory = Memory::new(Arc::new(MemoryAccount::new(usize::MAX, 10)));
    let budget = crate::document::XmlParseWorkBudget::within_shared(100, 10, memory.clone());
    budget.charge(4).expect("a parser charge within the offer");
    assert!(
        memory.charge_work(7).is_err(),
        "four and seven are past ten"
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
        catalog.last().as_ref().map(|(_, purpose, _)| *purpose),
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

// A read that fills the total exactly is taken; the next resource is refused
// for the total before the source is asked for it, since nothing remains for
// it to give.
#[test]
fn nothing_is_asked_for_once_the_total_is_spent() {
    let mut catalog = Catalog::with("a.xml", NAMES);
    catalog
        .resources
        .insert("b.xml".to_owned(), NAMES.as_bytes().to_vec());
    let catalog = Arc::new(catalog);
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_total_bytes = NAMES.len();
    let both = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
                 <xsl:template match="/"><out><xsl:copy-of select="document('a.xml')//name"/><xsl:copy-of select="document('b.xml')//name"/></out></xsl:template>
               </xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let error = run(both, &policy, ChainUsage::default(), Some(&source))
        .expect_err("the second resource is past the total");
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
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 1);
}

// A read refused because nothing remains of the total transferred nothing:
// it is the total's refusal, even when the per-resource limit is as small,
// and a later lookup repeats that limit.
#[test]
fn a_read_never_asked_for_is_refused_for_the_total() {
    let catalog = Arc::new(Catalog::with("names.xml", NAMES));
    let source: Arc<dyn StylesheetResources> = catalog.clone();
    let mut policy = granting(EXTERNAL);
    policy.resources.max_external_resource_bytes = 0;
    policy.resources.max_external_resource_total_bytes = 0;
    let error = run(
        reading("names.xml"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("nothing remains of the total");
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
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 0);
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
        catalog.last().as_ref().map(|(_, _, most)| *most),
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

// Modules that grow when they are decoded are held to the document size each
// and to the external total by their octets: three ISO-8859-1 modules whose
// decoded text together passes the document size plus the total, though each
// fits both, still compile.
#[test]
fn transcoded_modules_are_held_to_their_octets_and_document_size() {
    let padding = "\u{e9}".repeat(1000);
    let module = |name: &str| -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><!--{padding}--><xsl:template name="{name}"/></xsl:stylesheet>"#
        )
        .chars()
        .map(|character| u8::try_from(u32::from(character)).expect("a Latin-1 character"))
        .collect()
    };
    let modules: BTreeMap<String, Vec<u8>> = ["a", "b", "c"]
        .into_iter()
        .map(|name| (format!("{name}.xsl"), module(name)))
        .collect();
    let octets: usize = modules.values().map(Vec::len).sum();
    let source: Arc<dyn StylesheetResources> = Arc::new(Catalog {
        resources: modules,
        ..Catalog::default()
    });
    let principal = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="a.xsl"/><xsl:include href="b.xsl"/><xsl:include href="c.xsl"/><xsl:template match="/"><out/></xsl:template></xsl:stylesheet>"#;
    let mut policy = granting(EXTERNAL);
    policy.resources.max_xml_document_bytes = 2 * padding.chars().count() + 400;
    policy.resources.max_external_resource_total_bytes = octets;
    let including = Transform::Xslt(XsltStylesheet::new(principal).expect("a valid stylesheet"));
    let (output, usage) = run(including, &policy, ChainUsage::default(), Some(&source))
        .expect("each module fits the document size and together the total");
    assert_eq!(output, serialized("<out/>"));
    assert_eq!(usage.external_resource_bytes, octets);
}

// The operation's XML Base limits bound every xml:base the engine resolves:
// a stylesheet resolving two xml:base components to name its module is
// refused under a one-component limit, as is a transform input whose
// elements nest two, with the policy's own XML Base refusal.
#[test]
fn xml_bases_inside_xslt_documents_follow_the_operations_limits() {
    let module = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><imported/></xsl:template></xsl:stylesheet>"#;
    let source: Arc<dyn StylesheetResources> =
        Arc::new(Catalog::with("https://example.org/a/b/module.xsl", module));
    let including = || {
        Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xml:base="https://example.org/a/"><xsl:include xml:base="b/" href="module.xsl"/></xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        )
    };
    let components = |error: &TransformError| {
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_BASE_COMPONENTS,
                ..
            })
        )
    };
    let policy = granting(EXTERNAL);
    let (output, _) = run(including(), &policy, ChainUsage::default(), Some(&source))
        .expect("the default limits admit two components");
    assert_eq!(output, serialized("<imported/>"));
    let mut narrow = granting(EXTERNAL);
    narrow.resources.max_xml_base_components = 1;
    let error = run(including(), &narrow, ChainUsage::default(), Some(&source))
        .expect_err("two components are past the limit");
    assert!(components(&error), "{error:?}");
    // The module's base is refused before the module is asked for: the source
    // is never called, so one without the module does not turn the refusal
    // into an unavailable module.
    let catalog = Arc::new(Catalog::with("other.xsl", module));
    let empty: Arc<dyn StylesheetResources> = catalog.clone();
    let error = run(including(), &narrow, ChainUsage::default(), Some(&empty))
        .expect_err("two components are past the limit");
    assert!(components(&error), "{error:?}");
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 0);

    // The transform input's own xml:base values follow the same limit.
    let document = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let error = crate::xmldsig::transforms::execute_transforms_resuming(
        document.root(),
        crate::xmldsig::types::TransformData::BorrowedBinary(
            br#"<doc xml:base="https://example.org/a/"><item xml:base="b/"/></doc>"#,
        ),
        &[reading("names.xml")],
        &narrow,
        &mut ChainUsage::default(),
        None,
    )
    .expect_err("the input nests two components");
    assert!(components(&error), "{error:?}");
}

// The XML Base bytes a chain resolved come back with its usage, so a chain
// split into two calls is refused where the same chain in one call is: under
// a byte limit one stylesheet's resolution fits and two do not.
#[test]
fn a_split_chain_carries_its_xml_base_bytes() {
    let module = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><imported/></xsl:template></xsl:stylesheet>"#;
    let source: Arc<dyn StylesheetResources> =
        Arc::new(Catalog::with("https://example.org/a/b/module.xsl", module));
    let including = || {
        Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xml:base="https://example.org/a/"><xsl:include xml:base="b/" href="module.xsl"/></xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        )
    };
    let (_, once) = run(
        including(),
        &granting(EXTERNAL),
        ChainUsage::default(),
        Some(&source),
    )
    .expect("the default limits admit the resolution");
    let resolved = once.xml_base_bytes;
    assert!(resolved > 0, "the stylesheet resolves xml:base");
    let mut narrow = granting(EXTERNAL);
    narrow.resources.max_xml_base_resolution_bytes = resolved + resolved / 2;
    let bytes = |error: &TransformError| {
        matches!(
            error,
            TransformError::Policy(PolicyViolation::ResourceLimit {
                resource: resource_name::XML_BASE_RESOLUTION_BYTES,
                ..
            })
        )
    };
    let document = crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
    let whole = crate::xmldsig::transforms::execute_transforms_resuming(
        document.root(),
        crate::xmldsig::types::TransformData::BorrowedBinary(b"<in/>"),
        &[including(), including()],
        &narrow,
        &mut ChainUsage::default(),
        Some(&source),
    )
    .expect_err("two resolutions are past the limit in one call");
    assert!(bytes(&whole), "{whole:?}");
    let (_, first) = run(including(), &narrow, ChainUsage::default(), Some(&source))
        .expect("one resolution fits");
    let split = run(including(), &narrow, first, Some(&source))
        .expect_err("two resolutions are past the limit across two calls");
    assert!(bytes(&split), "{split:?}");
}

// A part that fails after its stylesheet read and parsed a document leaves
// what it spent in `spent`, so the operation's later parts count it: a
// failed part does not hand its allowance back. The same stylesheet over a
// missing resource stops at the same point, so the difference in parse work
// is the read resource's alone, not the stylesheet's own parse.
#[test]
fn a_failed_part_reports_what_it_spent() {
    let stopped = |source: Catalog| {
        let source: Arc<dyn StylesheetResources> = Arc::new(source);
        let stopping = Transform::Xslt(
            XsltStylesheet::new(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:if test="count(document('https://example.org/names.xml')//name) >= 0"><xsl:message terminate="yes">stop</xsl:message></xsl:if></xsl:template></xsl:stylesheet>"#,
            )
            .expect("a valid stylesheet"),
        );
        let document =
            crate::xml::dom::Document::parse("<Transform/>").expect("a transform element");
        let mut spent = ChainUsage::default();
        execute_transforms_resuming(
            document.root(),
            TransformData::BorrowedBinary(b"<doc/>"),
            &[stopping],
            &granting(EXTERNAL),
            &mut spent,
            Some(&source),
        )
        .expect_err("the stylesheet stops");
        spent
    };
    let found = stopped(Catalog::with("https://example.org/names.xml", NAMES));
    let missing = stopped(Catalog::default());
    assert_eq!(found.external_resource_bytes, NAMES.len());
    assert_eq!(missing.external_resource_bytes, 0);
    assert!(
        found.xml_parse_work_bytes >= missing.xml_parse_work_bytes + NAMES.len(),
        "{} against {}",
        found.xml_parse_work_bytes,
        missing.xml_parse_work_bytes
    );
    assert!(found.xslt.work() > 0, "{}", found.xslt.work());
}

// A literal result element's own xml:base is a component of every base
// resolved beneath it: under a one-component limit, an xml:base an
// instruction adds inside that element is the second one and is refused.
#[test]
fn a_literal_elements_base_counts_toward_the_limit_beneath_it() {
    let nesting = |inner: &str| {
        Transform::Xslt(
            XsltStylesheet::new(format!(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><outer xml:base="https://example.org/a/"><xsl:element name="inner">{inner}</xsl:element></outer></xsl:template></xsl:stylesheet>"#
            ))
            .expect("a valid stylesheet"),
        )
    };
    let added = r#"<xsl:attribute name="xml:base">b/</xsl:attribute>"#;
    let mut narrow = VerificationPolicy::default();
    narrow.resources.max_xml_base_components = 1;
    run(nesting(""), &narrow, ChainUsage::default(), None)
        .expect("one component is within the limit");
    let error = run(nesting(added), &narrow, ChainUsage::default(), None)
        .expect_err("the instruction's xml:base is the second component");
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

// An xml:base refining a result element's base continues the values its
// creating instruction's static base was resolved from, wherever the element
// sits in the result (XSLT 1.0 section 3.2): under a one-component limit a
// computed xml:base on an element created under a template's xml:base is the
// second, while one with nothing inherited is the first.
// A second xml:base attribute on one element replaces the first: it refines
// the base the creating instruction gave the element, as the first did, so it
// is one component again, not one more than the value it replaces.
#[test]
fn a_replaced_computed_base_refines_the_instructions_base() {
    let transform = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:element name="out"><xsl:attribute name="xml:base">a/</xsl:attribute><xsl:attribute name="xml:base">b/</xsl:attribute></xsl:element></xsl:template></xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let mut narrow = VerificationPolicy::default();
    narrow.resources.max_xml_base_components = 1;
    let (output, _) = run(transform, &narrow, ChainUsage::default(), None)
        .expect("each xml:base is one component over nothing inherited");
    assert_eq!(output, serialized(r#"<out xml:base="b/"/>"#));
}

// An attribute set and a literal element writing xml:base write the same
// attribute: the set's value refines the base the element is created under,
// not the element's own declaration, and the literal value replaces it. One
// component suffices for both.
#[test]
fn an_attribute_sets_base_refines_the_base_before_the_literal_one() {
    let transform = Transform::Xslt(
        XsltStylesheet::new(
            r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:attribute-set name="s"><xsl:attribute name="xml:base">set/</xsl:attribute></xsl:attribute-set><xsl:template match="/"><out xml:base="sub/" xsl:use-attribute-sets="s"/></xsl:template></xsl:stylesheet>"#,
        )
        .expect("a valid stylesheet"),
    );
    let mut narrow = VerificationPolicy::default();
    narrow.resources.max_xml_base_components = 1;
    let (output, _) = run(transform, &narrow, ChainUsage::default(), None)
        .expect("each xml:base is one component over nothing inherited");
    assert_eq!(output, serialized(r#"<out xml:base="sub/"/>"#));
}

#[test]
fn a_computed_bases_count_continues_its_instructions_base() {
    let refining = |template_base: &str| {
        Transform::Xslt(
            XsltStylesheet::new(format!(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"{template_base}><xsl:element name="out"><xsl:attribute name="xml:base">b/</xsl:attribute></xsl:element></xsl:template></xsl:stylesheet>"#
            ))
            .expect("a valid stylesheet"),
        )
    };
    let mut narrow = VerificationPolicy::default();
    narrow.resources.max_xml_base_components = 1;
    run(refining(""), &narrow, ChainUsage::default(), None)
        .expect("a relative base with nothing inherited is one component");
    let error = run(
        refining(r#" xml:base="https://example.org/a/""#),
        &narrow,
        ChainUsage::default(),
        None,
    )
    .expect_err("the computed xml:base is the second component");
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

// A copied element's own xml:base refines the base URI the copy takes, the
// xsl:copy-of instruction's for a top-level copy: under a one-component limit
// it is the second component when that instruction's base already has one.
#[test]
fn a_copied_bases_count_continues_the_copy_instructions_base() {
    let copying = |instruction_base: &str| {
        Transform::Xslt(
            XsltStylesheet::new(format!(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:copy-of select="document('')/*/*[local-name() = 'item']"{instruction_base}/></xsl:template><item xmlns="urn:items" xml:base="b/"/></xsl:stylesheet>"#
            ))
            .expect("a valid stylesheet"),
        )
    };
    let mut narrow = VerificationPolicy::default();
    narrow.resources.max_xml_base_components = 1;
    run(copying(""), &narrow, ChainUsage::default(), None)
        .expect("the copied xml:base alone is one component");
    let error = run(
        copying(r#" xml:base="https://example.org/a/""#),
        &narrow,
        ChainUsage::default(),
        None,
    )
    .expect_err("the copied xml:base is the second component");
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

// A supplied resource refused before its source is asked, nothing being left
// of the total, was never read: it keeps its reservation, which the usage
// then still reports beside the others.
#[test]
fn an_unread_refused_resource_keeps_its_reservation() {
    use xml_sec_xslt::Resolver as _;
    let supplied = BTreeMap::from([
        ("b.xml".to_owned(), vec![0; 4]),
        ("c.xml".to_owned(), vec![0; 4]),
    ]);
    let budget = crate::xmldsig::uri::ExternalResourceBudget::with_limits(usize::MAX, usize::MAX);
    budget.reserve_supplied(&supplied);
    let reservation = budget.reservation();
    // What remains of the total is c.xml's reservation alone.
    let catalog = Arc::new(Catalog::with("b.xml", "<b/>"));
    let access = super::Access::new(
        Arc::clone(&catalog) as Arc<dyn StylesheetResources>,
        EXTERNAL,
        (usize::MAX, 4),
        Arc::clone(&reservation),
        super::XmlInput {
            settings: crate::document::DocumentParseSettings::default(),
            maximum: usize::MAX,
        },
    );
    access
        .resolve(document_request(usize::MAX))
        .expect_err("nothing is left for b.xml beside c.xml");
    // The source was never asked: a read discarded after transferring its
    // octets would have been charged.
    assert_eq!(catalog.reads.load(Ordering::SeqCst), 0);
    let held = crate::xmldsig::transforms::SuppliedReservation {
        shared: Some(reservation),
    };
    assert_eq!(held.bytes(), 8);
}

// The source is offered no more than the engine can still hold of the
// resource, even where the external-resource and document limits admit more:
// a longer resource would be refused after its octets were transferred.
#[test]
fn a_source_is_offered_no_more_than_the_engine_can_hold() {
    use xml_sec_xslt::Resolver as _;
    let catalog = Arc::new(Catalog::with("b.xml", "<b/>"));
    let access = super::Access::new(
        Arc::clone(&catalog) as Arc<dyn StylesheetResources>,
        EXTERNAL,
        (usize::MAX, usize::MAX),
        Arc::default(),
        super::XmlInput {
            settings: crate::document::DocumentParseSettings::default(),
            maximum: usize::MAX,
        },
    );
    access
        .resolve(document_request(64))
        .expect("b.xml fits what the engine holds");
    assert_eq!(catalog.last().as_ref().map(|(_, _, most)| *most), Some(64));
}

// A failed read that transferred more than the engine could hold is no miss:
// a document() of it would otherwise select nothing and the transform go on.
// It is refused for the engine's workspace, its octets still charged; a miss
// within the offer still selects nothing.
#[test]
fn a_failed_read_past_what_the_engine_holds_is_refused() {
    use xml_sec_xslt::{BudgetKind, Error, Resolver as _};
    let access = |read| {
        super::Access::new(
            Arc::new(Catalog {
                failing: BTreeMap::from([("b.xml".to_owned(), read)]),
                ..Catalog::default()
            }),
            EXTERNAL,
            (usize::MAX, usize::MAX),
            Arc::default(),
            super::XmlInput {
                settings: crate::document::DocumentParseSettings::default(),
                maximum: usize::MAX,
            },
        )
    };
    let request = document_request(64);
    let past = access(65);
    assert!(
        matches!(
            past.resolve(request),
            Err(Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit: 64,
                actual: 65
            })
        ),
        "a read past the offer is refused"
    );
    assert_eq!(past.taken(), 65);
    assert!(matches!(
        access(64).resolve(request),
        Err(Error::ResourceNotFound { .. })
    ));
}

// Checking a resource holds what it stores within what the engine still has
// of its workspace: the check of a document with many namespace bindings is
// refused with a workspace that only its text fits, and admitted with room.
#[test]
fn a_resource_check_holds_its_storage_in_the_engines_free_workspace() {
    use std::fmt::Write as _;
    use xml_sec_xslt::{Resolver as _, XmlAdmissionLimits};
    let declarations = (0..400).fold(String::new(), |mut out, index| {
        write!(out, r#" xmlns:p{index}="urn:p{index}""#).expect("writing to a string");
        out
    });
    let xml = format!("<names{declarations}><name/></names>");
    let access = super::Access::new(
        Arc::new(Catalog::default()),
        EXTERNAL,
        (usize::MAX, usize::MAX),
        Arc::default(),
        super::XmlInput {
            settings: crate::document::DocumentParseSettings::default(),
            maximum: usize::MAX,
        },
    );
    // A document of the same length with one binding, whose text alone sets
    // the storage its check needs.
    let plain = format!(
        r#"<names a="{}"><name/></names>"#,
        "x".repeat(xml.len() - r#"<names a=""><name/></names>"#.len())
    );
    assert_eq!(plain.len(), xml.len());
    let admit = |xml: &str, owned_bytes| {
        access.admit_xml(
            xml,
            XmlAdmissionLimits {
                parse_work_bytes: usize::MAX,
                owned_bytes,
            },
        )
    };
    let roomy = admit(&xml, 1 << 24);
    assert!(roomy.outcome.is_ok(), "{:?}", roomy.outcome);
    assert!(roomy.usage.parse_work_bytes >= xml.len());
    // The least workspace the plain document's check fits in.
    let (mut refused, mut fits) = (0usize, 1usize << 24);
    while refused + 1 < fits {
        let candidate = refused + (fits - refused) / 2;
        if admit(&plain, candidate).outcome.is_ok() {
            fits = candidate;
        } else {
            refused = candidate;
        }
    }
    // There the bindings' storage is refused for the engine's workspace, as
    // the engine's own storage is, not the text's parser work, and no XML
    // input refusal is recorded.
    let tight = admit(&xml, fits);
    assert!(
        matches!(
            tight.outcome,
            Err(xml_sec_xslt::Error::Budget {
                kind: xml_sec_xslt::BudgetKind::OwnedBytes,
                limit,
                actual,
            }) if limit == fits && actual > fits
        ),
        "the bindings do not fit: {:?}",
        tight.outcome
    );
}

// A document() read the evaluation would skip is never asked for: with a.xml
// found, `or` decides on it and does not read b.xml, so the caller's refusal
// of b.xml cannot fail the transform. A read b.xml's result decides is asked
// for, and its refusal still fails it.
#[test]
fn a_document_read_the_evaluation_skips_is_not_asked_for() {
    let catalog = || Catalog {
        refused: Some("b.xml".to_owned()),
        ..Catalog::with("a.xml", "<a/>")
    };
    let testing = |select: &str| {
        Transform::Xslt(
            XsltStylesheet::new(format!(
                r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="{select}"/></xsl:template></xsl:stylesheet>"#
            ))
            .expect("a valid stylesheet"),
        )
    };
    let policy = granting(EXTERNAL);
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog());
    let (output, _) = run(
        testing("boolean(document('a.xml')/*) or boolean(document('b.xml')/*)"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect("b.xml is not read");
    assert_eq!(output, "true");
    let source: Arc<dyn StylesheetResources> = Arc::new(catalog());
    let error = run(
        testing("boolean(document('a.xml')/none) or boolean(document('b.xml')/*)"),
        &policy,
        ChainUsage::default(),
        Some(&source),
    )
    .expect_err("b.xml decides the value and is refused");
    assert_eq!(
        uri_refusal(&error),
        Some("the caller refused the stylesheet resource"),
        "{error:?}"
    );
}

/// The admission check of `xml` under `settings`, offered `work` parser work.
fn admitted_with(
    xml: &str,
    settings: crate::document::DocumentParseSettings,
    work: usize,
) -> xml_sec_xslt::Reported<(), xml_sec_xslt::ParseUsage> {
    use xml_sec_xslt::{Resolver as _, XmlAdmissionLimits};
    let access = super::Access::new(
        Arc::new(Catalog::default()),
        EXTERNAL,
        (usize::MAX, usize::MAX),
        Arc::default(),
        super::XmlInput {
            settings,
            maximum: usize::MAX,
        },
    );
    access.admit_xml(
        xml,
        XmlAdmissionLimits {
            parse_work_bytes: work,
            owned_bytes: 1 << 24,
        },
    )
}

// Every pass of the check over the text is parser work of the run: the
// storage passes are reported with the parser charge, and together they stay
// within what the engine offered, so a text the parser charge alone fits can
// still be refused for its passes.
#[test]
fn a_resource_checks_storage_passes_are_reported_parser_work() {
    let xml = "<names><name>a</name></names>";
    let settings = crate::document::DocumentParseSettings::default();
    let roomy = admitted_with(xml, settings, usize::MAX);
    assert!(roomy.outcome.is_ok(), "{:?}", roomy.outcome);
    assert!(
        roomy.usage.parse_work_bytes >= 4 * xml.len(),
        "the parser charge and three storage passes: {}",
        roomy.usage.parse_work_bytes
    );
    let tight = admitted_with(xml, settings, 2 * xml.len());
    assert!(
        matches!(
            tight.outcome,
            Err(xml_sec_xslt::Error::Budget {
                kind: xml_sec_xslt::BudgetKind::ParseWorkBytes,
                ..
            })
        ),
        "{:?}",
        tight.outcome
    );
    assert!(tight.usage.parse_work_bytes <= 2 * xml.len());
}

// Refused parser work is not spent: a check refused at its first pass
// reports none, and the refusal is the engine's parse-work limit.
#[test]
fn a_refused_resource_check_reports_only_the_work_it_admitted() {
    let settings = crate::document::DocumentParseSettings {
        allow_dtd: true,
        ..crate::document::DocumentParseSettings::default()
    };
    let checked = admitted_with("<r/>", settings, 3);
    // Under the largest operation maximum the reported count saturates, and
    // the refusal still names a count past the offer.
    assert!(
        matches!(
            checked.outcome,
            Err(xml_sec_xslt::Error::Budget {
                kind: xml_sec_xslt::BudgetKind::ParseWorkBytes,
                limit: 3,
                actual: 4..,
            })
        ),
        "{:?}",
        checked.outcome
    );
    assert_eq!(checked.usage.parse_work_bytes, 0);
}

// A resource refused for its document type declaration is found refused by
// the charged check: with less parser work than the document, the check does
// not run, and the refusal is the work it would need.
#[test]
fn a_document_type_is_found_by_the_charged_resource_check() {
    let xml = "<!DOCTYPE names><names/>";
    let settings = crate::document::DocumentParseSettings::default();
    let refused = admitted_with(xml, settings, usize::MAX);
    assert!(
        matches!(refused.outcome, Err(xml_sec_xslt::Error::Resolver { .. })),
        "{:?}",
        refused.outcome
    );
    assert!(refused.usage.parse_work_bytes >= xml.len());
    let short = admitted_with(xml, settings, xml.len() - 1);
    assert!(
        matches!(
            short.outcome,
            Err(xml_sec_xslt::Error::Budget {
                kind: xml_sec_xslt::BudgetKind::ParseWorkBytes,
                ..
            })
        ),
        "{:?}",
        short.outcome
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
