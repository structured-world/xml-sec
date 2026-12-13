//! A stylesheet's reads through the operation's source, on the public path of
//! a standalone chain.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::policy::{PolicyViolation, VerificationPolicy, resource_name};
use crate::xmldsig::transforms::{
    ChainUsage, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
    Transform, XsltStylesheet, execute_transforms_resuming,
};
use crate::xmldsig::types::TransformData;
use crate::xmldsig::{ExternalUriLocation, TransformError, UriTypeSet};

/// A source over a map of resources that records every read.
#[derive(Default)]
struct Catalog {
    resources: BTreeMap<String, Vec<u8>>,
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
    ) -> Result<Option<Vec<u8>>, StylesheetResourceRefused> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().expect("the catalog's own record") =
            Some((uri.to_owned(), purpose, most));
        if self.refuse {
            return Err(StylesheetResourceRefused);
        }
        Ok(self.resources.get(uri).cloned())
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
