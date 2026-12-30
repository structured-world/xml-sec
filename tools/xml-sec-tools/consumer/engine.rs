//! What an application gets from the XSLT engine: the output of a stylesheet
//! with an import and a `document()`, a refused resource, and the exact limit
//! of its output.

use std::sync::Arc;
use xml_sec_xslt::{
    AccessDenialReason, BudgetKind, CompileBudget, Compiler, Document, Error, ErrorKind,
    ExecutionBudget, ExecutionOptions, NoResolver, Parameters, ResolveRequest, ResolvedResource,
    Resolver, ResourceAccess, ResourceIdentity, Result, Stylesheet,
};

/// The document both the engine and a signature transform; its canonical form
/// is its text.
pub const SOURCE: &str = r#"<root><item ID="payload">b</item><item>a</item></root>"#;

/// The stylesheet names each resource with dot segments its resolved URI lacks.
pub const STYLESHEET: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns=""><xsl:import href="./parts/../part.xsl"/><xsl:template match="/"><report total="{count(//item)}"><xsl:call-template name="names"/></report></xsl:template></xsl:stylesheet>"#;

pub const OUTPUT: &str = "<?xml version=\"1.0\"?>\n<report total=\"2\"><name>Ada</name></report>\n";

const PART: &str = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template name="names"><xsl:copy-of select="document('./data/../names.xml')//name"/></xsl:template></xsl:stylesheet>"#;

/// The granted resource at the resolved URI `uri`.
pub fn resource(uri: &str) -> Option<&'static str> {
    match uri {
        "part.xsl" => Some(PART),
        "names.xml" => Some("<names><name>Ada</name></names>"),
        _ => None,
    }
}

struct Granted;

impl Resolver for Granted {
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()> {
        let uri = match access {
            ResourceAccess::Request(request) | ResourceAccess::Retained { request, .. } => {
                request.resolved_uri()
            }
            ResourceAccess::Dependency(identity) => identity.0.clone(),
        };
        match resource(&uri) {
            Some(_) => Ok(()),
            None => Err(access.denied(AccessDenialReason::NotGranted)),
        }
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource> {
        let uri = request.resolved_uri();
        let Some(text) = resource(&uri) else {
            return Err(ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted));
        };
        Ok(ResolvedResource {
            canonical_uri: uri.clone(),
            identity: ResourceIdentity(uri),
            bytes: text.as_bytes().to_vec(),
            media_type: None,
            encoding: Some("UTF-8".into()),
        })
    }
}

fn execute(stylesheet: &Stylesheet, serialized_bytes: usize) -> Result<Vec<u8>> {
    let options = ExecutionOptions {
        budget: ExecutionBudget {
            source_bytes: 1024,
            external_documents: 1,
            recursion_depth: 64,
            xpath_evaluations: 1_000,
            xpath_operations: 100_000,
            extension_operations: 0,
            pattern_evaluations: 1_000,
            template_applications: 100,
            sort_comparisons: 0,
            key_entries: 0,
            result_nodes: 1_000,
            serialized_bytes,
            messages: 0,
            owned_bytes: 4 * 1024 * 1024,
        },
        initial_mode: None,
        initial_template: None,
    };
    let source = Document::parse(SOURCE, None)?;
    let result = stylesheet.execute(&source, &Parameters::new(), Arc::new(Granted), options)?;
    Ok(result.serialized.bytes)
}

pub fn check() {
    let budget = CompileBudget::new(64 * 1024, 1, 64, 1024 * 1024);
    let stylesheet = Compiler::new(Arc::new(Granted), budget)
        .compile(STYLESHEET, None)
        .expect("the import is granted");
    let output = execute(&stylesheet, OUTPUT.len()).expect("the output fits its limit exactly");
    assert_eq!(String::from_utf8_lossy(&output), OUTPUT);

    let limit = OUTPUT.len() - 1;
    let refused = execute(&stylesheet, limit).expect_err("the output is one byte too long");
    assert!(
        matches!(
            refused,
            Error::Budget { kind: BudgetKind::SerializedBytes, limit: at, .. } if at == limit
        ),
        "{refused:?}"
    );

    let refused = Compiler::new(Arc::new(NoResolver), budget)
        .compile(STYLESHEET, None)
        .map(drop)
        .expect_err("nothing is granted");
    assert_eq!(refused.kind(), ErrorKind::Policy);
}
