//! Serves stylesheet imports and `document()` from memory. The engine opens
//! no file and no connection itself: whatever the resolver refuses is absent.
//!
//! ```text
//! cargo run --example resources
//! ```

use std::collections::HashMap;
use std::sync::Arc;
use xml_sec_xslt::{
    AccessDenialReason, CompileBudget, Compiler, Document, ErrorKind, ExecutionBudget,
    ExecutionOptions, Parameters, ResolveRequest, ResolvedResource, Resolver, ResourceAccess,
    ResourceIdentity, Result, Stylesheet,
};

const MAIN: &str = r#"<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:import href="common.xsl"/>
  <xsl:output method="text"/>
  <xsl:template match="/visit">
    <xsl:call-template name="greeting"/>
    <xsl:value-of select="document(@country)/country/@name"/>
  </xsl:template>
</xsl:stylesheet>"#;

const COMMON: &str = r#"<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template name="greeting">Welcome to </xsl:template>
</xsl:stylesheet>"#;

/// The resources this application grants, by the URI a document names them.
struct Granted(HashMap<&'static str, &'static str>);

impl Resolver for Granted {
    // Asked before every use, cached resources and the imports of a compiled
    // stylesheet included, so a grant that ended stops the next run.
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()> {
        let uri = match access {
            ResourceAccess::Request(request) | ResourceAccess::Retained { request, .. } => {
                request.uri
            }
            ResourceAccess::Dependency(identity) => &identity.0,
        };
        if self.0.contains_key(uri) {
            Ok(())
        } else {
            Err(access.denied(AccessDenialReason::NotGranted))
        }
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource> {
        let Some(text) = self.0.get(request.uri) else {
            return Err(ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted));
        };
        Ok(ResolvedResource {
            canonical_uri: format!("memory:{}", request.uri),
            identity: ResourceIdentity(request.uri.into()),
            bytes: text.as_bytes().to_vec(),
            media_type: None,
            encoding: Some("UTF-8".into()),
        })
    }
}

fn run(stylesheet: &Stylesheet, xml: &str, resolver: &Arc<Granted>) -> Result<String> {
    let options = ExecutionOptions {
        budget: ExecutionBudget {
            source_bytes: 64 * 1024,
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
            serialized_bytes: 64 * 1024,
            messages: 10,
            owned_bytes: 4 * 1024 * 1024,
        },
        initial_mode: None,
        initial_template: None,
    };
    let source = Document::parse(xml, None)?;
    let result = stylesheet.execute(&source, &Parameters::new(), Arc::clone(resolver), options)?;
    Ok(String::from_utf8_lossy(&result.serialized.bytes).into_owned())
}

fn main() -> Result<()> {
    let resolver = Arc::new(Granted(HashMap::from([
        ("common.xsl", COMMON),
        ("at.xml", r#"<country name="Austria"/>"#),
    ])));
    // One import, and the same resolver serves it.
    let budget = CompileBudget::new(64 * 1024, 1, 64, 1024 * 1024);
    let stylesheet = Compiler::new(Arc::clone(&resolver), budget).compile(MAIN, None)?;

    let text = run(&stylesheet, r#"<visit country="at.xml"/>"#, &resolver)?;
    println!("{text}");
    assert_eq!(text, "Welcome to Austria");

    // A denied resource ends the transformation instead of reading as empty.
    let refused = run(&stylesheet, r#"<visit country="secret.xml"/>"#, &resolver)
        .expect_err("secret.xml is not granted");
    println!("{refused}");
    assert_eq!(refused.kind(), ErrorKind::Policy);
    Ok(())
}
