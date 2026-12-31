//! The public contract an application relies on, through the crate's own API
//! and nothing else. These tests ship in the package and run from its archive.

use std::collections::HashMap;
use std::sync::Arc;
use xml_sec_xslt::{
    AccessDenialReason, BudgetKind, CompileBudget, Compiler, Document, Error, ErrorKind,
    ExecutionBudget, ExecutionOptions, ExpandedName, NoResolver, Parameters, ResolveRequest,
    ResolvedResource, Resolver, ResourceAccess, ResourceIdentity, Result, Stylesheet,
    TransformResult, Value,
};

const BUDGET: ExecutionBudget = ExecutionBudget {
    source_bytes: 64 * 1024,
    external_documents: 4,
    recursion_depth: 32,
    xpath_evaluations: 10_000,
    xpath_operations: 1_000_000,
    extension_operations: 10_000,
    pattern_evaluations: 10_000,
    template_applications: 1_000,
    sort_comparisons: 10_000,
    key_entries: 1_000,
    result_nodes: 10_000,
    serialized_bytes: 64 * 1024,
    messages: 10,
    owned_bytes: 8 * 1024 * 1024,
};

/// Grants exactly the resources it holds.
struct Memory(HashMap<&'static str, String>);

impl Resolver for Memory {
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()> {
        let uri = match access {
            ResourceAccess::Request(request) | ResourceAccess::Retained { request, .. } => {
                request.uri
            }
            ResourceAccess::Dependency(identity) => &identity.0,
        };
        if self.0.contains_key(uri) {
            return Ok(());
        }
        Err(access.denied(AccessDenialReason::NotGranted))
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource> {
        let Some(text) = self.0.get(request.uri) else {
            return Err(ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted));
        };
        Ok(ResolvedResource {
            canonical_uri: request.uri.into(),
            identity: ResourceIdentity(request.uri.into()),
            bytes: text.clone().into_bytes(),
            media_type: None,
            encoding: Some("UTF-8".into()),
        })
    }
}

fn sheet(content: &str) -> String {
    format!(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">{content}</xsl:stylesheet>"#
    )
}

fn compile_with<R: Resolver + 'static>(content: &str, resolver: Arc<R>) -> Result<Stylesheet> {
    let budget = CompileBudget::new(64 * 1024, 4, 32, 1024 * 1024);
    Compiler::new(resolver, budget).compile(&sheet(content), None)
}

fn compile(content: &str) -> Result<Stylesheet> {
    compile_with(content, Arc::new(NoResolver))
}

fn options(budget: ExecutionBudget) -> ExecutionOptions {
    ExecutionOptions {
        budget,
        initial_mode: None,
        initial_template: None,
    }
}

fn execute(stylesheet: &Stylesheet, xml: &str, budget: ExecutionBudget) -> Result<TransformResult> {
    let source = Document::parse(xml, None)?;
    let resolver = Arc::new(NoResolver);
    stylesheet.execute(&source, &Parameters::new(), resolver, options(budget))
}

fn text(result: &TransformResult) -> &str {
    std::str::from_utf8(&result.serialized.bytes).expect("the output is UTF-8")
}

#[test]
fn one_stylesheet_serves_concurrent_transformations() {
    // Each thread passes its own source and parameter: a run must see neither
    // another run's bindings nor its result.
    let stylesheet = Arc::new(
        compile(
            r#"<xsl:output method="text"/><xsl:param name="n"/>
               <xsl:template match="/"><xsl:value-of select="$n * count(//i)"/></xsl:template>"#,
        )
        .expect("the stylesheet compiles"),
    );
    let runs: Vec<_> = (1..=8u8)
        .map(|n| {
            let stylesheet = Arc::clone(&stylesheet);
            std::thread::spawn(move || {
                let xml = format!("<r>{}</r>", "<i/>".repeat(n.into()));
                let source = Document::parse(&xml, None).expect("the source parses");
                let parameters = Parameters::from([(
                    ExpandedName::new(None::<String>, "n"),
                    Value::Number(n.into()),
                )]);
                for _ in 0..16 {
                    let result = stylesheet
                        .execute(&source, &parameters, Arc::new(NoResolver), options(BUDGET))
                        .expect("the transformation succeeds");
                    assert_eq!(text(&result), (u16::from(n) * u16::from(n)).to_string());
                }
            })
        })
        .collect();
    for run in runs {
        run.join().expect("no run panics");
    }
}

#[test]
fn every_output_method_serializes_by_its_own_rules() {
    // The same result tree: XML keeps the empty element closed and escapes,
    // HTML leaves a void element open, text writes character data alone.
    let body = r#"<xsl:template match="/"><p>a&lt;b<br/></p></xsl:template>"#;
    for (method, expected) in [
        ("xml", "<p>a&lt;b<br/></p>"),
        ("html", "<p>a&lt;b<br></p>"),
        ("text", "a<b"),
    ] {
        let output = format!(
            r#"<xsl:output method="{method}" omit-xml-declaration="yes" indent="no"/>{body}"#
        );
        let stylesheet = compile(&output).expect("the stylesheet compiles");
        let result = execute(&stylesheet, "<r/>", BUDGET).expect("the transformation succeeds");
        assert_eq!(text(&result), expected, "{method}");
    }
}

#[test]
fn a_character_outside_the_text_encoding_is_a_serialization_error() {
    // The text method has no character references, so the character cannot be
    // written (XSLT 1.0 section 16.3) and must not be replaced silently.
    let stylesheet = compile(
        r#"<xsl:output method="text" encoding="ISO-8859-1"/>
           <xsl:template match="/">&#x3BB;</xsl:template>"#,
    )
    .expect("the stylesheet compiles");
    let error = execute(&stylesheet, "<r/>", BUDGET).expect_err("lambda is not Latin-1");
    assert_eq!(error.kind(), ErrorKind::Serialization);
}

#[test]
fn imports_and_documents_come_only_from_the_resolver() {
    let granted = Arc::new(Memory(HashMap::from([
        (
            "part.xsl",
            sheet(
                r#"<xsl:template match="r"><xsl:value-of select="document(@d)"/></xsl:template>"#,
            ),
        ),
        ("data.xml", "<d>granted</d>".to_owned()),
    ])));
    let content = r#"<xsl:import href="part.xsl"/><xsl:output method="text"/>"#;
    let stylesheet = compile_with(content, Arc::clone(&granted)).expect("the import is granted");
    assert_eq!(
        stylesheet.resource_identities(),
        [ResourceIdentity("part.xsl".into())]
    );

    let run = |xml: &str| {
        let source = Document::parse(xml, None).expect("the source parses");
        let resolver = Arc::clone(&granted);
        stylesheet.execute(&source, &Parameters::new(), resolver, options(BUDGET))
    };
    let result = run(r#"<r d="data.xml"/>"#).expect("the document is granted");
    assert_eq!(text(&result), "granted");
    assert!(matches!(
        run(r#"<r d="other.xml"/>"#),
        Err(Error::ResourceAccessDenied {
            reason: AccessDenialReason::NotGranted,
            ..
        })
    ));

    // Without a resolver the import itself is refused, and a stylesheet
    // compiled with one does not run its import under a caller who lacks it.
    let refused = compile(content).map(drop).expect_err("nothing is granted");
    assert_eq!(refused.kind(), ErrorKind::Policy);
    let refused = execute(&stylesheet, "<r/>", BUDGET).expect_err("the import is not granted");
    assert_eq!(refused.kind(), ErrorKind::Policy);
}

/// Holds resources by their resolved URIs.
struct ByUri(HashMap<&'static str, String>);

impl Resolver for ByUri {
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()> {
        let uri = match access {
            ResourceAccess::Request(request) | ResourceAccess::Retained { request, .. } => {
                request.resolved_uri()
            }
            ResourceAccess::Dependency(identity) => identity.0.clone(),
        };
        if self.0.contains_key(uri.as_str()) {
            return Ok(());
        }
        Err(access.denied(AccessDenialReason::NotGranted))
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource> {
        let uri = request.resolved_uri();
        let Some(text) = self.0.get(uri.as_str()) else {
            return Err(ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted));
        };
        Ok(ResolvedResource {
            canonical_uri: uri.clone(),
            identity: ResourceIdentity(uri),
            bytes: text.clone().into_bytes(),
            media_type: None,
            encoding: Some("UTF-8".into()),
        })
    }
}

#[test]
fn a_resolver_finds_a_resource_by_the_uri_the_engine_resolves() {
    // The stylesheet and its import name the same directory by different
    // relative references; a resolver that joined them itself, or keyed by the
    // reference as written, would miss one of them.
    let granted = Arc::new(ByUri(HashMap::from([
        (
            "https://example.org/shared/part.xsl",
            sheet(
                r#"<xsl:template match="/"><xsl:value-of select="document('./x/../data.xml')"/></xsl:template>"#,
            ),
        ),
        (
            "https://example.org/shared/data.xml",
            "<d>granted</d>".to_owned(),
        ),
    ])));
    let budget = CompileBudget::new(64 * 1024, 4, 32, 1024 * 1024);
    let compile = |href: &str| {
        let content = format!(r#"<xsl:import href="{href}"/><xsl:output method="text"/>"#);
        Compiler::new(Arc::clone(&granted), budget).compile(
            &sheet(&content),
            Some("https://example.org/styles/main.xsl"),
        )
    };
    let stylesheet = compile("../shared/part.xsl").expect("the import is granted");
    let source = Document::parse("<r/>", None).expect("the source parses");
    let result = stylesheet
        .execute(
            &source,
            &Parameters::new(),
            Arc::clone(&granted),
            options(BUDGET),
        )
        .expect("the document is granted");
    assert_eq!(text(&result), "granted");
    // The same name in the stylesheet's own directory is another resource.
    let refused = compile("part.xsl")
        .map(drop)
        .expect_err("it is not granted");
    assert_eq!(refused.kind(), ErrorKind::Policy);
}

#[test]
fn an_execution_opens_its_owned_bytes_with_the_source_text() {
    // An embedding grants the opening charge on top of what it already counts,
    // so it must be the length of the parsed text and nothing else.
    let stylesheet = compile(r#"<xsl:template match="/"/>"#).expect("the stylesheet compiles");
    let xml = format!("<r>{}</r>", "a".repeat(4096));
    let source = Document::parse(&xml, None).expect("the source parses");
    assert_eq!(source.source_bytes(), xml.len());
    let budget = ExecutionBudget {
        owned_bytes: source.source_bytes() - 1,
        ..BUDGET
    };
    assert!(matches!(
        execute(&stylesheet, &xml, budget),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            ..
        })
    ));
}

#[test]
fn unbounded_recursion_and_oversized_output_stop_at_their_limits() {
    let endless =
        compile(r#"<xsl:template match="/"><xsl:apply-templates select="/"/></xsl:template>"#)
            .expect("the stylesheet compiles");
    assert!(matches!(
        execute(&endless, "<r/>", BUDGET),
        Err(Error::Budget {
            kind: BudgetKind::RecursionDepth,
            limit: 32,
            ..
        })
    ));

    let wide = compile(r#"<xsl:template match="/"><out>0123456789</out></xsl:template>"#)
        .expect("the stylesheet compiles");
    let budget = ExecutionBudget {
        serialized_bytes: 8,
        ..BUDGET
    };
    assert!(matches!(
        execute(&wide, "<r/>", budget),
        Err(Error::Budget {
            kind: BudgetKind::SerializedBytes,
            limit: 8,
            ..
        })
    ));
    // The refusal belongs to that run: the stylesheet still works.
    assert!(execute(&wide, "<r/>", BUDGET).is_ok());
}

#[test]
fn invalid_input_is_classified_and_messages_are_reported() {
    let error = compile(r#"<xsl:template match="/"><xsl:value-of select="1 +"/></xsl:template>"#)
        .map(drop)
        .expect_err("the expression is incomplete");
    assert_eq!(error.kind(), ErrorKind::Static);
    // An unbound variable is an error of the evaluation (XPath 1.0 section 3.1).
    let undeclared = r#"<xsl:template match="/"><xsl:value-of select="$missing"/></xsl:template>"#;
    let undeclared = compile(undeclared).expect("the stylesheet compiles");
    let error = execute(&undeclared, "<r/>", BUDGET).expect_err("the variable is not bound");
    assert_eq!(error.kind(), ErrorKind::Dynamic);
    let error = Document::parse("<r>", None).expect_err("the element is not closed");
    assert_eq!(error.kind(), ErrorKind::Xml);

    let stylesheet = compile(
        r#"<xsl:template match="/"><xsl:message>note</xsl:message>
           <xsl:if test="r/@stop"><xsl:message terminate="yes">stop</xsl:message></xsl:if><out/></xsl:template>"#,
    )
    .expect("the stylesheet compiles");
    let result = execute(&stylesheet, "<r/>", BUDGET).expect("the message does not end the run");
    assert_eq!(result.messages.len(), 1);
    assert_eq!(result.messages[0].content, "note");
    assert!(!result.messages[0].terminate);
    let error = execute(&stylesheet, r#"<r stop="1"/>"#, BUDGET).expect_err("the message ends it");
    assert!(
        matches!(&error, Error::Dynamic(text) if text.contains("stop")),
        "{error}"
    );
}
