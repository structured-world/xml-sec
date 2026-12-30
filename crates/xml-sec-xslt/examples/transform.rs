//! Compiles a stylesheet once and applies it to several documents, with a
//! parameter, no external access and bounded work.
//!
//! ```text
//! cargo run --example transform
//! ```

use std::sync::Arc;
use xml_sec_xslt::{
    CompileBudget, Compiler, Document, ErrorKind, ExecutionBudget, ExecutionOptions, ExpandedName,
    NoResolver, Parameters, ParseBudget, Result, Stylesheet, Value,
};

const STYLESHEET: &str = r#"<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html" indent="no"/>
  <xsl:param name="currency"/>
  <xsl:template match="/order">
    <ul>
      <xsl:for-each select="item">
        <xsl:sort select="@name"/>
        <li>
          <xsl:value-of select="concat(@name, ': ', @price, ' ', $currency)"/>
        </li>
      </xsl:for-each>
    </ul>
  </xsl:template>
</xsl:stylesheet>"#;

/// What one transformation may consume. An application picks these from the
/// largest document it means to accept.
const EXECUTION: ExecutionBudget = ExecutionBudget {
    source_bytes: 64 * 1024,
    external_documents: 0,
    recursion_depth: 64,
    xpath_evaluations: 10_000,
    xpath_operations: 1_000_000,
    extension_operations: 0,
    pattern_evaluations: 10_000,
    template_applications: 1_000,
    sort_comparisons: 10_000,
    key_entries: 0,
    result_nodes: 10_000,
    serialized_bytes: 64 * 1024,
    messages: 10,
    owned_bytes: 4 * 1024 * 1024,
};

fn compile(xml: &str) -> Result<Stylesheet> {
    let budget = CompileBudget::new(64 * 1024, 0, 64, 1024 * 1024);
    Compiler::new(Arc::new(NoResolver), budget).compile(xml, None)
}

fn render(stylesheet: &Stylesheet, xml: &[u8], budget: ExecutionBudget) -> Result<String> {
    // Bytes, nodes, depth, entity references and their expansion, namespaces.
    let limits = ParseBudget::new(64 * 1024, 10_000, 64, 0, 0, 64 * 1024);
    let source = Document::parse_bytes_with_budget(xml, None, limits)?;
    let parameters = Parameters::from([(
        ExpandedName::new(None::<String>, "currency"),
        Value::String("EUR".into()),
    )]);
    let options = ExecutionOptions {
        budget,
        initial_mode: None,
        initial_template: None,
    };
    let result = stylesheet.execute(&source, &parameters, Arc::new(NoResolver), options)?;
    Ok(String::from_utf8_lossy(&result.serialized.bytes).into_owned())
}

fn main() -> Result<()> {
    let stylesheet = compile(STYLESHEET)?;

    let first = br#"<order><item name="pen" price="2"/><item name="ink" price="9"/></order>"#;
    let html = render(&stylesheet, first, EXECUTION)?;
    println!("{html}");
    assert_eq!(html, "<ul><li>ink: 9 EUR</li><li>pen: 2 EUR</li></ul>");

    // The same compiled stylesheet serves the next document.
    let second = br#"<order><item name="book" price="15"/></order>"#;
    let html = render(&stylesheet, second, EXECUTION)?;
    println!("{html}");
    assert_eq!(html, "<ul><li>book: 15 EUR</li></ul>");

    // Every refusal has a stable class beside its text.
    let refusals = [
        (
            "a stylesheet with a mistake",
            compile(&STYLESHEET.replace("concat(", "concat((")).map(drop),
            ErrorKind::Static,
        ),
        (
            "a source that is not XML",
            render(&stylesheet, b"<order>", EXECUTION).map(drop),
            ErrorKind::Xml,
        ),
        (
            "output larger than allowed",
            render(
                &stylesheet,
                first,
                ExecutionBudget {
                    serialized_bytes: 16,
                    ..EXECUTION
                },
            )
            .map(drop),
            ErrorKind::Budget,
        ),
    ];
    for (case, outcome, expected) in refusals {
        let error = outcome.expect_err(case);
        println!("{case}: {error}");
        assert_eq!(error.kind(), expected);
    }
    Ok(())
}
