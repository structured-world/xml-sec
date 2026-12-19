#![expect(
    clippy::expect_used,
    reason = "the markup these tests build and parse is well-formed; a failure is the test's failure"
)]

use super::{AfterProlog, Document, DocumentBuilder, ParseBudget, SourceText};
use crate::{BudgetKind, Error};

const BUDGET: ParseBudget = ParseBudget::new(1 << 20, 64, 8, 0, 0, 1 << 20);

/// A text of `bytes` that starts with its document element.
const fn element_first(bytes: usize) -> SourceText {
    SourceText {
        bytes,
        prolog_bytes: 0,
        after_prolog: AfterProlog::Element,
    }
}

/// Constructs described to a builder.
type Construct = dyn FnOnce(&mut DocumentBuilder<'_, '_>) -> crate::Result<()>;

/// Build `text`'s constructs as `construct` describes them, and parse `text`;
/// the text starts with its document element.
fn built_and_parsed(
    text: &str,
    construct: impl FnOnce(&mut DocumentBuilder<'_, '_>) -> crate::Result<()>,
) -> (crate::Result<Document>, crate::Result<Document>) {
    (
        Document::build_with_budget_reported(None, BUDGET, element_first(text.len()), construct)
            .outcome,
        Document::parse_with_budget(text, None, BUDGET),
    )
}

#[test]
fn a_defaulted_base_counts_its_component_in_the_subtree() {
    // A defaulted xml:base is one more value each base beneath it resolved:
    // after it, the owner and a child without one resolved one, and a child
    // with its own resolved two, as a parse of the same attributes counts.
    use super::{Attribute, ExpandedName, NodeKind, XML_NS};
    let mut document = Document::parse(r#"<root><child xml:base="nested/"/><plain/></root>"#, None)
        .expect("the document parses");
    let element = |document: &Document, local: &str| {
        document
            .nodes()
            .find_map(|(id, node)| match &node.kind {
                NodeKind::Element { name, .. } if name.local == local => Some(id),
                _ => None,
            })
            .expect("named element exists")
    };
    let (root, child, plain) = (
        element(&document, "root"),
        element(&document, "child"),
        element(&document, "plain"),
    );
    assert_eq!(document.xml_base_components(child), 1);
    document
        .add_default_attribute(
            root,
            Attribute {
                name: ExpandedName::new(Some(XML_NS), "base"),
                prefix: Some("xml".into()),
                value: "https://example.org/default/".into(),
            },
        )
        .expect("the defaulted xml:base is applied");
    assert_eq!(document.xml_base_components(root), 1);
    assert_eq!(document.xml_base_components(plain), 1);
    assert_eq!(document.xml_base_components(child), 2);
}

#[test]
fn a_line_end_split_around_an_empty_piece_is_one_line_end() {
    // XML 1.0 section 2.11 reads CR LF as one LF in the concatenated text,
    // however the run is split into pieces, empty ones included.
    let (built, parsed) = built_and_parsed("<r>a\r\nb</r>", |builder| {
        builder.start_element((None, "r"), [], [], 1)?;
        builder.text(&["a\r", "", "\nb"], 1)?;
        builder.end_element()
    });
    assert_eq!(built.expect("built"), parsed.expect("parsed"));
}

#[test]
fn constructs_a_parse_refuses_are_refused_when_built() {
    // The builder's refusals are those of a parse of the same text: invalid
    // element names, `--` or a trailing `-` in a comment, and an instruction
    // target `xml` or an invalid one, or `?>` in its value.
    let element = |name: &'static str| {
        move |builder: &mut DocumentBuilder<'_, '_>| {
            builder.start_element((None, name), [], [], 1)?;
            builder.end_element()
        }
    };
    let comment = |value: &'static str| {
        move |builder: &mut DocumentBuilder<'_, '_>| {
            builder.start_element((None, "r"), [], [], 1)?;
            builder.comment(&[value], 1)?;
            builder.end_element()
        }
    };
    let instruction = |target: &'static str, value: &'static str| {
        move |builder: &mut DocumentBuilder<'_, '_>| {
            builder.start_element((None, "r"), [], [], 1)?;
            builder.processing_instruction(target, Some(&[value]), 1)?;
            builder.end_element()
        }
    };
    let cases: [(&str, Box<Construct>); 6] = [
        ("<1a></1a>", Box::new(element("1a"))),
        ("<a:b:c></a:b:c>", Box::new(element("b:c"))),
        ("<r><!--a--b--></r>", Box::new(comment("a--b"))),
        ("<r><!--a---></r>", Box::new(comment("a-"))),
        ("<r><?xml v?></r>", Box::new(instruction("xml", "v"))),
        ("<r><?1t v?></r>", Box::new(instruction("1t", "v"))),
    ];
    for (text, construct) in cases {
        let (built, parsed) = built_and_parsed(text, construct);
        assert!(parsed.is_err(), "{text} parses");
        assert!(built.is_err(), "{text} is built: {built:?}");
    }
    // No text parses to an instruction value holding `?>`, which ends it.
    let (built, _) = built_and_parsed("<r><?t a?></r>", instruction("t", "a?>b"));
    assert!(built.is_err(), "{built:?}");
    // A forbidden sequence split across pieces is the concatenation's.
    let (built, parsed) = built_and_parsed("<r>a]]>b</r>", |builder| {
        builder.start_element((None, "r"), [], [], 1)?;
        builder.text(&["a]", "]", ">b"], 1)?;
        builder.end_element()
    });
    assert!(parsed.is_err() && built.is_err(), "{built:?}");
    // Their valid neighbours are accepted by both.
    let (built, parsed) = built_and_parsed("<r><!--a-b--><?xml-t v?></r>", |builder| {
        builder.start_element((None, "r"), [], [], 1)?;
        builder.comment(&["a-b"], 1)?;
        builder.processing_instruction("xml-t", Some(&["v"]), 1)?;
        builder.end_element()
    });
    assert_eq!(built.expect("built"), parsed.expect("parsed"));
}

#[test]
fn references_and_attributes_no_parse_reads_are_refused_when_built() {
    // XML 1.0 section 4.1: a character reference must match Char, so a parse
    // refuses `&#0;` and `&#xFFFE;`; the builder refuses those characters too.
    // https://www.w3.org/TR/xml/#wf-Legalchar
    let reference = |character: char| {
        move |builder: &mut DocumentBuilder<'_, '_>| {
            builder.start_element((None, "r"), [], [], 1)?;
            builder.character_reference(character, 1)?;
            builder.end_element()
        }
    };
    for (text, character) in [("<r>&#0;</r>", '\0'), ("<r>&#xFFFE;</r>", '\u{FFFE}')] {
        let (built, parsed) = built_and_parsed(text, reference(character));
        assert!(parsed.is_err(), "{text} parses");
        assert!(built.is_err(), "{text} is built: {built:?}");
    }
    // Namespaces 1.0 section 3: a parse reads `xmlns` and `xmlns:p` as
    // namespace declarations, never as attributes, so the builder, which
    // takes declarations apart, refuses them as attributes.
    // https://www.w3.org/TR/xml-names/#ns-decl
    let attribute = |bound: Option<&'static str>, name: &'static str| {
        move |builder: &mut DocumentBuilder<'_, '_>| {
            builder.start_element((None, "r"), [], [(bound, name, "urn:a")], 1)?;
            builder.end_element()
        }
    };
    for (bound, name) in [(None, "xmlns"), (Some("xmlns"), "p")] {
        let (built, _) = built_and_parsed("<r/>", attribute(bound, name));
        assert!(built.is_err(), "{bound:?} {name} is built: {built:?}");
    }
    // XML 1.0 section 2.2, production [2]: literal text, comments,
    // instruction values and attribute values hold only Char as well.
    // https://www.w3.org/TR/xml/#NT-Char
    let cases: [(&str, Box<Construct>); 4] = [
        (
            "<r>a\0b</r>",
            Box::new(|builder: &mut DocumentBuilder<'_, '_>| {
                builder.start_element((None, "r"), [], [], 1)?;
                builder.text(&["a", "\0b"], 1)?;
                builder.end_element()
            }),
        ),
        (
            "<r><!--\u{1}--></r>",
            Box::new(|builder: &mut DocumentBuilder<'_, '_>| {
                builder.start_element((None, "r"), [], [], 1)?;
                builder.comment(&["\u{1}"], 1)?;
                builder.end_element()
            }),
        ),
        (
            "<r><?t \u{FFFF}?></r>",
            Box::new(|builder: &mut DocumentBuilder<'_, '_>| {
                builder.start_element((None, "r"), [], [], 1)?;
                builder.processing_instruction("t", Some(&["\u{FFFF}"]), 1)?;
                builder.end_element()
            }),
        ),
        (
            "<r a=\"\u{FFFE}\"/>",
            Box::new(|builder: &mut DocumentBuilder<'_, '_>| {
                builder.start_element((None, "r"), [], [(None, "a", "\u{FFFE}")], 1)?;
                builder.end_element()
            }),
        ),
    ];
    for (text, construct) in cases {
        let (built, parsed) = built_and_parsed(text, construct);
        assert!(parsed.is_err(), "{text:?} parses");
        assert!(built.is_err(), "{text:?} is built: {built:?}");
    }
    // Their valid neighbours are accepted by both.
    let (built, parsed) = built_and_parsed(r#"<r xml:lang="urn:a">&#xFFFD;</r>"#, |builder| {
        builder.start_element((None, "r"), [], [(Some("xml"), "lang", "urn:a")], 1)?;
        builder.character_reference('\u{FFFD}', 1)?;
        builder.end_element()
    });
    assert_eq!(built.expect("built"), parsed.expect("parsed"));
}

#[test]
fn building_charges_the_prolog_read_its_parse_charges() {
    // A parse reads the prolog to find a document type before the scanner
    // reads the text: a builder standing for that text charges the same read,
    // so the same work refuses both, or admits both with the same usage.
    type Constructs = fn(&mut DocumentBuilder<'_, '_>) -> crate::Result<()>;
    let element: Constructs = |builder| {
        builder.start_element((None, "r"), [], [], 2)?;
        builder.end_element()
    };
    let instruction: Constructs = |builder| {
        builder.processing_instruction("p", Some(&["v"]), 1)?;
        builder.start_element((None, "r"), [], [], 2)?;
        builder.end_element()
    };
    // A work limit ending inside a multibyte character: the parse cannot
    // scan a window cut there, and must still decide as the builder does.
    let multibyte: Constructs = |builder| {
        builder.start_element((None, "a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"), [], [], 2)?;
        builder.end_element()
    };
    // A name whose first character is multibyte: a window that cuts it has
    // read `<` and a byte no markup begins with.
    let multibyte_first: Constructs = |builder| {
        builder.start_element((None, "\u{e9}"), [], [], 1)?;
        builder.end_element()
    };
    for (text, prolog, construct) in [
        ("\n<r/>", 1, element),
        ("<?p v?>\n<r/>", 8, instruction),
        ("\n<a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}/>", 1, multibyte),
        ("<\u{e9}/>", 0, multibyte_first),
        // A window ending inside the byte order mark has read nothing that
        // ends the prolog: the parse is as undecided as the builder.
        ("\u{feff}<r/>", 3, element),
    ] {
        let source = SourceText {
            bytes: text.len(),
            prolog_bytes: prolog,
            after_prolog: AfterProlog::Element,
        };
        for work in 0..=text.len() + prolog + 1 {
            let budget = BUDGET.with_parse_work_bytes(work);
            let parsed = Document::parse_with_budget_reported(text, None, budget);
            let built = Document::build_with_budget_reported(None, budget, source, construct);
            assert_eq!(built.usage, parsed.usage, "{text:?} within {work}");
            assert_eq!(
                built.outcome.map(drop).map_err(|error| error.to_string()),
                parsed.outcome.map(drop).map_err(|error| error.to_string()),
                "{text:?} within {work}"
            );
        }
    }
}

#[test]
fn a_text_after_the_prolog_decides_the_scan_on_its_first_byte() {
    // Character data cannot begin a document type: a parse's prolog scan
    // decides on its first byte and reads no prolog, so a refused whole-text
    // pass spends nothing. A builder standing for text that starts with
    // character data charges the same, where an element would need two bytes.
    for (text, prolog) in [("ab", 0), ("\n\u{e9}b", 1)] {
        let source = SourceText {
            bytes: text.len(),
            prolog_bytes: prolog,
            after_prolog: AfterProlog::Text,
        };
        for work in 0..text.len() {
            let budget = BUDGET.with_parse_work_bytes(work);
            let parsed = Document::parse_with_budget_reported(text, None, budget);
            let built = Document::build_with_budget_reported(None, budget, source, |builder| {
                builder.text(&[&text[prolog..]], 1)
            });
            assert_eq!(built.usage, parsed.usage, "{text:?} within {work}");
            assert!(
                matches!(
                    built.outcome,
                    Err(Error::Budget {
                        kind: BudgetKind::ParseWorkBytes,
                        ..
                    })
                ),
                "{text:?} within {work}"
            );
        }
    }
}

#[test]
fn a_window_that_rules_out_a_document_type_charges_only_the_prolog() {
    // `<r` cannot begin a document type, so a window of eight bytes decides
    // the scan after reading no prolog: the whole-text pass is refused, but
    // it never ran and spends nothing. The builder standing for that text
    // charges the same.
    let text = "<r>abcdef</r>";
    let budget = BUDGET.with_parse_work_bytes(8);
    let parsed = Document::parse_with_budget_reported(text, None, budget);
    assert_eq!(parsed.usage.parse_work_bytes, 0);
    assert!(
        matches!(
            parsed.outcome,
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                ..
            })
        ),
        "{:?}",
        parsed.outcome.map(drop)
    );
    let built =
        Document::build_with_budget_reported(None, budget, element_first(text.len()), |builder| {
            builder.start_element((None, "r"), [], [], 1)?;
            builder.text(&["abcdef"], 1)?;
            builder.end_element()
        });
    assert_eq!(built.usage, parsed.usage);
}

#[test]
fn a_prolog_scan_refused_past_its_window_reports_the_window_it_read() {
    // A prolog longer than the work still admitted is read up to that limit
    // before it is refused: the read is reported, and the refusal still names
    // the whole text's work.
    let text = format!("<!--{}", "c".repeat(4000));
    let reported =
        Document::parse_with_budget_reported(&text, None, BUDGET.with_parse_work_bytes(1000));
    assert_eq!(reported.usage.parse_work_bytes, 1000);
    assert!(
        matches!(
            reported.outcome,
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                limit: 1000,
                actual: 4004,
            })
        ),
        "{:?}",
        reported.outcome.map(drop)
    );
}

#[test]
fn a_prolog_scan_stopped_by_the_work_ceiling_names_the_ceiling() {
    // The parser limit admits 2000 bytes, the shared work ceiling 1000: the
    // scan stops at the ceiling's window, which the refusal names, not the
    // parser limit that would have admitted more.
    let text = format!("<!--{}", "c".repeat(4000));
    let mut budget = BUDGET.with_parse_work_bytes(2000);
    budget.work_bytes = 1000;
    let reported = Document::parse_with_budget_reported(&text, None, budget);
    assert_eq!(reported.usage.parse_work_bytes, 1000);
    assert!(
        matches!(
            reported.outcome,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 1000,
                ..
            })
        ),
        "{:?}",
        reported.outcome.map(drop)
    );
}

#[test]
fn building_text_charges_the_parser_work_its_parse_charges() {
    // Copying character data into the tree is parser work: a budget that
    // admits only one pass over the text refuses the parse at the copy, and
    // must refuse the build of the same markup there too.
    let text = format!("<r>{}</r>", "x".repeat(1000));
    let budget = ParseBudget::new(1 << 20, 16, 8, 0, 0, 1 << 20).with_parse_work_bytes(text.len());
    let parsed = Document::parse_with_budget(&text, None, budget);
    assert!(
        matches!(
            parsed,
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                ..
            })
        ),
        "{parsed:?}"
    );
    let content = "x".repeat(1000);
    let built =
        Document::build_with_budget_reported(None, budget, element_first(text.len()), |builder| {
            builder.start_element((None, "r"), [], [], 1)?;
            builder.text(&[&content], 1)?;
            builder.end_element()
        });
    assert_eq!(
        built.usage,
        Document::parse_with_budget_reported(&text, None, budget).usage
    );
    assert_eq!(
        built.outcome.err().map(|error| error.to_string()),
        parsed.err().map(|error| error.to_string())
    );
}
