use alloc::{format, string::String, vec::Vec};
use core::ops::Range;

use super::*;
use crate::parser_xmloxide::error::ParseDiagnostic;
use crate::xml::dom::storage::Native;

/// Records what a parser reports. Adjacent character data is one record,
/// since a window may end inside it.
#[derive(Default)]
struct Record {
    log: Vec<String>,
    /// The open character data and the names of the elements opened so far.
    text: String,
    names: Vec<(Option<String>, String)>,
}

impl Record {
    fn log(&mut self, entry: String) {
        if !self.text.is_empty() {
            self.log
                .push(format!("text {:?}", core::mem::take(&mut self.text)));
        }
        self.log.push(entry);
    }
}

impl Tree<Native> for Record {
    type Node = usize;
    type Base = Self;
    const DOCTYPE: bool = false;

    fn root(&self) -> usize {
        usize::MAX
    }
    fn base(&mut self) -> &mut Self {
        self
    }
    fn expansion(&self) -> Option<Range<usize>> {
        None
    }
    fn declaration(&mut self, version: String, encoding: Option<String>, alone: Option<bool>) {
        self.log(format!("declaration {version} {encoding:?} {alone:?}"));
    }
    fn push(&mut self, parent: usize, kind: NodeKind, _: Span) -> Result<usize, TreeError> {
        match kind {
            NodeKind::Element {
                name,
                prefix,
                namespace,
                attributes,
            } => {
                let attributes: Vec<_> = attributes
                    .iter()
                    .map(|a| (&a.prefix, &a.name, &a.namespace, &a.value))
                    .collect();
                self.log(format!(
                    "start {prefix:?} {name} {namespace:?} {attributes:?}"
                ));
                self.names.push((prefix, name));
                return Ok(self.names.len() - 1);
            }
            // White space outside the document element is no content.
            NodeKind::Text { .. } if parent == usize::MAX => {}
            NodeKind::Text { content } | NodeKind::CData { content } => {
                self.text.push_str(&content);
            }
            kind => self.log(format!("{kind:?}")),
        }
        Ok(parent)
    }
    fn element_name(&self, element: usize) -> (Option<&str>, &str) {
        let (prefix, name) = &self.names[element];
        (prefix.as_deref(), name)
    }
    fn end_element(&mut self, _: usize, _: Option<usize>) {
        self.log("end".into());
    }
    fn finish(&mut self, _: Vec<ParseDiagnostic>) {}
}

const LIMITS: ParseLimits = ParseLimits {
    nodes: Some(40),
    depth: 6,
    namespace_bindings: 4,
};

/// The record of the whole-document parse, or its error.
fn whole(xml: &str, limits: ParseLimits) -> Result<Vec<String>, String> {
    XmlParser::with_tree(xml, &ParseOptions::default(), Native, Record::default())
        .and_then(|parser| parser.parse_enforcing_limits(limits))
        .and_then(|(parsed, _)| parsed)
        .map(|record| record.log)
        .map_err(|error| format!("{error}"))
}

/// The record of a parse of `pieces` as they arrive, or its error.
fn windowed<'x>(
    pieces: impl IntoIterator<Item = &'x str>,
    limits: ParseLimits,
    maximum: usize,
) -> Result<Vec<String>, String> {
    let refused = |error: ParseError| format!("{error}");
    let mut parser = WindowParser::new(&ParseOptions::default(), limits, Native, Record::default())
        .map_err(refused)?;
    let mut scanner = ConstructScanner::new(maximum);
    let mut text = String::new();
    let mut offset = 0;
    let mut pieces = pieces.into_iter().peekable();
    while let Some(piece) = pieces.next() {
        text.push_str(piece);
        let last = pieces.peek().is_none();
        let mut length = scanner.complete(text.as_bytes());
        let passed = scanner.passed_maximum();
        if last && !passed {
            length = text.len();
        }
        parser = parser
            .read(&text[..length], last && !passed, |_, end| {
                assert!(end >= offset, "constructs complete in document order");
                offset = end;
                Ok(())
            })
            .map_err(refused)?;
        if passed {
            return Err("construct limit".into());
        }
        if !last {
            text.drain(..length);
            scanner.dropped(length);
        }
    }
    Ok(parser.parser.doc.log)
}

/// Every way to read `xml` in windows gives what the whole parse gives.
fn assert_same(xml: &str, limits: ParseLimits) {
    let expected = whole(xml, limits);
    let boundaries: Vec<_> = (0..=xml.len())
        .filter(|&index| xml.is_char_boundary(index))
        .collect();
    for &split in &boundaries {
        assert_eq!(
            windowed([&xml[..split], &xml[split..]], limits, usize::MAX),
            expected,
            "{xml:?} split at {split}"
        );
    }
    let characters = boundaries.windows(2).map(|pair| &xml[pair[0]..pair[1]]);
    assert_eq!(
        windowed(characters.chain([""]), limits, usize::MAX),
        expected,
        "{xml:?} one character at a time"
    );
}

/// A window may end anywhere: inside a delimiter, a line end, a reference or
/// a quoted value. Each of these documents reads the same however it is cut.
#[test]
fn a_document_reads_the_same_wherever_its_windows_end() {
    for xml in [
        "<r/>",
        "<r></r >",
        "<?xml version='1.0' encoding=\"UTF-8\" standalone='yes'?>\r\n<r/>",
        "<?xml\nversion='1.0'?><r/>",
        " \r\n <!--a--> <?p?><r/>\r\n<!-- b - c --><?q  d ? e?>\r",
        "<r a='>' b=\"'>\" c='&lt;&#62;'>x</r>",
        "<r>a\r\nb\rc\r\r\nd&#13;\ne</r>",
        "<r>&amp;&lt;&gt;&quot;&apos;&#x0041;&#0000065;</r>",
        "<r>a]]b]&gt;]]&gt;c]</r>",
        "<r>a<![CDATA[]]>b<![CDATA[<x>&amp;]]]]><![CDATA[>\r\n]]></r>",
        "<r><!----><!-->--><?p >?><e/><e></e></r>",
        "<p:r xmlns:p='u' xmlns='v'><c p:a='1' xmlns=''/><p:c xmlns:p='w'/></p:r>",
        "<é ü='€'>\u{1F600}€<ß/>é</é>",
        "<r xml:id=' a  b ' xml:lang='en'/>",
    ] {
        assert!(whole(xml, LIMITS).is_ok(), "{xml:?} is well-formed");
        assert_same(xml, LIMITS);
    }
}

/// A malformed document is refused with the same message at the same place:
/// the scanner accepts nothing the parser refuses, and hides nothing.
#[test]
fn a_malformed_document_is_refused_as_a_whole_document_is() {
    for xml in [
        "",
        " ",
        "<!--a-->",
        "text",
        " <?xml version='1.0'?><r/>",
        "<!---->\n<?xml version='1.0'?><r/>",
        "<?xml version='1.1'?><r/>",
        "<r>",
        "<r><a></r>",
        "<r></s>",
        "<r/>x",
        "<r/><s/>",
        "<r/></r>",
        "<r a='1'b='2'/>",
        "<r a='1' a='2'/>",
        "<r a='<'/>",
        "<r a=1/>",
        "<r><p:a/></r>",
        "<r>a]]>b</r>",
        "<r>&unknown;</r>",
        "<r>&a_b;</r>",
        "<r>&amp </r>",
        "<r>&<a/></r>",
        "<r>&#0;</r>",
        "<r>&#xD800;</r>",
        "<r>\u{1}</r>",
        "<r><![CDATA[\u{FFFE}]]></r>",
        "<r><!--a--b--></r>",
        "<r><?xml a?></r>",
        "<r a='1",
        "<r><!--",
        "<r><!ELEMENT r ANY></r>",
        "<r><!DOCTYPE r></r>",
    ] {
        assert!(whole(xml, LIMITS).is_err(), "{xml:?} is malformed");
        assert_same(xml, LIMITS);
    }
}

/// The whole parse reports an unterminated section where its content starts.
/// The windows have already reported content by then, so they name the place
/// they reached; the refusal is the same.
#[test]
fn an_unterminated_section_is_refused_at_the_end_of_the_document() {
    let xml = "<r><![CDATA[a]]";
    for split in 0..=xml.len() {
        let error = windowed([&xml[..split], &xml[split..]], LIMITS, usize::MAX)
            .expect_err("the section does not end");
        assert!(
            error.ends_with(": unexpected end of input in CDATA section"),
            "split at {split}: {error}"
        );
    }
}

/// The policy limits count a document, not a window: a run of character data
/// that windows cut is one node, and depth and bindings carry over.
#[test]
fn limits_hold_across_windows() {
    let xml = "<r xmlns:a='u'>x<![CDATA[y]]>&amp;z<!--c--><a:e xmlns:b='v'><f/></a:e></r>";
    let exact = ParseLimits {
        nodes: Some(6),
        depth: 3,
        namespace_bindings: 2,
    };
    assert!(whole(xml, exact).is_ok());
    assert_same(xml, exact);
    for passed in [
        ParseLimits {
            nodes: Some(5),
            ..exact
        },
        ParseLimits { depth: 2, ..exact },
        ParseLimits {
            namespace_bindings: 1,
            ..exact
        },
    ] {
        assert!(whole(xml, passed).is_err());
        assert_same(xml, passed);
    }
}

/// Without a limit on nodes, which nothing allocates here, depth and bindings
/// still hold.
#[test]
fn a_document_of_any_number_of_nodes_reads_without_a_node_limit() {
    let limits = ParseLimits {
        nodes: None,
        ..LIMITS
    };
    let many = format!("<r>{}</r>", "<e/>".repeat(100));
    assert!(whole(&many, LIMITS).is_err());
    assert_eq!(
        windowed([&many[..200], &many[200..]], limits, usize::MAX).map(|log| log.len()),
        Ok(202)
    );
    assert_same("<a><a><a><a><a><a><a/></a></a></a></a></a></a>", limits);
    assert!(whole("<a><a><a><a><a><a><a/></a></a></a></a></a></a>", limits).is_err());
}

/// A document type declaration changes content the windows already reported,
/// so it is refused by name as soon as it is seen, and only as markup.
#[test]
fn a_document_type_declaration_is_refused_by_name() {
    let refused = ParseError::<Native>::Resource(TreeError::DtdDetected);
    let xml = "<!-- <!DOCTYPE r> --><!DOCTYPE r [<!ENTITY e 'x>'>]><r>&e;</r>";
    for split in 0..=xml.len() {
        assert_eq!(
            windowed([&xml[..split], &xml[split..]], LIMITS, usize::MAX),
            Err(format!("{refused}")),
            "split at {split}"
        );
    }
    assert_same("<r><!--<!DOCTYPE r>--><![CDATA[<!DOCTYPE r>]]></r>", LIMITS);
}

/// One construct is held whole, so its length is bounded; character data is
/// read in pieces and is not.
#[test]
fn one_construct_may_be_as_long_as_the_maximum_and_no_longer() {
    for (xml, longest) in [
        ("<r><e a='12345'/></r>", 14),
        ("<r><!--1234567--></r>", 14),
        ("<r><?p 1234567?></r>", 13),
        ("<r>&#00000000065;</r>", 14),
        ("<r>a long run of text<![CDATA[and a section]]></r>", 4),
    ] {
        let expected = whole(xml, LIMITS);
        assert!(expected.is_ok());
        for split in 0..=xml.len() {
            let pieces = [&xml[..split], &xml[split..]];
            assert_eq!(windowed(pieces, LIMITS, longest), expected, "{xml:?}");
            assert_eq!(
                windowed(pieces, LIMITS, longest - 1),
                Err("construct limit".into()),
                "{xml:?} split at {split}"
            );
        }
    }
}
