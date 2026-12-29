use alloc::{format, string::String, vec, vec::Vec};

use super::{Characters, Event, EventReader, Failure, Item, Units};
use crate::xml::dom::{Document, Node, NodeType, ParseError, ParseLimits, XmlBackend};

/// Hands out text in the pieces given, as if decoded from `units`.
struct Pieces<'t> {
    rest: vec::IntoIter<&'t str>,
    before: usize,
    units: Units,
}

impl Characters for Pieces<'_> {
    type Error = &'static str;

    fn more(&mut self, text: &mut String) -> Result<bool, Self::Error> {
        text.push_str(self.rest.next().ok_or("nothing follows the last piece")?);
        Ok(self.rest.len() == 0)
    }

    fn layout(&self) -> Option<(usize, Units)> {
        Some((self.before, self.units))
    }
}

const LIMITS: ParseLimits = ParseLimits {
    nodes: None,
    depth: 5,
    namespace_bindings: 3,
};

type Read = (Vec<(Item, String)>, Option<Failure<&'static str>>);

/// The items of the text `pieces` add up to with the construct of each, and
/// why the reading stopped.
fn read_as(pieces: Vec<&str>, units: Units, before: usize, max_markup: usize) -> Read {
    let characters = Pieces {
        rest: pieces.into_iter(),
        before,
        units,
    };
    let mut reader =
        EventReader::new(characters, LIMITS, max_markup).expect("the reader allocates little");
    let mut items = Vec::new();
    loop {
        match reader.next() {
            Ok(Some(item)) => {
                let text = reader.text_of(&item).into();
                items.push((item, text));
            }
            Ok(None) => return (items, None),
            Err(failure) => return (items, Some(failure)),
        }
    }
}

fn read(pieces: Vec<&str>) -> Read {
    read_as(pieces, Units::Utf8, 0, usize::MAX)
}

/// `xml` cut in two at every place, and into single characters.
fn cuts(xml: &str) -> Vec<Vec<&str>> {
    let boundaries: Vec<_> = (0..=xml.len())
        .filter(|&index| xml.is_char_boundary(index))
        .collect();
    let mut cuts: Vec<_> = boundaries
        .iter()
        .map(|&split| vec![&xml[..split], &xml[split..]])
        .collect();
    cuts.push(
        boundaries
            .windows(2)
            .map(|pair| &xml[pair[0]..pair[1]])
            .chain([""])
            .collect(),
    );
    cuts
}

/// What the events say, with adjacent character data as one text.
fn content(items: &[(Item, String)]) -> Vec<String> {
    let mut log = Vec::new();
    let mut text = String::new();
    for (item, _) in items {
        let entry = match &item.event {
            Event::Text(content) => {
                text.push_str(content);
                continue;
            }
            Event::Nothing => continue,
            Event::Start(element) => {
                let attributes: Vec<_> = element
                    .attributes()
                    .map(|a| {
                        (
                            a.prefix.as_deref(),
                            a.name.as_str(),
                            a.namespace.as_deref(),
                            a.value.as_str(),
                        )
                    })
                    .collect();
                format!(
                    "start {:?} {:?} {:?} {attributes:?}",
                    element.prefix, element.name, element.namespace
                )
            }
            Event::End => "end".into(),
            Event::Comment(content) => format!("comment {content:?}"),
            Event::ProcessingInstruction { target, value } => {
                format!("instruction {target:?} {value:?}")
            }
        };
        if !text.is_empty() {
            log.push(format!("text {:?}", core::mem::take(&mut text)));
        }
        log.push(entry);
    }
    log
}

/// The same for the semantic tree of the document.
fn tree_content(node: Node<'_, '_>, log: &mut Vec<String>) {
    for child in node.children() {
        match child.node_type() {
            NodeType::Element => {
                let attributes: Vec<_> = child
                    .attributes()
                    .map(|a| (a.prefix(), a.name(), a.namespace(), a.value()))
                    .collect();
                log.push(format!(
                    "start {:?} {:?} {:?} {attributes:?}",
                    child.prefix(),
                    child.tag_name().name(),
                    child.tag_name().namespace()
                ));
                tree_content(child, log);
                log.push("end".into());
            }
            NodeType::Text => log.push(format!("text {:?}", child.text().unwrap_or_default())),
            NodeType::Comment => {
                log.push(format!("comment {:?}", child.text().unwrap_or_default()));
            }
            NodeType::PI => {
                let instruction = child.pi().expect("a processing instruction has a target");
                log.push(format!(
                    "instruction {:?} {:?}",
                    instruction.target, instruction.value
                ));
            }
            NodeType::Root => unreachable!("the document is no child"),
        }
    }
}

const DOCUMENTS: &[&str] = &[
    "<r/>",
    "<?xml version='1.0'?>\r\n<!--a--> <?p?>\n<r></r>\r\n<!--b--><?q  d ? ?> ",
    "<r a='&lt;&#13;' b=\"x\r\ny\">a\r\nb\rc&#13;&amp;</r>",
    "<r>a<![CDATA[]]>b<![CDATA[<x>&amp;]]]]><![CDATA[>]]><e/>c</r>",
    "<p:r xmlns:p='u' xmlns='v'><c p:a='1' xmlns=''/><p:c xmlns:p='w'><d/></p:c><c/></p:r>",
    "<é ü='€'>\u{1F600}€<ß/>é</é>",
    "<r xml:id=' a  b ' xml:lang=' en ' id=' a  b '/>",
];

/// Elements and attributes read under one declaration hold its name once: a
/// short tag may use a long name thousands of times.
#[test]
fn events_share_the_name_of_a_declaration() {
    let (items, failure) = read(vec!["<p:r xmlns:p='u' p:a='' p:b=''><p:e p:c=''/></p:r>"]);
    assert_eq!(failure, None);
    let names: Vec<_> = items
        .iter()
        .filter_map(|(item, _)| match &item.event {
            Event::Start(element) => Some(element),
            _ => None,
        })
        .flat_map(|element| {
            element
                .attributes()
                .map(|attribute| attribute.namespace.as_deref())
                .chain([element.namespace.as_deref()])
        })
        .collect();
    assert_eq!(names, [Some("u"); 5]);
    let stored: Vec<_> = names.iter().flatten().map(|name| name.as_ptr()).collect();
    assert_eq!(stored, [stored[0]; 5]);
}

/// The canonicalizer and the ID lookup see the values the tree gives,
/// wherever the arriving pieces end.
#[test]
fn events_hold_what_the_tree_holds() {
    for xml in DOCUMENTS {
        let document = Document::parse_with_backend(xml, XmlBackend::Xmloxide)
            .expect("the document is well-formed");
        let mut expected = Vec::new();
        tree_content(document.root(), &mut expected);
        for pieces in cuts(xml) {
            let (items, failure) = read(pieces);
            assert_eq!(failure, None, "{xml:?}");
            assert_eq!(content(&items), expected, "{xml:?}");
        }
    }
}

/// Retained parts of a document are copied out of the items, so together they
/// must be the whole document, each at its place.
#[test]
fn items_cover_the_document_without_gaps() {
    for xml in DOCUMENTS {
        for pieces in cuts(xml) {
            let (items, _) = read(pieces);
            let mut end = 0;
            for (item, text) in &items {
                assert_eq!(item.text.start, end, "{xml:?}");
                assert_eq!(item.text, item.bytes, "{xml:?}");
                end = item.text.end;
                let range = usize::try_from(item.text.start).expect("small")
                    ..usize::try_from(end).expect("small");
                assert_eq!(text, &xml[range], "{xml:?}");
            }
            assert_eq!(end, xml.len() as u64, "{xml:?}");
        }
    }
}

/// Evidence names places in the document as it was sent, which UTF-16 and a
/// byte order mark move away from the decoded text.
#[test]
fn places_are_given_in_the_bytes_of_the_document() {
    let xml = "<r>é\u{1F600}<e/></r>";
    for pieces in cuts(xml) {
        let (items, _) = read_as(pieces.clone(), Units::Utf16, 2, usize::MAX);
        let element: Vec<_> = items
            .iter()
            .filter(|(_, text)| text == "<e/>")
            .map(|(item, _)| (item.text.clone(), item.bytes.clone()))
            .collect();
        // `<r>`, one unit and a surrogate pair precede it.
        assert_eq!(element, [(9..13, 14..22)]);
        let (items, _) = read_as(pieces, Units::Utf8, 3, usize::MAX);
        assert!(items.iter().any(|(item, _)| item.bytes == (12..16)));
    }
}

/// An empty-element tag starts and ends its element, and both are reported.
#[test]
fn an_empty_element_ends_where_its_tag_does() {
    let (items, _) = read(vec!["<r><e/></r>"]);
    let ranges: Vec<_> = items.iter().map(|(item, _)| item.text.clone()).collect();
    assert_eq!(ranges, [0..3, 3..7, 7..7, 7..11]);
}

/// What was read before a defect is reported, then the defect, never an end:
/// a caller must not take a cut document for a whole one.
#[test]
fn a_defect_is_reported_after_the_events_before_it() {
    for (xml, before) in [
        ("<r>a", 2),
        ("<r><a></r>", 2),
        ("<r><e/></s>", 3),
        ("<r/>x", 2),
        ("<r>a<b c='1' c='2'/></r>", 2),
    ] {
        for pieces in cuts(xml) {
            let single = pieces.len() == 2;
            let (items, failure) = read(pieces);
            assert!(
                matches!(failure, Some(Failure::Document(ParseError::Backend { .. }))),
                "{xml:?}: {failure:?}"
            );
            assert!(!single || items.len() == before, "{xml:?}: {items:?}");
        }
    }
}

/// The refusals of the mode and of the policy keep their own names.
#[test]
fn limits_and_document_types_are_refused_by_name() {
    let deep = "<a><a><a><a><a><a/></a></a></a></a></a>";
    let bound = "<a xmlns='a' xmlns:b='b' xmlns:c='c' xmlns:d='d'/>";
    for (xml, expected) in [
        (
            deep,
            ParseError::DepthLimitReached {
                maximum: 5,
                actual: 6,
            },
        ),
        (
            bound,
            ParseError::NamespaceBindingLimitReached {
                maximum: 3,
                actual: 4,
            },
        ),
        ("<!DOCTYPE r><r/>", ParseError::DtdDetected),
    ] {
        for pieces in cuts(xml) {
            assert_eq!(read(pieces).1, Some(Failure::Document(expected.clone())));
        }
    }
    let longest = "<e a='123'/>";
    let xml = format!("<r>any length of text{longest}</r>");
    for pieces in cuts(&xml) {
        let (items, failure) = read_as(pieces.clone(), Units::Utf8, 0, longest.len());
        assert_eq!(failure, None);
        assert!(matches!(items.last(), Some((item, _)) if matches!(item.event, Event::End)));
        let (items, failure) = read_as(pieces, Units::Utf8, 0, longest.len() - 1);
        assert_eq!(failure, Some(Failure::Markup));
        assert_eq!(content(&items)[..1], ["start None \"r\" None []"]);
    }
}

/// A failure of the source is the caller's own and follows what was read.
#[test]
fn a_failure_of_the_source_is_passed_on() {
    struct Broken(bool);
    impl Characters for Broken {
        type Error = &'static str;
        fn more(&mut self, text: &mut String) -> Result<bool, Self::Error> {
            if self.0 {
                return Err("the connection was lost");
            }
            self.0 = true;
            text.push_str("<r><e/>");
            Ok(false)
        }
        fn layout(&self) -> Option<(usize, Units)> {
            Some((0, Units::Utf8))
        }
    }
    let mut reader =
        EventReader::new(Broken(false), LIMITS, usize::MAX).expect("the reader allocates little");
    for _ in 0..3 {
        assert!(matches!(reader.next(), Ok(Some(_))));
    }
    assert_eq!(
        reader.next().map(|item| item.is_some()),
        Err(Failure::Characters("the connection was lost"))
    );
}
