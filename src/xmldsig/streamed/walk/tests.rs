use alloc::{format, string::String, vec, vec::Vec};

use super::{
    Content, Form, Occurrence, Passing, Positions, Selected, Stop, Target, Walk, is_signature,
};
use crate::c14n::serialize::streamed::StreamedCanonicalizer;
use crate::c14n::sink::ByteSink;
use crate::c14n::xml_base::XmlBaseResolutionBudget;
use crate::c14n::{
    C14nAlgorithm, C14nError, C14nMode, NodeVisibility, PrunedSubtreeVisibility, SubtreeVisibility,
    canonicalize_with_visibility,
};
use crate::xml::dom::{Document, Node, ParseLimits, XmlBackend};
use crate::xml::stream::{Characters, Element, Event, EventReader, Units};
use crate::xmldsig::parse::XMLDSIG_NS;

/// Hands out text in the pieces given.
struct Pieces<'t>(vec::IntoIter<&'t str>);

impl Characters for Pieces<'_> {
    type Error = &'static str;

    fn more(&mut self, text: &mut String) -> Result<bool, Self::Error> {
        text.push_str(self.0.next().ok_or("nothing follows the last piece")?);
        Ok(self.0.len() == 0)
    }

    fn layout(&self) -> Option<(usize, Units)> {
        Some((0, Units::Utf8))
    }
}

/// Keeps what it is given, up to a number of bytes.
struct Kept {
    bytes: Vec<u8>,
    most: usize,
    /// Whether passing the maximum ends the reading.
    ends: bool,
    refusal: Option<C14nError>,
}

impl Kept {
    fn all() -> Self {
        Self::up_to(usize::MAX, false)
    }

    fn up_to(most: usize, ends: bool) -> Self {
        Self {
            bytes: Vec::new(),
            most,
            ends,
            refusal: None,
        }
    }
}

impl ByteSink for Kept {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), C14nError> {
        if self.bytes.len() + bytes.len() > self.most {
            return Err(C14nError::OutputRefused);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

impl Content for Kept {
    type Error = &'static str;

    fn refuse(&mut self, error: C14nError) -> Result<(), Self::Error> {
        assert!(self.refusal.is_none(), "a target is refused once");
        self.refusal = Some(error);
        if self.ends { Err("full") } else { Ok(()) }
    }
}

const LIMITS: ParseLimits = ParseLimits {
    nodes: None,
    depth: 256,
    namespace_bindings: 64,
};

/// `xml` whole, cut in two at every place, and into single characters.
fn cuts(xml: &str) -> Vec<Vec<&str>> {
    let boundaries: Vec<_> = (0..=xml.len())
        .filter(|&index| xml.is_char_boundary(index))
        .collect();
    let characters = boundaries.windows(2).map(|pair| &xml[pair[0]..pair[1]]);
    boundaries
        .iter()
        .map(|&split| vec![&xml[..split], &xml[split..]])
        .chain([vec![xml], characters.collect()])
        .collect()
}

fn algorithms() -> Vec<C14nAlgorithm> {
    [
        C14nMode::Inclusive1_0,
        C14nMode::Inclusive1_1,
        C14nMode::Exclusive1_0,
    ]
    .into_iter()
    .flat_map(|mode| [false, true].map(|comments| C14nAlgorithm::new(mode, comments)))
    .chain([C14nAlgorithm::new(C14nMode::Exclusive1_0, false).with_prefix_list("p #default")])
    .collect()
}

fn canonical(algorithm: &C14nAlgorithm, enveloped: bool, sink: Kept) -> Passing<'_, Kept> {
    Passing {
        form: Form::Canonical(StreamedCanonicalizer::new(algorithm)),
        enveloped,
        sink,
    }
}

fn text(enveloped: bool) -> Passing<'static, Kept> {
    Passing {
        form: Form::Text,
        enveloped,
        sink: Kept::all(),
    }
}

fn walk(
    pieces: Vec<&str>,
    targets: &mut [Target<'_, Kept>],
    selected: Option<Selected>,
) -> Result<(), Stop<&'static str>> {
    Walk {
        reader: EventReader::new(Pieces(pieces.into_iter()), LIMITS, usize::MAX)
            .expect("the reader allocates little"),
        targets,
        registrations: &[],
        selected,
        refuses_manifests: false,
        xml_base: &XmlBaseResolutionBudget::default(),
        positions: Positions::new(),
        #[cfg(feature = "xmldsig-sign")]
        insertion: None,
    }
    .whole()
}

fn content<'t>(target: &'t Target<'_, Kept>) -> &'t [u8] {
    let kept = &target.passing.as_ref().expect("content is passed").sink;
    assert!(kept.refusal.is_none(), "{:?}", kept.refusal);
    &kept.bytes
}

fn parse(xml: &str) -> Document<'_> {
    Document::parse_with_backend(xml, XmlBackend::Xmloxide).expect("the document is well-formed")
}

fn by_id<'d>(document: &'d Document<'d>, id: &str) -> Node<'d, 'd> {
    document
        .descendants()
        .find(|node| node.attribute("Id") == Some(id))
        .expect("the document holds the ID")
}

fn tree_form(
    document: &Document<'_>,
    set: Option<&dyn NodeVisibility>,
    algorithm: &C14nAlgorithm,
) -> Vec<u8> {
    let mut output = Vec::new();
    canonicalize_with_visibility(document, set, algorithm, &mut output)
        .expect("the document has a canonical form");
    output
}

/// Documents with an element `Id="t"`, holding what canonical forms treat
/// apart: inherited and undeclared namespaces, `xml:*` attributes, comments
/// and instructions on every level, references and CDATA sections.
const DOCUMENTS: &[&str] = &[
    "<r Id='t'/>",
    "<?xml version='1.0'?>\n<!--a--><?p?>\n<r><e Id='t'>x</e></r>\n<!--b--><?q  d ?>\n",
    "<r xmlns='u:u' xmlns:p='u:v' xmlns:q='u:w' xml:lang='en' xml:space='preserve'>\
     <p:a><e Id='t' q:z='1' p:y='2' b='3'><f xmlns=''><p:g/></f><f/></e></p:a></r>",
    "<r xml:base='http://h/a/b'><m xml:base='c/'><e Id='t' xml:base='../d' xml:id=' i  j '>\
     <n xml:base='x'/></e></m></r>",
    "<r a='&lt;&#13;&#9;\"&quot;'>\r\n<e Id='t'>&amp;&#13;]]&gt;<![CDATA[<x>&]]><!--c--><?i j?></e> \
     </r>",
    "<p:r xmlns:p='u:a'><p:e xmlns:p='u:b' Id='t'>\
     <p:f xmlns:p='u:a'><p:g xmlns:p='u:b'/></p:f></p:e></p:r>",
    "<é xmlns:é='u:ü'><e Id='t' é:a='€'>\u{1F600}</e></é>",
];

/// The canonical form does not depend on whether the tree is there, for the
/// whole document and for one element, wherever the arriving pieces end.
#[test]
fn every_canonical_form_is_the_one_of_the_tree() {
    for xml in DOCUMENTS {
        let document = parse(xml);
        let element = SubtreeVisibility {
            apex: by_id(&document, "t"),
        };
        let algorithms = algorithms();
        let expected: Vec<_> = algorithms
            .iter()
            .map(|algorithm| {
                (
                    tree_form(&document, None, algorithm),
                    tree_form(&document, Some(&element), algorithm),
                )
            })
            .collect();
        for pieces in cuts(xml) {
            let mut targets: Vec<_> = algorithms
                .iter()
                .flat_map(|algorithm| {
                    [None, Some("t")]
                        .map(|id| Target::new(id, Some(canonical(algorithm, false, Kept::all()))))
                })
                .collect();
            walk(pieces, &mut targets, None).expect("the document is read");
            for ((pair, expected), algorithm) in targets.chunks(2).zip(&expected).zip(&algorithms) {
                let shown = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
                assert_eq!(
                    shown(content(&pair[0])),
                    shown(&expected.0),
                    "{algorithm:?} {xml}"
                );
                assert_eq!(
                    shown(content(&pair[1])),
                    shown(&expected.1),
                    "{algorithm:?} {xml}"
                );
            }
        }
    }
}

fn signed(xml: &str) -> String {
    let signature = format!("<S:Signature xmlns:S='{XMLDSIG_NS}'><S:Object>o</S:Object>");
    xml.replace("<S>", &signature)
        .replace("</S>", "</S:Signature>")
}

/// The place of the first signature.
fn selected(xml: &str, only: bool) -> Selected {
    Selected {
        start: xml.find("<S:Signature").expect("the document is signed") as u64,
        only,
    }
}

/// The enveloped-signature transform removes the signature that holds the
/// Reference and no other one (`XMLDSig` 1.1 section 6.6.4), and a target
/// without the transform keeps it.
#[test]
fn only_the_selected_signature_is_left_out() {
    let xml = signed("<r xmlns='u:u'>1<e Id='t'>2<S><a/></S>3<S><b/></S></e><S>4</S>5</r>");
    let document = parse(&xml);
    let signature = document
        .descendants()
        .find(|node| node.has_tag_name((XMLDSIG_NS, "Signature")))
        .expect("the document is signed");
    let excluded = [signature];
    let without = |apex| PrunedSubtreeVisibility {
        apex,
        excluded: &excluded,
        last: None.into(),
    };
    let algorithm = C14nAlgorithm::new(C14nMode::Exclusive1_0, false);
    let element = by_id(&document, "t");
    let expected = [
        tree_form(&document, Some(&without(document.root())), &algorithm),
        tree_form(&document, None, &algorithm),
        tree_form(&document, Some(&without(element)), &algorithm),
        tree_form(
            &document,
            Some(&SubtreeVisibility { apex: element }),
            &algorithm,
        ),
    ];
    for pieces in cuts(&xml) {
        let mut targets: Vec<_> = [None, Some("t")]
            .into_iter()
            .flat_map(|id| [(id, true), (id, false)])
            .map(|(id, enveloped)| {
                Target::new(id, Some(canonical(&algorithm, enveloped, Kept::all())))
            })
            .chain([true, false].map(|enveloped| Target::new(Some("t"), Some(text(enveloped)))))
            .collect();
        walk(pieces, &mut targets, Some(selected(&xml, false))).expect("the document is read");
        for (target, expected) in targets.iter().zip(&expected) {
            assert_eq!(content(target), expected);
        }
        assert_eq!(content(&targets[4]), b"23o");
        assert_eq!(content(&targets[5]), b"2o3o");
    }
}

/// A document that may hold one signature is refused for a second one, inside
/// or after the first; without that rule it is read on.
#[test]
fn another_signature_is_refused_when_one_is_allowed() {
    for xml in ["<r><S/><S/></r>", "<r><S><a><S/></a></S></r>"] {
        let xml = signed(&xml.replace("<S/>", "<S></S>"));
        for pieces in cuts(&xml) {
            assert!(matches!(
                walk(pieces.clone(), &mut [], Some(selected(&xml, true))),
                Err(Stop::AnotherSignature)
            ));
            assert!(walk(pieces, &mut [], Some(selected(&xml, false))).is_ok());
        }
    }
}

/// An ID on two elements selects neither, wherever the second one lies; one
/// repeated on the same element is no ambiguity.
#[test]
fn an_id_must_be_on_one_element() {
    let algorithm = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    for (xml, met) in [
        ("<r><a Id='u'/></r>", Occurrence::None),
        ("<r><a Id='t' ID='t'/><b Id='T'/></r>", Occurrence::One),
        ("<r><a Id='t'/><b id='t'/></r>", Occurrence::Several),
        ("<r><a Id='t'><b id='t'/></a></r>", Occurrence::Several),
        ("<r Id='t'><a Id='t'/><a Id='t'/></r>", Occurrence::Several),
    ] {
        for pieces in cuts(xml) {
            let mut targets = [
                Target::new(Some("t"), Some(canonical(&algorithm, false, Kept::all()))),
                Target::new(Some("t"), None),
            ];
            walk(pieces, &mut targets, None).expect("the document is read");
            assert_eq!(
                targets.each_ref().map(|target| target.met),
                [met; 2],
                "{xml}"
            );
        }
    }
}

/// An occurrence read earlier makes the next one ambiguous.
#[test]
fn an_id_met_earlier_counts() {
    let mut target = Target::new(Some("t"), Some(text(false)));
    target.met = Occurrence::One;
    walk(
        vec!["<r Id='t'>x</r>"],
        core::slice::from_mut(&mut target),
        None,
    )
    .expect("the document is read");
    assert_eq!(target.met, Occurrence::Several);
    assert_eq!(content(&target), b"");
}

/// Evidence names the element by path and by its bytes, tags included.
#[test]
fn an_element_is_named_by_path_and_bytes() {
    let xml = "<!--c--><r>é<a/><p:a xmlns:p='u:u'><b/><a/><b Id='t'>x</b></p:a></r>";
    for pieces in cuts(xml) {
        let mut target = Target::new(Some("t"), Some(text(false)));
        walk(pieces, core::slice::from_mut(&mut target), None).expect("the document is read");
        let element = target.element.expect("the element was met");
        let path: Vec<_> = element
            .path
            .iter()
            .map(|step| {
                (
                    step.namespace.as_deref(),
                    step.local_name.as_str(),
                    step.position,
                )
            })
            .collect();
        assert_eq!(
            path,
            [(None, "r", 1), (Some("u:u"), "a", 2), (None, "b", 3)]
        );
        let start = usize::try_from(element.bytes.start).expect("small");
        let end = usize::try_from(element.bytes.end).expect("small");
        assert_eq!(&xml[start..end], "<b Id='t'>x</b>");
    }
}

/// One target that takes no more leaves the others whole, unless its refusal
/// is one that ends the operation.
#[test]
fn a_refusal_stops_one_target_or_all() {
    let xml = "<r><a>12</a><b>34</b></r>";
    let algorithm = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    for pieces in cuts(xml) {
        let targets = |ends| {
            [
                Target::new(
                    None,
                    Some(canonical(&algorithm, false, Kept::up_to(8, ends))),
                ),
                Target::new(None, Some(canonical(&algorithm, false, Kept::all()))),
            ]
        };
        let mut several = targets(false);
        walk(pieces.clone(), &mut several, None).expect("the document is read");
        let refused = &several[0].passing.as_ref().expect("content is passed").sink;
        assert!(matches!(refused.refusal, Some(C14nError::OutputRefused)));
        assert_eq!(content(&several[1]), xml.as_bytes());
        assert!(matches!(
            walk(pieces, &mut targets(true), None),
            Err(Stop::Reading(crate::xml::stream::Failure::Characters(
                "full"
            )))
        ));
    }
}

/// A relative namespace name has no canonical form (C14N 1.0 section 2.3),
/// so a document that holds one is refused though no target covers it.
#[test]
fn a_relative_namespace_name_is_refused_anywhere() {
    for xml in [
        "<r><a xmlns='rel'/></r>",
        "<r><a/><p:b xmlns:p='../x'/></r>",
    ] {
        assert!(matches!(
            walk(vec![xml], &mut [], None),
            Err(Stop::Namespace(C14nError::RelativeNamespace))
        ));
    }
}

/// Reading on from inside open elements gives later targets the context those
/// elements set, and their places in the whole document.
#[test]
fn reading_goes_on_inside_open_elements() {
    let xml = signed(
        "<r xmlns='u:u' xmlns:p='u:v' xml:lang='en'><h/><h><S></S><e Id='t' p:a=''>x<f/></e></h>\
         <e Id='l'><g/></e></r><!--end-->",
    );
    let document = parse(&xml);
    for algorithm in &algorithms() {
        for pieces in cuts(&xml) {
            let mut reader = EventReader::new(Pieces(pieces.into_iter()), LIMITS, usize::MAX)
                .expect("the reader allocates little");
            let mut open: Vec<Element> = Vec::new();
            let mut positions = Positions::new();
            // Up to the end of the signature, as a caller that looks for it.
            loop {
                let item = reader
                    .next()
                    .expect("the document is read")
                    .expect("the signature comes first");
                match item.event {
                    Event::Start(element) => {
                        positions.enter();
                        open.push(element);
                    }
                    Event::End => {
                        positions.leave();
                        if open.pop().is_some_and(|element| is_signature(&element)) {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(open.len(), 2);
            let mut targets = ["t", "l"]
                .map(|id| Target::new(Some(id), Some(canonical(algorithm, false, Kept::all()))));
            Walk {
                reader,
                targets: &mut targets,
                registrations: &[],
                selected: Some(selected(&xml, true)),
                refuses_manifests: false,
                xml_base: &XmlBaseResolutionBudget::default(),
                positions,
                #[cfg(feature = "xmldsig-sign")]
                insertion: None,
            }
            .rest(&open)
            .expect("the document is read");
            for (target, id) in targets.iter().zip(["t", "l"]) {
                let set = SubtreeVisibility {
                    apex: by_id(&document, id),
                };
                assert_eq!(content(target), tree_form(&document, Some(&set), algorithm));
            }
            let positions: [Vec<_>; 2] = targets.each_ref().map(|target| {
                let element = target.element.as_ref().expect("the element was met");
                element.path.iter().map(|step| step.position).collect()
            });
            assert_eq!(positions, [vec![1, 2, 2], vec![1, 3]]);
        }
    }
}

/// The deepest document the policy can admit fits the stack of a thread.
#[test]
fn the_deepest_document_is_read() {
    let depth = crate::hard_limits::XML_DOCUMENT_DEPTH_CEILING;
    let start: Vec<_> = (0..depth)
        .map(|level| format!("<a xmlns:n='u:{level}'>"))
        .collect();
    let xml = start.concat() + &"</a>".repeat(depth);
    let algorithm = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let mut target = Target::new(None, Some(canonical(&algorithm, false, Kept::all())));
    walk(vec![&xml], core::slice::from_mut(&mut target), None).expect("the document is read");
    assert_eq!(content(&target), xml.replace('\'', "\"").as_bytes());
}
