use super::*;
use crate::xmldsig::caller::{CallerDataKind, CallerTransformShape};
use crate::xmldsig::transforms::transform_chain_produces_binary;

const NODES: CallerTransformShape = CallerTransformShape {
    input: CallerDataKind::Octets,
    output: CallerDataKind::NodeSet,
};
#[cfg(feature = "external-tree")]
const OCTETS: CallerTransformShape = CallerTransformShape {
    input: CallerDataKind::NodeSet,
    output: CallerDataKind::Octets,
};

fn builtin(algorithm: &str) -> GenerationStep<'_> {
    GenerationStep {
        algorithm,
        caller: None,
    }
}

#[test]
fn a_caller_entry_never_reclassifies_a_built_in() {
    // The parser keeps a built-in algorithm's own transform whatever the
    // caller lists; generation reads the chain's output the same way, so a
    // registry naming Base64 with node-set output asks for no canonicalization.
    let callers = crate::xmldsig::transforms::AdmittedCallers::listing(alloc::vec![(
        BASE64_TRANSFORM_URI.to_owned(),
        NODES,
    )]);
    let document = crate::XmlDocument::parse(format!(
        r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{BASE64_TRANSFORM_URI}"/></Transforms>"#
    ))
    .expect("document");
    document.with_view(|view| {
        let steps = generation_transform_uris(Some(view.document().root_element()), &callers, "")
            .expect("supported");
        assert!(steps[0].caller.is_none());
        assert!(generation_chain_produces_binary(false, &steps));
    });
}

#[test]
fn relationship_output_classifiers_agree() {
    // Both generation preflight and the typed executor classify the
    // algorithm's output, independently of subsequent chain validation.
    assert!(generation_chain_produces_binary(
        false,
        &[builtin(super::super::RELATIONSHIP_TRANSFORM_URI)]
    ));
    assert!(transform_chain_produces_binary(
        false,
        &[Transform::Relationship(vec![])]
    ));
}

#[cfg(feature = "xslt")]
#[test]
fn xslt_output_classifiers_agree() {
    // XSLT serializes its result tree, so a terminal XSLT step needs no implicit C14N.
    assert!(generation_chain_produces_binary(
        false,
        &[builtin(super::super::XSLT_TRANSFORM_URI)]
    ));
    let stylesheet = crate::xmldsig::XsltStylesheet::new(
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>"#,
    )
    .expect("empty stylesheet is valid markup");
    assert!(transform_chain_produces_binary(
        false,
        &[Transform::Xslt(stylesheet)]
    ));
}

/// `<Transforms><Transform Algorithm="urn:test:step"/></Transforms>`, as a
/// caller's tree reports it; the `Transform` element is node 3.
#[cfg(feature = "external-tree")]
struct Template;

#[cfg(feature = "external-tree")]
impl crate::document::external::ExternalTree for Template {
    fn document(&self) -> crate::document::external::ExternalNode {
        crate::document::external::ExternalNode(1)
    }
    fn project(
        &self,
        sink: &mut crate::document::external::TreeSink<'_>,
    ) -> Result<(), crate::ParseError> {
        use crate::document::external::ExternalNode;
        sink.begin_element(ExternalNode(2), "Transforms", None, Some(XMLDSIG_NS))?;
        sink.open_element()?;
        sink.begin_element(ExternalNode(3), "Transform", None, Some(XMLDSIG_NS))?;
        sink.attribute("Algorithm", None, None, "urn:test:step", false)?;
        sink.open_element()?;
        sink.end_element()?;
        sink.end_element()
    }
    fn apply(
        &mut self,
        _: &[crate::document::external::TreeEdit<'_>],
    ) -> Result<(), crate::document::external::TreeEditError> {
        Err(crate::document::external::TreeEditError("read-only".into()))
    }
    fn checkpoint(&mut self) -> usize {
        0
    }
    fn rollback(&mut self, _: usize) {}
    fn release(&mut self, _: usize) {}
}

/// Generation reads a caller step's output from its element's own shape, as
/// the chain parser does: an algorithm whose transforms give node sets, but
/// whose transform of this element gives octets, needs no canonicalization.
#[cfg(feature = "external-tree")]
#[test]
fn generation_uses_the_shape_of_the_element() {
    use crate::document::external::ExternalNode;
    let callers = crate::xmldsig::transforms::AdmittedCallers::listing(alloc::vec![(
        "urn:test:step".to_owned(),
        NODES,
    )])
    .with_elements(alloc::vec![(ExternalNode(3), OCTETS)]);
    let document = crate::XmlDocument::from_external_tree(
        alloc::boxed::Box::new(Template),
        &crate::policy::VerificationPolicy::default(),
    )
    .expect("tree-backed document");
    document.with_view(|view| {
        let steps = generation_transform_uris(Some(view.document().root_element()), &callers, "")
            .expect("admitted");
        assert_eq!(steps[0].caller, Some(OCTETS));
        assert!(generation_chain_produces_binary(false, &steps));
    });
}

/// A step taking and giving either gives the caller's node set over a
/// same-document URI, but octets over a fragment of an external resource,
/// whose parse holds no node of the caller's tree.
#[cfg(feature = "external-tree")]
#[test]
fn generation_reads_an_external_fragment_as_a_parse() {
    use crate::xmldsig::caller::{CallerDataKind, CallerTransformShape};
    const EITHER: CallerTransformShape = CallerTransformShape {
        input: CallerDataKind::Either,
        output: CallerDataKind::Either,
    };
    let callers = crate::xmldsig::transforms::AdmittedCallers::listing(alloc::vec![(
        "urn:test:step".to_owned(),
        EITHER,
    )]);
    let document = crate::XmlDocument::from_external_tree(
        alloc::boxed::Box::new(Template),
        &crate::policy::VerificationPolicy::default(),
    )
    .expect("tree-backed document");
    document.with_view(|view| {
        let output = |uri| {
            generation_transform_uris(Some(view.document().root_element()), &callers, uri)
                .expect("admitted")[0]
                .caller
                .expect("a caller step")
                .output
        };
        assert_eq!(output("#d"), CallerDataKind::NodeSet);
        assert_eq!(output("doc.xml#d"), CallerDataKind::Octets);
    });
}
