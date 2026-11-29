use super::*;
use crate::xmldsig::transforms::transform_chain_produces_binary;

#[test]
fn a_caller_entry_never_reclassifies_a_built_in() {
    // The parser keeps a built-in algorithm's own transform whatever the
    // caller lists; generation reads the chain's output the same way, so a
    // registry naming Base64 with node-set output asks for no canonicalization.
    let callers = [(
        BASE64_TRANSFORM_URI.to_owned(),
        crate::xmldsig::caller::CallerTransformShape {
            input: crate::xmldsig::caller::CallerDataKind::Octets,
            output: crate::xmldsig::caller::CallerDataKind::NodeSet,
        },
    )];
    assert!(generation_chain_produces_binary(
        false,
        &[BASE64_TRANSFORM_URI],
        &callers
    ));
}

#[test]
fn relationship_output_classifiers_agree() {
    // Both generation preflight and the typed executor classify the
    // algorithm's output, independently of subsequent chain validation.
    assert!(generation_chain_produces_binary(
        false,
        &[super::super::RELATIONSHIP_TRANSFORM_URI],
        &[]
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
        &[super::super::XSLT_TRANSFORM_URI],
        &[]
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
