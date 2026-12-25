use super::super::{REL, RelationshipSelector};
use super::normalize_in;
use crate::c14n::scratch::Native;
use crate::xml::dom::Document;
use crate::xmldsig::transforms::{TransformError, TransformExecutionBudget};

const TYPE: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

fn output(xml: &str, selectors: &[RelationshipSelector]) -> Result<String, TransformError> {
    let document = Document::parse(xml).expect("well-formed part");
    let bytes = normalize_in(
        &document,
        selectors,
        &TransformExecutionBudget::default(),
        &Native,
    )?;
    Ok(String::from_utf8(bytes).expect("UTF-8 output"))
}

/// The historical output of a part the transform accepts.
fn written(xml: &str, selectors: &[RelationshipSelector]) -> String {
    output(xml, selectors).expect("the part has a historical output")
}

fn ids(values: &[&str]) -> Vec<RelationshipSelector> {
    values
        .iter()
        .map(|id| RelationshipSelector::SourceId((*id).into()))
        .collect()
}

#[test]
fn whitespace_becomes_text_elements_before_the_sorted_relationships() {
    // libxmlsec1 writes each text node of a list as <text></text> as it
    // comes, then the selected Relationship elements sorted by Id, each with
    // the default TargetMode it lacks (upstream whitespace-input.xml); the
    // canonical form orders the attributes.
    let xml = format!(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"{REL}\">\n  <Relationship Id=\"rId3\" Type=\"urn:b\" Target=\"b.xml\"/>\n  <Relationship Id=\"rId1\" Type=\"urn:a\" Target=\"a.xml\"/>\n</Relationships>\n"
    );
    assert_eq!(
        written(&xml, &ids(&["rId1", "rId3"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><text></text><text></text><text></text><Relationship Id=\"rId1\" Target=\"a.xml\" TargetMode=\"Internal\" Type=\"urn:a\"></Relationship><Relationship Id=\"rId3\" Target=\"b.xml\" TargetMode=\"Internal\" Type=\"urn:b\"></Relationship></Relationships>"
        )
    );
}

#[test]
fn comments_instructions_and_relationship_content_are_written_cdata_is_not() {
    // A comment and an instruction become elements of their libxml2 names;
    // a CDATA section is a nameless node libxml2 keeps apart from the text
    // around it, so the Relationship's content is two text elements
    // (upstream cdata-input.xml).
    let xml = format!(
        "<Relationships xmlns=\"{REL}\">\n  <!-- a comment -->\n  <?some-pi pi-data?>\n  <Relationship Id=\"rId3\" Type=\"urn:b\" Target=\"b.xml\"/>\n  <Relationship Id=\"rId1\" Type=\"{TYPE}\" Target=\"word/document.xml\">\n    <![CDATA[CDATA content]]>\n  </Relationship>\n</Relationships>"
    );
    assert_eq!(
        written(&xml, &ids(&["rId1", "rId3"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><text></text><comment></comment><text></text><some-pi></some-pi><text></text><text></text><text></text><Relationship Id=\"rId1\" Target=\"word/document.xml\" TargetMode=\"Internal\" Type=\"{TYPE}\"><text></text><text></text></Relationship><Relationship Id=\"rId3\" Target=\"b.xml\" TargetMode=\"Internal\" Type=\"urn:b\"></Relationship></Relationships>"
        )
    );
    // Adjacent sections and a section alone make no text element.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\"><![CDATA[x]]><![CDATA[y]]></Relationship></Relationships>"
    );
    assert!(written(&xml, &ids(&["a"])).contains("Type=\"urn:t\"></Relationship>"));
}

#[test]
fn the_first_declared_namespace_becomes_the_default_whatever_it_is() {
    // libxmlsec1 writes one unprefixed xmlns for the first namespace an
    // element declares, here a foreign one (upstream ns-input.xml).
    let xml = format!(
        "<Relationships xmlns:foo=\"urn:test-ns\" xmlns=\"{REL}\"><Relationship Id=\"rId1\" Type=\"{TYPE}\" Target=\"word/document.xml\"/></Relationships>"
    );
    assert_eq!(
        written(&xml, &ids(&["rId1"])),
        format!(
            "<Relationships xmlns=\"urn:test-ns\"><Relationship Id=\"rId1\" Target=\"word/document.xml\" TargetMode=\"Internal\" Type=\"{TYPE}\"></Relationship></Relationships>"
        )
    );
}

#[test]
fn a_relationships_namespace_target_mode_is_written_unprefixed_once() {
    // A prefixed Relationships-namespace TargetMode is that attribute: it is
    // written unprefixed and suppresses the default (upstream
    // targetmode-input.xml); an unprefixed one takes precedence over it.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\" xmlns:rel=\"{REL}\"><Relationship Id=\"rId1\" rel:TargetMode=\"External\" Type=\"{TYPE}\" Target=\"word/document.xml\"/></Relationships>"
    );
    assert_eq!(
        written(&xml, &ids(&["rId1"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rId1\" Target=\"word/document.xml\" TargetMode=\"External\" Type=\"{TYPE}\"></Relationship></Relationships>"
        )
    );
    let both = xml.replace(
        "rel:TargetMode=\"External\"",
        "TargetMode=\"Internal\" rel:TargetMode=\"External\"",
    );
    assert_eq!(
        written(&both, &ids(&["rId1"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"rId1\" Target=\"word/document.xml\" TargetMode=\"Internal\" Type=\"{TYPE}\"></Relationship></Relationships>"
        )
    );
}

#[test]
fn foreign_elements_and_attributes_are_kept_by_local_name() {
    // No markup compatibility processing: a foreign element is written by
    // its local name with its own first declaration, a foreign attribute
    // with its prefix, and a foreign TargetMode does not count as the
    // Relationship's. The output never declares the prefix, so its reading
    // names the attribute `foo:TargetMode` in no namespace, which sorts
    // after the others by that name (C14N 1.0 section 2.2).
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><foo:x xmlns:foo=\"urn:f\" foo:a=\"1\"/><Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\" xmlns:foo=\"urn:f\" foo:TargetMode=\"x\"/></Relationships>"
    );
    assert_eq!(
        written(&xml, &ids(&["a"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><x xmlns=\"urn:f\" foo:a=\"1\"></x><Relationship xmlns=\"urn:f\" Id=\"a\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\" foo:TargetMode=\"x\"></Relationship></Relationships>"
        )
    );
}

#[test]
fn a_default_namespace_is_written_where_it_changes_and_xml_attributes_sort_last() {
    // The canonical form of the output's reading declares the default only
    // where it changes (C14N 1.0 section 2.3): a nested element whose first
    // declaration repeats the one in scope writes none. An xml: attribute is
    // in the XML namespace, so it follows the no-namespace ones.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><a:e xmlns:a=\"urn:a\" z=\"1\" xml:lang=\"en\"><a:f xmlns:a=\"urn:a\"/></a:e></Relationships>"
    );
    assert_eq!(
        written(&xml, &ids(&["none"])),
        format!(
            "<Relationships xmlns=\"{REL}\"><e xmlns=\"urn:a\" z=\"1\" xml:lang=\"en\"><f></f></e></Relationships>"
        )
    );
}

#[test]
fn selection_drops_unnamed_relationships_and_keeps_equal_ids_in_order() {
    // A Relationship without an Id or matched by no selector is left out;
    // equal Ids keep document order; selection compares exactly.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"b\" Type=\"urn:t\" Target=\"1\"/><Relationship Type=\"urn:t\" Target=\"none\"/><Relationship Id=\"B\" Type=\"urn:t\" Target=\"2\"/><Relationship Id=\"b\" Type=\"urn:t\" Target=\"3\"/></Relationships>"
    );
    let output = written(&xml, &ids(&["b"]));
    let first = output.find("Target=\"1\"").expect("first b");
    let second = output.find("Target=\"3\"").expect("second b");
    assert!(first < second, "{output}");
    assert!(!output.contains("Target=\"2\""), "{output}");
    assert!(!output.contains("Target=\"none\""), "{output}");
}

#[test]
fn id_and_type_match_by_local_name_in_any_namespace() {
    // libxmlsec1 reads Id by local name whatever its namespace; a SourceType
    // selector reads Type the same way.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\" xmlns:r=\"{REL}\"><Relationship r:Id=\"q\" r:Type=\"urn:t\" Target=\"q\"/><Relationship Id=\"z\" Type=\"urn:other\" Target=\"z\"/></Relationships>"
    );
    let by_id = written(&xml, &ids(&["q"]));
    assert!(by_id.contains("r:Id=\"q\""), "{by_id}");
    assert!(!by_id.contains("Target=\"z\""), "{by_id}");
    let by_type = written(
        &xml,
        &[RelationshipSelector::SourceType("urn:other".into())],
    );
    assert!(by_type.contains("Target=\"z\""), "{by_type}");
    assert!(!by_type.contains("Target=\"q\""), "{by_type}");
    // The qualified r:Type selects its record too.
    let by_qualified_type = written(&xml, &[RelationshipSelector::SourceType("urn:t".into())]);
    assert!(
        by_qualified_type.contains("Target=\"q\""),
        "{by_qualified_type}"
    );
    assert!(
        !by_qualified_type.contains("Target=\"z\""),
        "{by_qualified_type}"
    );
}

#[test]
fn a_top_level_comment_is_refused_and_values_keep_their_characters() {
    // libxmlsec1 walks the document's own children, so a comment before the
    // root becomes a second root element, which its parser refuses before
    // the canonicalization; a foreign value keeps a tab and a quote through
    // canonical escaping.
    let xml = format!(
        "<!--top--><Relationships xmlns=\"{REL}\" xmlns:f=\"urn:f\"><f:e v=\"a&#9;&quot;b\"/></Relationships>"
    );
    assert!(matches!(
        output(&xml, &ids(&["none"])),
        Err(TransformError::Relationship(_))
    ));
    let xml = xml.replace("<!--top-->", "");
    assert_eq!(
        written(&xml, &ids(&["none"])),
        format!("<Relationships xmlns=\"{REL}\"><e v=\"a&#x9;&quot;b\"></e></Relationships>")
    );
}

#[test]
fn a_relative_namespace_in_the_output_is_refused() {
    // The output is canonical XML, which must fail on a relative namespace
    // URI (C14N 1.0 section 2.1), as the canonicalization libxmlsec1 runs
    // after it fails; an empty default and an absolute one stay accepted.
    for xml in [
        format!("<Relationships xmlns:f=\"relative\" xmlns=\"{REL}\"/>"),
        format!("<Relationships xmlns=\"{REL}\"><x xmlns=\"relative\"/></Relationships>"),
    ] {
        assert!(
            matches!(
                output(&xml, &ids(&["a"])),
                Err(TransformError::Relationship(message)) if message.contains("relative namespace")
            ),
            "{xml}"
        );
    }
    let reset = format!("<Relationships xmlns=\"{REL}\"><x xmlns=\"\"/></Relationships>");
    assert_eq!(
        written(&reset, &ids(&["a"])),
        format!("<Relationships xmlns=\"{REL}\"><x xmlns=\"\"></x></Relationships>")
    );
}

#[test]
fn an_explicit_xml_namespace_declaration_is_not_the_first_declaration() {
    // libxml2 keeps no namespace definition for `xmlns:xml`, so the first
    // declaration libxmlsec1 reads is the one after it.
    let xml = format!(
        "<Relationships xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xmlns=\"{REL}\"><Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    assert!(
        written(&xml, &ids(&["a"])).starts_with(&format!("<Relationships xmlns=\"{REL}\">")),
        "{}",
        written(&xml, &ids(&["a"]))
    );
}

#[test]
fn a_part_whose_root_is_left_out_is_refused() {
    // A root Relationship no selector names leaves no document element, an
    // empty document the canonicalization's parser refuses.
    let xml = format!("<Relationship xmlns=\"{REL}\" Id=\"a\" Type=\"urn:t\" Target=\"a\"/>");
    assert!(matches!(
        output(&xml, &ids(&["b"])),
        Err(TransformError::Relationship(message)) if message.contains("document element")
    ));
    assert!(written(&xml, &ids(&["a"])).starts_with("<Relationship "));
}

#[test]
fn a_tab_or_line_break_in_a_relationship_type_or_target_is_refused() {
    // The values stay RFC 3987 IRIs in every edition.
    for attribute in [
        "Type=\"urn:a&#9;b\" Target=\"t\"",
        "Type=\"urn:t\" Target=\"a&#10;b\"",
    ] {
        let xml = format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" {attribute}/></Relationships>"
        );
        assert!(
            matches!(
                output(&xml, &ids(&["a"])),
                Err(TransformError::Relationship(message)) if message.contains("tabs or line breaks")
            ),
            "{attribute}"
        );
    }
}

#[test]
fn a_part_read_from_an_entity_is_refused_rather_than_guessed() {
    // Text expanded from an entity has no single source span, so the CDATA
    // boundaries libxml2 keeps cannot be read: the output is refused.
    let xml = format!(
        "<!DOCTYPE Relationships [<!ENTITY e 'text'>]><Relationships xmlns=\"{REL}\">&e;<Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let document = Document::parse_with_options(
        &xml,
        crate::xml::dom::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )
    .expect("well-formed part with an internal subset");
    let result = normalize_in(
        &document,
        &ids(&["a"]),
        &TransformExecutionBudget::default(),
        &Native,
    );
    assert!(
        matches!(result, Err(TransformError::Relationship(message)) if message.contains("as written")),
        "{result:?}"
    );
}

#[cfg(feature = "xml-backend-xmloxide")]
#[test]
fn an_identifier_given_by_a_dtd_default_selects_and_sorts() {
    // An Id an ATTLIST default supplies is the element's Id (XML 1.0 section
    // 3.3.2): it selects the Relationship and places it in the sorted output.
    // The backend is named because the roxmltree one supplies no defaults.
    let xml = format!(
        "<!DOCTYPE Relationships [<!ATTLIST Relationship Id CDATA 'a'>]><Relationships xmlns=\"{REL}\"><Relationship Id=\"b\" Type=\"urn:t\" Target=\"b\"/><Relationship Type=\"urn:t\" Target=\"a\"/></Relationships>"
    );
    let document = Document::parse_with_options_and_backend(
        &xml,
        crate::xml::dom::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
        crate::xml::dom::XmlBackend::Xmloxide,
    )
    .expect("well-formed part with an internal subset");
    let bytes = normalize_in(
        &document,
        &ids(&["a", "b"]),
        &TransformExecutionBudget::default(),
        &Native,
    )
    .expect("the part has a historical output");
    assert_eq!(
        String::from_utf8(bytes).expect("UTF-8 output"),
        format!(
            "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship><Relationship Id=\"b\" Target=\"b\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>"
        )
    );
}

#[test]
fn the_current_execution_bounds_the_output_at_its_exact_cost() {
    // Every frame, list and output buffer is charged to the current
    // execution: its exact work admits the output, one unit less refuses it
    // with the typed cause, and nothing stays allocated.
    use structured_asn1::{
        Encoding, Limits, Parser,
        memory::{Memory, MemoryAccount, MemoryError},
    };
    let xml = format!(
        "<Relationships xmlns=\"{REL}\">\n<Relationship Id=\"b\" Type=\"urn:t\" Target=\"b\"/>\n<Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\"/>\n</Relationships>"
    );
    let document = Document::parse(&xml).expect("well-formed part");
    let selectors = ids(&["a", "b"]);
    let expected = written(&xml, &selectors);
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let run = |limit: u64| {
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: limit,
                ..Default::default()
            },
            memory.clone(),
        );
        let reader = parser.read(&[], 0).expect("empty query input");
        let work = reader.execution();
        let before = memory.work_used();
        let result = normalize_in(
            &document,
            &selectors,
            &TransformExecutionBudget::default(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .map(|bytes| bytes.to_vec());
        (result, memory.work_used() - before)
    };
    let (result, cost) = run(1 << 20);
    assert_eq!(result.expect("an ample budget"), expected.as_bytes());
    assert_eq!(memory.used(), 0);
    let (exact, _) = run(cost as u64);
    assert_eq!(exact.expect("the exact budget"), expected.as_bytes());
    let (short, _) = run(cost as u64 - 1);
    assert!(matches!(
        short,
        Err(TransformError::C14n(
            crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
        ))
    ));
    assert_eq!(memory.used(), 0);
}

#[test]
fn a_long_start_tag_is_charged_before_it_is_read_to_its_end() {
    // A start tag with a megabyte attribute under an allowance of two units
    // stops within one scan step, not after reading the whole attribute.
    let text = format!("<r a=\"{}\"/>", "A".repeat(1 << 20));
    let read = core::cell::Cell::new(0usize);
    let charge = |bytes: usize| {
        read.set(read.get() + bytes);
        if read.get() > 2 {
            return Err(super::invalid("allowance exhausted"));
        }
        Ok(())
    };
    assert!(super::scan_start_tag(&text, &charge).is_err());
    assert!(read.get() <= 4096, "charged {} bytes", read.get());
    // A tag within the allowance is charged exactly the bytes it read.
    let read = core::cell::Cell::new(0usize);
    let found = super::scan_start_tag("<r xmlns='urn:a'><c/></r>", &|bytes| {
        read.set(read.get() + bytes);
        Ok(())
    })
    .expect("a well-formed start tag");
    assert!(matches!(found, Some(super::Declaration::Default)));
    assert_eq!(read.get(), "<r xmlns='urn:a'".len());
}

#[test]
fn the_namespace_lookup_of_a_first_declaration_is_charged() {
    // Finding the binding of a first declaration walks the element's
    // in-scope bindings: each binding ahead of the rebound prefix costs at
    // least one unit. How many are ahead depends on the backend's binding
    // order, so the expected cost is read from that order.
    use structured_asn1::{
        Encoding, Limits, Parser,
        memory::{Memory, MemoryAccount},
    };
    let bindings = (0..300).fold(String::new(), |mut bindings, n| {
        use std::fmt::Write as _;
        write!(bindings, " xmlns:p{n}=\"urn:p{n}\"").expect("writing to a string");
        bindings
    });
    let part = |extra: &str| {
        format!(
            "<Relationships xmlns=\"{REL}\"{extra} xmlns:q=\"urn:q\"><q:e xmlns:q=\"urn:r\"/></Relationships>"
        )
    };
    // The cost of the walk, and how many bindings the lookup compares.
    let cost = |xml: &str| {
        let document = Document::parse(xml).expect("well-formed part");
        let element = document
            .root_element()
            .first_element_child()
            .expect("the rebinding element");
        let compared = element
            .namespaces()
            .position(|namespace| namespace.name() == Some("q"))
            .expect("q is bound")
            + 1;
        let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: 1 << 24,
                ..Default::default()
            },
            memory.clone(),
        );
        let reader = parser.read(&[], 0).expect("empty query input");
        let work = reader.execution();
        let before = memory.work_used();
        normalize_in(
            &document,
            &ids(&["a"]),
            &TransformExecutionBudget::default(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .expect("a historical output");
        (memory.work_used() - before, compared)
    };
    let (plain, plain_compared) = cost(&part(""));
    let (crowded, crowded_compared) = cost(&part(&bindings));
    let ahead = crowded_compared - plain_compared;
    assert!(
        crowded >= plain + ahead,
        "{plain} then {crowded} with {ahead} more bindings compared"
    );
}

/// The shared work `normalize_in` spends on `xml` for `selectors`.
fn work_of(xml: &str, selectors: &[RelationshipSelector]) -> usize {
    use structured_asn1::{
        Encoding, Limits, Parser,
        memory::{Memory, MemoryAccount},
    };
    let document = Document::parse(xml).expect("well-formed part");
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 1 << 24,
            ..Default::default()
        },
        memory.clone(),
    );
    let reader = parser.read(&[], 0).expect("empty query input");
    let work = reader.execution();
    let before = memory.work_used();
    normalize_in(
        &document,
        selectors,
        &TransformExecutionBudget::default(),
        &crate::c14n::scratch::Accounted(&work),
    )
    .expect("a historical output");
    memory.work_used() - before
}

#[test]
fn selectors_visited_for_a_relationship_without_a_type_are_charged() {
    // Each SourceType selector compared against a Relationship with no Type
    // is paid for, though it cannot match: 200 selectors of 32 octets cost
    // at least 32 units each beyond one.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" Target=\"a\"/></Relationships>"
    );
    let selectors = |count: usize| vec![RelationshipSelector::SourceType("t".repeat(32)); count];
    let one = work_of(&xml, &selectors(1));
    let many = work_of(&xml, &selectors(200));
    assert!(many >= one + 199 * 32, "{one} then {many}");
}

#[test]
fn an_empty_source_type_does_not_select_a_relationship_without_a_type() {
    // SourceType="" names an empty Type, not a missing one; a later SourceId
    // selector still selects the same record.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" Target=\"a\"/></Relationships>"
    );
    let empty = RelationshipSelector::SourceType(String::new());
    assert!(
        !written(&xml, std::slice::from_ref(&empty)).contains("Target=\"a\""),
        "a missing Type matched SourceType=\"\""
    );
    let by_id = [empty, RelationshipSelector::SourceId("a".into())];
    assert!(written(&xml, &by_id).contains("Target=\"a\""));
}

#[test]
fn an_attribute_value_is_charged_before_it_is_escaped() {
    // Escaping scans every byte of an attribute value, so the walk's work
    // allowance pays for it before the scan: a value longer than the
    // allowance is refused with the work limit, not scanned to the output
    // limit; a larger allowance admits it.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\" extra=\"{}\"/>",
        "A".repeat(1 << 16)
    );
    let document = Document::parse(&xml).expect("well-formed part");
    let run = |work: usize| {
        let resources = crate::policy::ResourcePolicy {
            max_node_set_filter_work: work,
            ..crate::policy::ResourcePolicy::default()
        };
        normalize_in(
            &document,
            &ids(&["a"]),
            &TransformExecutionBudget::from_resources(&resources),
            &Native,
        )
    };
    assert!(run(1 << 20).is_ok());
    let refused = run(1 << 15);
    assert!(
        format!("{refused:?}").to_lowercase().contains("filter"),
        "{refused:?}"
    );
}

#[test]
fn the_walk_stops_at_the_policy_s_relationship_depth() {
    // A selected Relationship's child sits in a list at depth 2: a depth
    // limit of 1 refuses the part with the typed limit, 2 admits it, as
    // libxmlsec1's context maxDepth does.
    let xml = format!(
        "<Relationships xmlns=\"{REL}\"><Relationship Id=\"a\" Type=\"urn:t\" Target=\"a\"><x/></Relationship></Relationships>"
    );
    let document = Document::parse(&xml).expect("well-formed part");
    let run = |depth: usize| {
        let resources = crate::policy::ResourcePolicy {
            max_relationship_depth: depth,
            ..crate::policy::ResourcePolicy::default()
        };
        normalize_in(
            &document,
            &ids(&["a"]),
            &TransformExecutionBudget::from_resources(&resources),
            &Native,
        )
    };
    assert!(run(2).is_ok());
    let refused = run(1);
    assert!(
        format!("{refused:?}").contains("relationship transform depth"),
        "{refused:?}"
    );
}
