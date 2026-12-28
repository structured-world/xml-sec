//! Start tags with many attributes: what the checks find, and that their work
//! grows with the tag and not with its square.

use super::*;

/// The numbered attributes of one tag, each ` {prefix}{index}='v'`.
fn numbered(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!(" {prefix}{index}='v'"))
        .collect::<Vec<_>>()
        .concat()
}

fn refusal(source: &str) -> String {
    Document::parse_str(source)
        .expect_err("the tag repeats an attribute")
        .to_string()
}

/// Documents with `count` attributes in a tag, or as many declared ones.
#[cfg(feature = "xmldsig")]
fn shapes(count: usize) -> [(&'static str, String); 6] {
    let declared = |prefix: &str, default: &str| -> String {
        let list = (0..count)
            .map(|index| format!(" {prefix}{index} CDATA {default}"))
            .collect::<Vec<_>>()
            .concat();
        format!("<!DOCTYPE r [<!ATTLIST r{list}><!ATTLIST e{list}>]>")
    };
    let plain = format!("<r{}/>", numbered("a", count));
    let prefixed = numbered("p:a", count);
    let small = format!("<r>{}</r>", "<e/>".repeat(count));
    [
        ("spellings", plain.clone()),
        ("expanded names", format!("<r xmlns:p='u'{prefixed}/>")),
        ("present defaults", declared("a", "'v'") + &plain),
        ("absent defaults", declared("b", "'v'") + &plain),
        ("default namespaces", declared("xmlns:n", "'v'") + &plain),
        ("no defaults", declared("a", "#IMPLIED") + &small),
    ]
}

/// The work that reading `source` takes, or why it is refused: also for more
/// than 1 GiB of work.
#[cfg(feature = "xmldsig")]
fn work_of(source: &str) -> Result<usize, String> {
    use crate::xml::dom::storage::Accounted;
    use structured_asn1::{
        Encoding, Limits, Parser,
        memory::{Memory, MemoryAccount},
    };
    const PLENTY: usize = 1 << 30;
    let account = std::sync::Arc::new(MemoryAccount::new(PLENTY, PLENTY));
    let memory = Memory::new(account);
    let limits = Limits {
        max_work: PLENTY as u64,
        ..Default::default()
    };
    let parser = Parser::new(Encoding::Der, limits, memory.clone());
    let cursor = parser.read(&[], 0).expect("the empty input is read");
    let execution = cursor.execution();
    let options = ParseOptions::default();
    let document = XmlParser::with_storage(source, &options, Accounted(&execution))
        .and_then(XmlParser::parse)
        .map_err(|error| error.to_string())?;
    drop(document);
    Ok(memory.work_used())
}

/// The author of a document chooses how many attributes a tag has and how many
/// its element is declared to have, so twice as many may not take much more
/// than twice the work: about four times as much is their square.
#[cfg(feature = "xmldsig")]
#[test]
fn the_work_does_not_grow_with_the_square_of_a_tag() {
    let work = |source: &str| work_of(source).unwrap_or_else(|error| panic!("{error}"));
    let squares: Vec<_> = shapes(1_000)
        .iter()
        .zip(shapes(2_000))
        .map(|((shape, once), (_, twice))| (*shape, work(once), work(&twice)))
        // A map admits a visit to every group of its slots for each insertion,
        // though it makes only a few, so lists kept in maps come to over two.
        .filter(|(_, once, twice)| *twice > 3 * once)
        .collect();
    assert!(squares.is_empty(), "{squares:?}");
}

/// Attributes share the text of their namespace name, so together their names
/// may be longer than any text in memory: here over 4 GiB, which a 32-bit
/// target cannot count in a `usize`, in a document of 2 MiB.
#[test]
fn attributes_may_share_a_long_namespace_name() {
    let namespace = "u".repeat(1 << 21);
    let source = format!("<r xmlns:p='{namespace}'{}/>", numbered("p:a", 2_048));
    let document = Document::parse_str(&source).expect("all names differ");
    let root = document.root_element().expect("there is an element");
    assert_eq!(document.attributes(root).len(), 2_049);
    // Where work is limited, each use of the long name counts.
    #[cfg(feature = "xmldsig")]
    {
        let error = work_of(&source).expect_err("the names are over the limit");
        assert!(error.contains("work"), "{error}");
    }
}

/// However many attributes there are, the refusal names the first one in the
/// tag that repeats an earlier one.
#[test]
fn the_first_repeated_attribute_is_named() {
    for count in [0, 5, 100] {
        let many = numbered("a", count);
        let error = refusal(&format!("<r z='1' b='1'{many} b='2' z='2' b='3'/>"));
        assert!(error.contains("duplicate attribute: 'b'"), "{error}");
        let error = refusal(&format!(
            "<r xmlns:p='u' p:z='1' p:b='1'{many} p:b='2' p:z='2'/>"
        ));
        assert!(error.contains("duplicate attribute: 'p:b'"), "{error}");
    }
}

/// Names in Namespaces in XML 1.0 section 6.3 are equal when their expanded
/// forms are: two prefixes for one namespace repeat an attribute, and one
/// local name in different namespaces, or in none, does not.
#[test]
fn expanded_names_are_compared() {
    for count in [0, 100] {
        let many = numbered("a", count);
        let declared = "xmlns:p='u' xmlns:q='u' xmlns:o='other'";
        let error = refusal(&format!(
            "<r {declared} p:z='1' p:b='1'{many} b='0' o:b='1' q:b='2' q:z='2'/>"
        ));
        assert!(
            error.contains("namespace-aware duplicate attribute: '{u}:b'"),
            "{error}"
        );
        let source = format!("<r {declared} p:b='1'{many} b='0' o:b='1' q:z='2'/>");
        let document = Document::parse_str(&source).expect("all names differ");
        let root = document.root_element().expect("there is an element");
        assert_eq!(document.attributes(root).len(), count + 7);
    }
}

/// Defaults complete a tag: a declaration of a namespace goes to its front,
/// any other attribute to its end, both in the order of the declarations, and
/// one that is there, written or by an earlier declaration, stays as it is.
#[test]
fn defaults_complete_a_tag() {
    for count in [0, 100] {
        // More declarations than are compared in pairs.
        let present = "a0 CDATA 'd' a1 CDATA 'd' a2 CDATA 'd' a3 CDATA 'd' ";
        let present = if count == 0 { "" } else { present };
        let source = format!(
            "<!DOCTYPE r [<!ATTLIST r late CDATA 'd' xmlns:p CDATA 'u' b CDATA 'd' {present}\
             none CDATA #IMPLIED xmlns:q CDATA 'w' p:late CDATA 'd'>\
             <!ATTLIST r late CDATA 'second' none CDATA 'second'>]>\
             <r b='1'{} xmlns:z='x'/>",
            numbered("a", count)
        );
        let document = Document::parse_str(&source).expect("the document is well-formed");
        let root = document.root_element().expect("there is an element");
        let attributes: Vec<String> = document
            .attributes(root)
            .iter()
            .map(|attribute| {
                let prefix = attribute.prefix.as_deref().unwrap_or("-");
                format!("{prefix}:{}={}", attribute.name, attribute.value)
            })
            .collect();
        let mut expected = vec!["xmlns:p=u".into(), "xmlns:q=w".into(), "-:b=1".into()];
        expected.extend((0..count).map(|index| format!("-:a{index}=v")));
        expected.extend(["xmlns:z=x", "-:late=d", "p:late=d"].map(String::from));
        assert_eq!(attributes, expected);
    }
}
