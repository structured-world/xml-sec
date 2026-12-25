use super::*;

#[cfg(feature = "xmldsig")]
#[test]
fn scoped_parser_retains_real_tree_storage_and_releases_failures() {
    // Raw parser storage, not a surrogate input reservation, must remain
    // charged until the tree is dropped. Partial failures release it all.
    use crate::xml::dom::storage::Accounted;
    use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
    let source = "<r xmlns:p='urn:p' p:a='one&#x20;two'>left<![CDATA[middle]]>right</r>";
    for capacity in [0, 1, 127, 1024, 1 << 20] {
        let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(capacity, 1 << 20)));
        let parsed =
            Document::parse_with_storage(source, ParsingOptions::default(), Accounted(&memory));
        match parsed {
            Ok(document) => {
                assert_eq!(document.root_element().text(), Some("leftmiddleright"));
                assert_eq!(
                    document.root_element().attribute(("urn:p", "a")),
                    Some("one two")
                );
                assert!(memory.used() > 0);
                drop(document);
            }
            Err(Error::SharedExecution(MemoryError::LimitExceeded)) => {
                assert!(capacity < 1 << 20);
            }
            Err(error) => panic!("unexpected parser error: {error}"),
        }
        assert_eq!(memory.used(), 0);
    }
}

#[cfg(feature = "xmldsig")]
#[test]
fn scoped_parser_keeps_dynamic_error_labels_in_the_current_account() {
    // A fatal diagnostic must move its already-funded label out of the
    // callback bridge without formatting a native String or losing cause.
    use crate::xml::dom::storage::Accounted;
    use structured_asn1::memory::{Memory, MemoryAccount};
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
    let error = Document::parse_with_storage(
        "<unbound:root/>",
        ParsingOptions::default(),
        Accounted(&memory),
    )
    .unwrap_err();
    assert!(matches!(&error, Error::UnknownNamespace(name, _) if &**name == "unbound"));
    assert!(memory.used() > 0);
    drop(error);
    assert_eq!(memory.used(), 0);
}

#[cfg(feature = "xmldsig")]
#[test]
fn scoped_parser_cannot_erase_the_current_query_work_ceiling() {
    // Aggregate capacity/work cannot authorize construction on a query
    // whose own work allowance is zero, even for malformed input.
    use crate::xml::dom::storage::Accounted;
    use structured_asn1::{
        Encoding, Limits, Parser,
        memory::{Memory, MemoryAccount, MemoryError},
    };
    let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_work: 0,
            ..Default::default()
        },
        memory.clone(),
    );
    let reader = parser.read(&[], 0).unwrap();
    for source in ["<r/>", "<unbound:root/>"] {
        assert!(matches!(
            Document::parse_with_storage(
                source,
                ParsingOptions::default(),
                Accounted(&reader.execution())
            ),
            Err(Error::SharedExecution(MemoryError::WorkExceeded))
        ));
    }
    assert_eq!(memory.used(), 0);
    assert_eq!(memory.work_used(), 0);
}

#[test]
fn normalization_buffer_is_adopted_without_another_allocation() {
    // A completed normalization buffer already owns valid UTF-8. Moving
    // it into the tree must not allocate a second copy or a refcount block.
    let source = alloc::string::String::from("normalized text");
    let pointer = source.as_ptr();
    let stored: StringStorage<'_> = StringStorage::from_owned(source);
    assert_eq!(stored.as_str(), "normalized text");
    assert_eq!(stored.as_str().as_ptr(), pointer);
}

#[test]
fn moving_text_buffers_preserves_normalization_and_coalescing() {
    // Ownership changes must preserve one text node across literal,
    // character-reference, CDATA and included internal-entity fragments.
    for (xml, expected) in [
        (
            "<root>left<![CDATA[middle]]>right</root>",
            "leftmiddleright",
        ),
        ("<root>left&#x20;right</root>", "left right"),
        ("<root>line\r\nnext</root>", "line\nnext"),
        ("<root><![CDATA[]]>after</root>", "after"),
        (
            "<!DOCTYPE root [<!ENTITY e 'entity'>]><root>before&e;after</root>",
            "beforeentityafter",
        ),
    ] {
        let document = Document::parse_with_options(
            xml,
            ParsingOptions {
                allow_dtd: true,
                ..ParsingOptions::default()
            },
        )
        .expect("fixed normalization fixture");
        assert_eq!(document.root_element().text(), Some(expected));
        assert_eq!(document.root_element().children().count(), 1);
    }
    let document = Document::parse("<root a='line\r\nnext&#xA;end'/>")
        .expect("fixed attribute normalization fixture");
    assert_eq!(
        document.root_element().attribute("a"),
        Some("line next\nend")
    );
}
