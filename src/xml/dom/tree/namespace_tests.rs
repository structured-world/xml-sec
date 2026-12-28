//! Namespace names and scopes of the semantic tree, for every parser backend.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};
use core::fmt::Write as _;

use super::{Document, Node};
use crate::xml::dom::XmlBackend;

fn parse(xml: &str, backend: XmlBackend) -> Document<'_> {
    Document::parse_with_backend(xml, backend)
        .unwrap_or_else(|error| panic!("{backend:?}: {error}"))
}

#[test]
fn every_use_of_a_declaration_shares_its_name() {
    // A namespace name is written once and used by any number of elements and
    // attributes. Copying it into each lets a short document take thousands
    // of times its size.
    let xml =
        "<p:r xmlns:p='urn:p'><p:e p:a='' p:b=''/><p:e p:c=''><q xmlns:n='urn:n'/></p:e></p:r>";
    for backend in XmlBackend::available() {
        let document = parse(xml, backend);
        let elements = || document.descendants().filter(Node::is_element);
        let used: Vec<_> =
            elements()
                .filter_map(|element| element.tag_name().namespace())
                .chain(elements().flat_map(|element| {
                    element.attributes().filter_map(super::Attribute::namespace)
                }))
                .collect();
        assert_eq!(used, ["urn:p"; 6], "{backend:?}");
        let stored: BTreeSet<_> = used.iter().map(|name| name.as_ptr()).collect();
        assert_eq!(stored.len(), 1, "{backend:?} copies a used name");

        let bound: Vec<_> = elements()
            .map(|element| element.lookup_namespace_uri(Some("p")).expect("p is bound"))
            .collect();
        assert_eq!(bound, ["urn:p"; 4], "{backend:?}");
        let stored: BTreeSet<_> = bound.iter().map(|name| name.as_ptr()).collect();
        assert_eq!(stored.len(), 1, "{backend:?} copies an inherited binding");
    }
}

/// What the finished tree of `xml` holds, built by `backend`.
#[cfg(feature = "xmldsig")]
fn held(xml: &str, backend: XmlBackend) -> usize {
    use crate::xml::dom::{LexicalPreflight, ParsingOptions, storage::Accounted};
    use structured_asn1::memory::{Memory, MemoryAccount};

    let memory = Memory::new(alloc::sync::Arc::new(MemoryAccount::new(
        1 << 30,
        usize::MAX,
    )));
    let storage = Accounted(&memory);
    let preflight = LexicalPreflight::scan_in(xml, false, storage).expect("the scan is funded");
    let scanned = memory.used();
    let options = ParsingOptions::default();
    let document = match backend {
        #[cfg(feature = "xml-backend-xmloxide")]
        XmlBackend::Xmloxide => {
            crate::xml::dom::xmloxide::XmloxideBackend::parse_in(xml, options, &preflight, storage)
        }
        #[cfg(feature = "xml-backend-roxmltree")]
        XmlBackend::Roxmltree => crate::xml::dom::roxmltree::RoxmltreeBackend::parse_in(
            xml, options, &preflight, storage,
        ),
        _ => unreachable!("only a single parser builds a tree"),
    }
    .expect("the parse is funded");
    let held = memory.used() - scanned;
    drop(document);
    held
}

#[cfg(feature = "xmldsig")]
fn parsers() -> impl Iterator<Item = XmlBackend> {
    XmlBackend::available().filter(|&backend| backend != XmlBackend::Differential)
}

#[cfg(feature = "xmldsig")]
#[test]
fn uses_of_a_long_name_do_not_hold_it_again() {
    // 2,000 uses of a 10,000-byte name are 20 MB when each holds a copy.
    let name = format!("urn:{}", "u".repeat(10_000));
    let document = |name: &str, unused: &str| {
        let attributes = (0..1_000).fold(String::new(), |mut written, index| {
            write!(written, " p:a{index}=''").expect("a string takes text");
            written
        });
        format!(
            "<p:r xmlns:p='{name}' unused='{unused}'{attributes}>{}</p:r>",
            "<p:e/>".repeat(1_000)
        )
    };
    // Tables are reserved for the length of the input: both documents have it.
    let (used, unused) = (document(&name, "u"), document("u", &name));
    for backend in parsers() {
        let (used, unused) = (held(&used, backend), held(&unused, backend));
        assert!(
            used < unused + 5 * name.len(),
            "{backend:?} holds {used} bytes, {unused} without the uses"
        );
    }
}

#[cfg(feature = "xmldsig")]
#[test]
fn a_declaration_does_not_hold_the_inherited_bindings_again() {
    // Each child binds one prefix of its own among 1,000 inherited ones. A
    // list of all of them per child is a thousand entries for 20 bytes read.
    let document = |inherited: usize| {
        let declarations = (0..inherited).fold(String::new(), |mut written, index| {
            write!(written, " xmlns:n{index}='urn:{index}'").expect("a string takes text");
            written
        });
        format!(
            "<r{declarations}>{}</r>",
            "<e xmlns:own='u'/>".repeat(1_000)
        )
    };
    for backend in parsers() {
        let added = held(&document(1_000), backend) - held(&document(1), backend);
        // The bindings themselves, and what 1,000 children add for them.
        assert!(
            added < 1_000 * 1_000,
            "{backend:?} holds {added} bytes more"
        );
    }
}

#[test]
fn scopes_follow_the_declarations_around_an_element() {
    // Bindings are kept in shared runs. Siblings extend and rebind the same
    // inherited scope, across a run's end, without seeing one another.
    type Scope = BTreeMap<Option<String>, String>;

    /// Writes elements with declarations chosen by `seed` and records the
    /// scope of each in document order.
    fn write_element(
        seed: &mut u32,
        depth: u32,
        scope: &Scope,
        xml: &mut String,
        all: &mut Vec<Scope>,
    ) {
        let mut choose = |below: u32| {
            *seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (*seed >> 16) % below
        };
        let mut scope = scope.clone();
        let mut declared = Scope::new();
        for _ in 0..choose(24) {
            let prefix = match choose(90) {
                0 => None,
                index => Some(format!("n{index}")),
            };
            let name = match (&prefix, choose(4)) {
                (None, 0) => String::new(),
                _ => format!("urn:{}", choose(1_000)),
            };
            declared.insert(prefix, name);
        }
        let children = if depth == 0 { 0 } else { 1 + choose(3) };
        xml.push_str("<e");
        for (prefix, name) in &declared {
            match prefix {
                None => write!(xml, " xmlns='{name}'"),
                Some(prefix) => write!(xml, " xmlns:{prefix}='{name}'"),
            }
            .expect("a string takes text");
        }
        xml.push('>');
        scope.extend(declared);
        all.push(scope.clone());
        for _ in 0..children {
            write_element(seed, depth - 1, &scope, xml, all);
        }
        xml.push_str("</e>");
    }

    for mut seed in 0..20 {
        let (mut xml, mut expected) = (String::new(), Vec::new());
        write_element(&mut seed, 5, &Scope::new(), &mut xml, &mut expected);
        for backend in XmlBackend::available() {
            let document = parse(&xml, backend);
            let elements: Vec<_> = document.descendants().filter(Node::is_element).collect();
            assert_eq!(elements.len(), expected.len());
            for (element, expected) in elements.into_iter().zip(&expected) {
                let bindings: Vec<_> = element
                    .namespaces()
                    .map(|binding| (binding.name(), binding.uri()))
                    .collect();
                assert_eq!(element.namespaces().len(), expected.len(), "{backend:?}");
                assert_eq!(bindings.len(), expected.len(), "{backend:?}");
                let read: BTreeMap<_, _> = bindings.iter().copied().collect();
                let expected: BTreeMap<_, _> = expected
                    .iter()
                    .map(|(prefix, name)| (prefix.as_deref(), name.as_str()))
                    .collect();
                assert_eq!(read, expected, "{backend:?}");
                // A binding is also reached by its place in the scope.
                for (place, &binding) in bindings.iter().enumerate() {
                    let mut rest = element.namespaces();
                    let found = rest.nth(place).expect("the scope has this place");
                    assert_eq!((found.name(), found.uri()), binding, "{backend:?}");
                    assert_eq!(rest.len(), bindings.len() - place - 1, "{backend:?}");
                    let next = rest.next().map(|binding| (binding.name(), binding.uri()));
                    assert_eq!(next, bindings.get(place + 1).copied(), "{backend:?}");
                }
                assert!(element.namespaces().nth(bindings.len()).is_none());
            }
        }
    }
}
