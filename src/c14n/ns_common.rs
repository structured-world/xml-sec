//! Shared namespace-declaration pipeline for C14N.
//!
//! Both inclusive and exclusive canonicalization follow the same pipeline:
//! filter candidates → suppress redundant → suppress spurious `xmlns=""` →
//! sort by prefix → update rendered map. The only difference is the predicate
//! that decides which namespace bindings are candidates for emission.

use crate::xml::dom::Node;
use crate::xml::dom::storage::Storage as DomStorage;

use super::C14nError;
use super::NodeVisibility;
use super::prefix::has_in_scope_default_namespace;
use super::scratch::{
    Declarations, List, NamespaceMap, NamespaceRendering, NamespaceState, Scratch, changed,
};

/// Collect, filter, and sort namespace declarations for a single element.
///
/// Walks every in-scope namespace binding reported by roxmltree, applies
/// `include_prefix` to decide whether the binding is a candidate, then runs
/// the shared suppression / sort / map-update pipeline.
///
/// # Arguments
///
/// * `node` — element being serialized.
/// * `parent_rendered` — prefix→URI map of what the nearest output ancestor
///   already declared in the canonical form.
/// * `include_prefix` — mode-specific predicate. Called with `(prefix, uri)`;
///   returns `true` if the binding is a candidate for emission.
///   - Inclusive C14N: always returns `true`.
///   - Exclusive C14N: returns `true` for visibly-utilized prefixes and
///     prefixes forced via `InclusiveNamespaces PrefixList`.
///
/// * `decls` — empty on entry; receives the declarations to emit, sorted.
///
/// # Returns
///
/// The binding map for child elements, `None` when it is `parent_rendered`.
pub(super) fn collect_ns_declarations<'a, S: Scratch, D: DomStorage>(
    node: Node<'a, '_, D>,
    parent_rendered: &S::Namespaces<'a>,
    visibility: Option<&dyn NodeVisibility<D>>,
    reset_invisible_binding: impl Fn(&str) -> bool,
    include_prefix: impl Fn(&str, &str) -> Result<bool, C14nError>,
    decls: &mut Declarations<'a, S>,
    scratch: &S,
) -> Result<NamespaceRendering<'a, S>, C14nError> {
    debug_assert!(decls.is_empty());
    let mut rendered = None;

    for (ordinal, ns) in node.namespaces().enumerate() {
        let prefix = ns.name().unwrap_or(""); // None = default namespace
        let uri = ns.uri();
        scratch.charge(prefix.len().checked_add(uri.len()).ok_or(
            C14nError::OutputLimitExceeded {
                max_bytes: usize::MAX,
            },
        )?)?;

        if let Some(set) = visibility
            && !set.contains_namespace_at(node, ordinal, ns)?
        {
            // Canonical XML subset state tracks namespace nodes present on the
            // nearest output ancestor, not merely declarations still in XML
            // scope. A binding excluded on this element must be eligible for
            // redeclaration if XPath includes it again on a descendant.
            if reset_invisible_binding(prefix) {
                if prefix.is_empty()
                    && parent_rendered
                        .get("", false)?
                        .uri()
                        .is_some_and(|uri| !uri.is_empty())
                {
                    decls.push(("", ""))?;
                }
                changed(&mut rendered, parent_rendered)?.remove(prefix)?;
            }
            continue;
        }

        // The `xml` prefix namespace is never declared in canonical XML.
        if prefix == "xml" {
            continue;
        }

        // Mode-specific filter: inclusive accepts all, exclusive accepts
        // only visibly-utilized and forced prefixes.
        if !include_prefix(prefix, uri)? {
            continue;
        }

        if needs_declaration(prefix, uri, parent_rendered.get(prefix, false)?, || {
            has_in_scope_default_namespace(node)
        }) {
            decls.push((prefix, uri))?;
        }
    }

    // Sort namespace declarations by prefix (lexicographic, "" sorts first).
    decls.sort(|a, b| {
        scratch.charge(a.0.len().min(b.0.len()))?;
        Ok(a.0.cmp(b.0))
    })?;

    // Update the rendered map for child elements.
    for &(prefix, uri) in decls.iter() {
        changed(&mut rendered, parent_rendered)?.insert(prefix, false, Some(uri))?;
    }

    Ok(rendered)
}

/// Whether a candidate binding is declared, given what the nearest output
/// ancestor rendered for `prefix`.
///
/// A binding the ancestor already rendered is redundant, and `xmlns=""` is
/// spurious unless it undeclares a default namespace. The source ancestors
/// (`has_in_scope_default`) decide that too, since in a document subset the
/// output ancestors may be absent.
fn needs_declaration(
    prefix: &str,
    uri: &str,
    rendered: NamespaceState<'_>,
    has_in_scope_default: impl FnOnce() -> bool,
) -> bool {
    if rendered.uri() == Some(uri) {
        return false;
    }
    !prefix.is_empty() || !uri.is_empty() || rendered.is_present() || has_in_scope_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::scratch::{Native, Scratch};
    use super::*;
    use crate::xml::dom::Document;
    use std::collections::HashMap;

    // Preserve the original golden fixture interface while the production
    // pipeline borrows names instead of allocating String copies per node.
    fn collect_ns_declarations(
        node: Node<'_, '_>,
        parent: &HashMap<String, String>,
        visibility: Option<&dyn NodeVisibility>,
        reset: impl Fn(&str) -> bool,
        include: impl Fn(&str, &str) -> bool,
    ) -> (Vec<(String, String)>, HashMap<String, String>) {
        let mut namespaces = Native.namespaces();
        for (prefix, uri) in parent {
            namespaces.insert(prefix, false, Some(uri)).unwrap();
        }
        let mut declarations = Native.values();
        let rendered = super::collect_ns_declarations(
            node,
            &namespaces,
            visibility,
            reset,
            |p, u| Ok(include(p, u)),
            &mut declarations,
            &Native,
        )
        .unwrap();
        (
            declarations
                .into_iter()
                .map(|(p, u)| (p.to_owned(), u.to_owned()))
                .collect(),
            rendered
                .unwrap_or(namespaces)
                .into_pairs()
                .map(|(p, u)| (p.to_owned(), u.to_owned()))
                .collect(),
        )
    }

    /// Helper: run the pipeline with an accept-all predicate (inclusive behavior).
    fn collect_all(xml: &str) -> Vec<(String, String)> {
        let doc = Document::parse(xml).expect("parse");
        let root = doc.root_element();
        let (decls, _) =
            collect_ns_declarations(root, &HashMap::new(), None, |_| false, |_, _| true);
        decls
    }

    #[test]
    fn xml_prefix_excluded() {
        // xml: is always in scope but must never appear in declarations.
        let decls = collect_all(r#"<root xmlns:a="http://a.com"/>"#);
        assert!(
            decls.iter().all(|(p, _)| p != "xml"),
            "xml prefix must be excluded"
        );
    }

    #[test]
    fn sorted_by_prefix() {
        let decls =
            collect_all(r#"<root xmlns:z="http://z" xmlns:a="http://a" xmlns="http://d"/>"#);
        let prefixes: Vec<&str> = decls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(prefixes, vec!["", "a", "z"]);
    }

    #[test]
    fn redundant_suppressed() {
        let doc = Document::parse(r#"<root xmlns:a="http://a"><child/></root>"#).expect("parse");
        let root = doc.root_element();
        let (_, rendered) =
            collect_ns_declarations(root, &HashMap::new(), None, |_| false, |_, _| true);

        let child = root.first_element_child().expect("child");
        let (decls, _) = collect_ns_declarations(child, &rendered, None, |_| false, |_, _| true);
        assert!(decls.is_empty(), "child must not redeclare a:");
    }

    #[test]
    fn spurious_xmlns_empty_suppressed() {
        // No default namespace in scope → xmlns="" must not appear.
        let decls = collect_all(r#"<root xmlns=""/>"#);
        assert!(
            decls.is_empty(),
            "xmlns=\"\" without a default ns in scope is spurious"
        );
    }

    #[test]
    fn xmlns_empty_emitted_for_undeclaration() {
        let doc = Document::parse(r#"<root xmlns="http://example.com"><child xmlns=""/></root>"#)
            .expect("parse");
        let root = doc.root_element();
        let (_, rendered) =
            collect_ns_declarations(root, &HashMap::new(), None, |_| false, |_, _| true);

        let child = root.first_element_child().expect("child");
        let (decls, _) = collect_ns_declarations(child, &rendered, None, |_| false, |_, _| true);
        assert!(
            decls.iter().any(|(p, u)| p.is_empty() && u.is_empty()),
            "xmlns=\"\" must be emitted to undeclare default ns"
        );
    }

    #[test]
    fn predicate_filters_prefixes() {
        let doc =
            Document::parse(r#"<root xmlns:a="http://a" xmlns:b="http://b" xmlns:c="http://c"/>"#)
                .expect("parse");
        let root = doc.root_element();
        // Only accept prefix "b".
        let (decls, _) =
            collect_ns_declarations(root, &HashMap::new(), None, |_| false, |p, _| p == "b");
        assert_eq!(decls.len(), 1);
        assert_eq!(decls[0].0, "b");
    }
}
