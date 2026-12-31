//! `xml:base` URI fixup for C14N 1.1 document subsets.
//!
//! When C14N 1.1 processes a document subset and an element's parent is
//! outside the node set, `xml:base` values must be resolved to effective
//! URIs per [RFC 3986 §5](https://www.rfc-editor.org/rfc/rfc3986#section-5).
//! The effective URI is absolute only if the ancestor chain includes an
//! absolute (scheme-bearing) base; otherwise it may remain relative.
//!
//! This module provides a minimal RFC 3986 relative URI resolver — just
//! enough for `xml:base` fixup. It is NOT a general-purpose URI library.

#[cfg(any(feature = "xmldsig", test))]
use alloc::string::String;
use core::cell::Cell;

#[cfg(any(feature = "xmldsig", feature = "xslt", test))]
use crate::xml::dom::Node;
#[cfg(feature = "xmldsig")]
use crate::xml::dom::storage::Storage as DomStorage;

use super::C14nError;
#[cfg(any(feature = "xmldsig", feature = "xslt", test))]
use super::NodeVisibility;
use super::element::{AttributeView, ElementView, Subset};
#[cfg(any(feature = "xmldsig", test))]
use super::scratch::Native;
use super::scratch::{List, Scratch, Text, TextBuilder};

/// The XML namespace URI.
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Deterministic limits shared by XML Base consumers in one operation.
pub(crate) struct XmlBaseResolutionBudget {
    remaining_bytes: Cell<usize>,
    max_bytes: usize,
    max_components: usize,
}

impl Default for XmlBaseResolutionBudget {
    fn default() -> Self {
        Self::with_limits(
            crate::hard_limits::XML_BASE_COMPONENT_CEILING,
            crate::hard_limits::XML_BASE_RESOLUTION_BYTE_CEILING,
        )
    }
}

impl XmlBaseResolutionBudget {
    pub(crate) fn with_limits(max_components: usize, max_bytes: usize) -> Self {
        Self {
            remaining_bytes: Cell::new(max_bytes),
            max_bytes,
            max_components,
        }
    }

    /// The engine-neutral limits still admissible: the components of one
    /// resolution, and what remains of the bytes.
    #[cfg(feature = "xslt")]
    pub(crate) fn remaining(&self) -> xml_sec_xslt::XmlBaseBudget {
        xml_sec_xslt::XmlBaseBudget {
            components: self.max_components,
            bytes: self.remaining_bytes.get(),
        }
    }

    /// The bytes charged so far, of the maximum.
    #[cfg(feature = "xmldsig")]
    pub(crate) fn consumed(&self) -> usize {
        // The remainder only shrinks from the maximum.
        self.max_bytes - self.remaining_bytes.get()
    }

    pub(crate) fn check_components(&self, actual: usize) -> Result<(), XmlBaseResolutionError> {
        if actual > self.max_components {
            return Err(XmlBaseResolutionError::Components {
                maximum: self.max_components,
                actual,
            });
        }
        Ok(())
    }

    pub(crate) fn charge_bytes(&self, bytes: usize) -> Result<(), XmlBaseResolutionError> {
        let remaining = self.remaining_bytes.get();
        let Some(next) = remaining.checked_sub(bytes) else {
            self.remaining_bytes.set(0);
            return Err(XmlBaseResolutionError::Bytes {
                maximum: self.max_bytes,
                actual: self
                    .max_bytes
                    .saturating_add(bytes.saturating_sub(remaining)),
            });
        };
        self.remaining_bytes.set(next);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum XmlBaseResolutionError {
    #[error("XML Base resolution exceeds maximum of {maximum} inherited components: got {actual}")]
    Components { maximum: usize, actual: usize },
    #[error("XML Base resolution exceeds cumulative maximum of {maximum} bytes: got {actual}")]
    Bytes { maximum: usize, actual: usize },
}

/// Compute the effective `xml:base` for an element by resolving the ancestor
/// chain per [RFC 3986 §5](https://www.rfc-editor.org/rfc/rfc3986#section-5).
///
/// Walks from `start` up the ancestor chain, collecting `xml:base` values
/// from each element. If a `node_set` is provided, the walk stops at the
/// nearest included ancestor that emits its own non-empty `xml:base` in the
/// canonical output. A selected element without such an attribute is not a
/// boundary: inherited source context may still be absent from the output.
/// Likewise, an included ancestor with an excluded `xml:base` attribute is not
/// a boundary because its hidden base still contributes to descendants.
/// The collected bases are resolved from the topmost to the closest.
///
/// The resulting reference is absolute only if some ancestor `xml:base`
/// (or the effective base at that point) is absolute; otherwise it may be
/// a relative reference.
///
/// Returns `None` if the considered ancestor chain has no non-empty
/// `xml:base` attribute.
#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test XML Base fixtures stay within the default implementation ceilings"
)]
pub(crate) fn compute_effective_xml_base(
    start: Node<'_, '_>,
    visibility: Option<&dyn NodeVisibility>,
) -> Option<String> {
    compute_effective_xml_base_with_budget(start, visibility, &XmlBaseResolutionBudget::default())
        .expect("test XML Base fixtures stay within implementation ceilings")
}

/// Budgeted form used for attacker-controlled `XMLDSig` URI resolution.
#[cfg(test)]
pub(crate) fn compute_effective_xml_base_with_budget(
    start: Node<'_, '_>,
    visibility: Option<&dyn NodeVisibility>,
    budget: &XmlBaseResolutionBudget,
) -> Result<Option<String>, XmlBaseResolutionError> {
    compute_effective_xml_base_in(start, visibility, budget, &Native)
        .map_err(|error| native_policy_error(&error))
}

/// The effective `xml:base` of `element`, from its own attribute and its
/// ancestors' resolved in order from `document_base`, the base URI of the
/// document they were read from (XML Base section 4.2), within `budget` and
/// stored in `scratch`, with the number of values it resolved; `None` when
/// neither a value nor the document gives one.
#[cfg(feature = "xslt")]
pub(crate) fn effective_xml_base_in<S: Scratch>(
    element: Node<'_, '_>,
    document_base: Option<&str>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<(S::Text, usize)>, C14nError> {
    let outermost = Outermost::Resolved(document_base);
    let whole: Option<&dyn NodeVisibility> = None;
    let effective =
        compute_effective_xml_base_counted_in(element, whole, outermost, budget, scratch)?;
    or_document_base(effective, document_base, budget, scratch)
}

/// `effective`, or the document's base itself, held in `scratch`, when no
/// `xml:base` value applies; the document's base is no value, so its count
/// is none.
#[cfg(feature = "xslt")]
fn or_document_base<S: Scratch>(
    effective: Option<(S::Text, usize)>,
    document_base: Option<&str>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<(S::Text, usize)>, C14nError> {
    match (effective, document_base) {
        (None, Some(document)) => {
            budget
                .charge_bytes(document.len())
                .map_err(super::serialize::map_xml_base_error)?;
            Ok(Some((scratch.text(&[document])?, 0)))
        }
        (effective, _) => Ok(effective),
    }
}

/// The non-empty `xml:base` `element` declares itself.
#[cfg(feature = "xslt")]
pub(crate) fn own_xml_base<'a>(element: Node<'a, '_>) -> Option<&'a str> {
    xml_base_value(element)
}

/// The effective base of the `xml:base` values `bases`, outermost first, as
/// [`effective_xml_base_in`] resolves the same values read from the tree, with
/// the same charges to `budget` and `scratch` and the same count; `None` when
/// neither a value nor `document_base` gives one.
#[cfg(feature = "xslt")]
pub(crate) fn resolve_xml_base_chain_in<S: Scratch>(
    bases: &[String],
    document_base: Option<&str>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<(S::Text, usize)>, C14nError> {
    for (count, base) in bases.iter().rev().enumerate() {
        budget
            .check_components(count + 1)
            .map_err(super::serialize::map_xml_base_error)?;
        budget
            .charge_bytes(base.len())
            .map_err(super::serialize::map_xml_base_error)?;
    }
    let effective = fold_xml_bases_in(
        Outermost::Resolved(document_base),
        bases.iter().map(String::as_str),
        budget,
        scratch,
    )?
    .map(|effective| (effective, bases.len()));
    or_document_base(effective, document_base, budget, scratch)
}

/// How the outermost `xml:base` value starts a fold.
#[derive(Clone, Copy)]
enum Outermost<'a> {
    /// As written: the C14N 1.1 fixup joins the values from it (C14N 1.1
    /// section 2.4).
    Written,
    /// Resolved as a URI reference (XML Base section 4.2): against the base
    /// URI of the document the values were read from, or, without one, an
    /// absolute value to its target (RFC 3986 section 5.2.2); a relative
    /// value without one stands as written.
    #[cfg_attr(
        not(any(feature = "xslt", feature = "xmldsig")),
        expect(dead_code, reason = "only XML Base resolution of URIs reads it")
    )]
    Resolved(Option<&'a str>),
}

/// The base `values`, outermost first, resolve to in order, each against the
/// base before it, the outermost as `outermost` starts it; `None` when there
/// are no values. The document's base is resolved against in place, never
/// copied.
fn fold_xml_bases_in<'v, S: Scratch>(
    outermost: Outermost<'_>,
    mut values: impl Iterator<Item = &'v str>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<S::Text>, C14nError> {
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let merge = match outermost {
        Outermost::Written => UriMerge::C14nJoin,
        Outermost::Resolved(_) => UriMerge::Resolution,
    };
    let mut effective = match outermost {
        Outermost::Resolved(Some(document)) => {
            resolve_uri_with_budget_in(document, first, merge, budget, scratch)?
        }
        // A network-path or absolute-path value is no less a URI reference:
        // its dot segments go before a child merges under it, as they do in
        // the XSLT engine's resolution of the same value.
        Outermost::Resolved(None) if has_scheme(first) || first.starts_with('/') => {
            resolve_uri_with_budget_in("", first, merge, budget, scratch)?
        }
        Outermost::Resolved(None) | Outermost::Written => {
            budget
                .charge_bytes(first.len())
                .map_err(super::serialize::map_xml_base_error)?;
            scratch.text(&[first])?
        }
    };
    for relative in values {
        effective =
            resolve_uri_with_budget_in(effective.view()?, relative, merge, budget, scratch)?;
    }
    Ok(Some(effective))
}

/// What a merge of a reference with a base is for, which decides the parent
/// segments the merged path keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum UriMerge {
    /// The C14N 1.1 joining of `xml:base` values (C14N 1.1 section 2.4),
    /// which keeps the leading `../` segments it cannot remove.
    C14nJoin,
    /// RFC 3986 section 5.2 resolution to a target, whose path drops them
    /// once a scheme makes it final.
    Resolution,
}

/// The policy refusal an XML Base resolution reported, if it was one.
#[cfg(feature = "xslt")]
pub(crate) const fn xml_base_policy_error(error: &C14nError) -> Option<XmlBaseResolutionError> {
    match *error {
        C14nError::XmlBaseComponentsTooLarge { max, actual } => {
            Some(XmlBaseResolutionError::Components {
                maximum: max,
                actual,
            })
        }
        C14nError::XmlBaseResolutionTooLarge { max_bytes, actual } => {
            Some(XmlBaseResolutionError::Bytes {
                maximum: max_bytes,
                actual,
            })
        }
        _ => None,
    }
}

pub(super) fn compute_effective_xml_base_in<'n, S: Scratch, E: ElementView<'n>>(
    start: E,
    visibility: impl Subset<'n, E>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<S::Text>, C14nError> {
    Ok(compute_effective_xml_base_counted_in(
        start,
        visibility,
        Outermost::Written,
        budget,
        scratch,
    )?
    .map(|(base, _)| base))
}

/// [`compute_effective_xml_base_in`] with its outermost value started as
/// `outermost` (see [`fold_xml_bases_in`]), with the number of values it
/// resolved.
fn compute_effective_xml_base_counted_in<'n, S: Scratch, E: ElementView<'n>>(
    start: E,
    visibility: impl Subset<'n, E>,
    outermost: Outermost<'_>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<Option<(S::Text, usize)>, C14nError> {
    let mut bases = scratch.values();
    let mut current = Some(start);
    while let Some(node) = current {
        scratch.charge(1)?;
        if node.is_element() {
            for attribute in node.attributes() {
                scratch.charge(attribute.name().len().saturating_add(1))?;
            }
            let base = xml_base_value(node);
            if !visibility.is_whole_document() && preserves_xml_base_context(node, visibility)? {
                break;
            }
            if let Some(base) = base {
                let component_count = bases.len().saturating_add(1);
                budget
                    .check_components(component_count)
                    .map_err(super::serialize::map_xml_base_error)?;
                budget
                    .charge_bytes(base.len())
                    .map_err(super::serialize::map_xml_base_error)?;
                bases.push(base)?;
            }
        }
        current = node.parent();
    }

    let components = bases.len();
    Ok(
        fold_xml_bases_in(outermost, bases.iter().rev().copied(), budget, scratch)?
            .map(|effective| (effective, components)),
    )
}

pub(super) fn resolve_uri_with_budget_in<S: Scratch>(
    base: &str,
    reference: &str,
    merge: UriMerge,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    let input_bytes = base
        .len()
        .checked_add(reference.len())
        .and_then(|bytes| bytes.checked_add(1))
        .ok_or_else(|| {
            super::serialize::map_xml_base_error(XmlBaseResolutionError::Bytes {
                maximum: budget.max_bytes,
                actual: usize::MAX,
            })
        })?;
    budget
        .charge_bytes(input_bytes)
        .map_err(super::serialize::map_xml_base_error)?;
    let resolved = resolve_uri_in(base, reference, merge, scratch)?;
    budget
        .charge_bytes(resolved.view()?.len())
        .map_err(super::serialize::map_xml_base_error)?;
    Ok(resolved)
}

#[cfg(any(feature = "xmldsig", test))]
fn native_policy_error(error: &C14nError) -> XmlBaseResolutionError {
    // Native scratch cannot refuse execution/storage; the shared kernel can
    // return only these two policy failures for the legacy native entry points.
    match error {
        C14nError::XmlBaseComponentsTooLarge { max, actual } => {
            XmlBaseResolutionError::Components {
                maximum: *max,
                actual: *actual,
            }
        }
        C14nError::XmlBaseResolutionTooLarge { max_bytes, actual } => {
            XmlBaseResolutionError::Bytes {
                maximum: *max_bytes,
                actual: *actual,
            }
        }
        _ => unreachable!("native scratch has no fallible resource domain"),
    }
}

/// Resolve a reference against inherited XML Base without traversing ancestors
/// when the reference already supplies an RFC 3986 scheme.
#[cfg(feature = "xmldsig")]
pub(crate) fn resolve_uri_from_node_with_budget(
    origin: Node<'_, '_>,
    reference: &str,
    budget: &XmlBaseResolutionBudget,
) -> Result<String, XmlBaseResolutionError> {
    resolve_uri_from_node_with_document_base_with_budget(origin, reference, None, budget)
}

/// Resolve a URI against an owning external document and its inherited XML Base.
#[cfg(feature = "xmldsig")]
pub(crate) fn resolve_uri_from_node_with_document_base_with_budget(
    origin: Node<'_, '_>,
    reference: &str,
    document_base: Option<&str>,
    budget: &XmlBaseResolutionBudget,
) -> Result<String, XmlBaseResolutionError> {
    resolve_uri_from_node_in(origin, reference, document_base, budget, &Native)
        .map_err(|error| native_policy_error(&error))
}

#[cfg(feature = "xmldsig")]
pub(crate) fn resolve_uri_from_node_in<S: Scratch, D: DomStorage>(
    origin: Node<'_, '_, D>,
    reference: &str,
    document_base: Option<&str>,
    budget: &XmlBaseResolutionBudget,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    scratch.charge(reference.len())?;
    let merge = UriMerge::Resolution;
    if has_scheme(reference) {
        return resolve_uri_with_budget_in("", reference, merge, budget, scratch);
    }
    // The inherited values resolve in order from the document's base (XML
    // Base section 4.2), not folded alone and then placed under it.
    let outermost = Outermost::Resolved(document_base);
    let whole: Option<&dyn NodeVisibility<D>> = None;
    match compute_effective_xml_base_counted_in(origin, whole, outermost, budget, scratch)? {
        Some((base, _)) => {
            resolve_uri_with_budget_in(base.view()?, reference, merge, budget, scratch)
        }
        None => resolve_uri_with_budget_in(
            document_base.unwrap_or(""),
            reference,
            merge,
            budget,
            scratch,
        ),
    }
}

/// Whether a selected element establishes its source `xml:base` context in the
/// canonical output and therefore forms a boundary for descendant fixup.
pub(super) fn preserves_xml_base_context<'n, E: ElementView<'n>>(
    node: E,
    visibility: impl Subset<'n, E>,
) -> Result<bool, C14nError> {
    Ok(visibility.contains_element(node)?
        && xml_base_value(node).is_some()
        && visibility.contains_attribute(node, Some(XML_NS), "base")?)
}

/// Get the `xml:base` attribute value from an element, if present.
///
/// Per RFC 3986, an empty reference resolves to the current base. We
/// therefore treat `xml:base=""` as if no `xml:base` were present.
fn xml_base_value<'a>(element: impl ElementView<'a>) -> Option<&'a str> {
    for attribute in element.attributes() {
        if attribute.namespace() == Some(XML_NS) && attribute.name() == "base" {
            let value = attribute.value();
            if value.is_empty() {
                return None;
            }
            return Some(value);
        }
    }
    None
}

/// Resolve a URI reference against a base URI per RFC 3986 §5.2.2.
///
/// C14N 1.1 §2.4 explicitly specifies RFC 3986 §5 for `xml:base` resolution:
/// "IRI resolution of relative references is performed as described in
/// Section 5 of [RFC 3986]." No C14N-specific deviations from RFC 3986.
///
/// Handles: absolute references (with scheme), authority overrides (`//`),
/// absolute paths (`/`), relative paths, and empty references.
///
/// **When base has no scheme** (schemeless/relative base), full RFC 3986
/// resolution is not possible, but path-merge and dot-segment removal are
/// still performed so that chained relative `xml:base` values collapse
/// correctly (e.g. `a/b/` + `c/` → `a/b/c/`). The result remains relative.
#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "native scratch storage is unmetered, so the resolution cannot be refused"
)]
pub(crate) fn resolve_uri(base: &str, reference: &str) -> String {
    resolve_uri_in(base, reference, UriMerge::Resolution, &Native)
        .expect("native URI storage is unmetered")
}

/// [`resolve_uri_in`] under a base without a scheme: an ordinary relative
/// path or a network-path reference, whose authority is kept apart while the
/// same RFC 3986 path merge and normalization rules apply.
fn resolve_under_schemeless_base_in<S: Scratch>(
    base: &str,
    reference: &str,
    merge: UriMerge,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    scratch.charge(reference.len().saturating_mul(2))?;
    let (ref_path, ref_suffix) = split_path_suffix(reference);
    if let Some((authority, path)) = parse_network_path(ref_path) {
        let path = normalized_path_in(path, (true, false), merge, scratch)?;
        return scratch.text(&["//", authority, path.view()?, ref_suffix]);
    }
    scratch.charge(base.len().saturating_mul(2))?;
    let (base_path_with_authority, _) = split_path_suffix(base);
    let network_base = parse_network_path(base_path_with_authority);
    if ref_path.starts_with('/') {
        let path = normalized_path_in(ref_path, (true, false), merge, scratch)?;
        return match network_base {
            Some((authority, _)) => scratch.text(&["//", authority, path.view()?, ref_suffix]),
            None => scratch.text(&[
                schemeless_path_lead(path.view()?, scratch)?,
                path.view()?,
                ref_suffix,
            ]),
        };
    }
    let (base_path, authority) = match network_base {
        Some((authority, path)) => (path, Some(authority)),
        None => (base_path_with_authority, None),
    };
    let joined = joined_base_in(base_path, merge, scratch)?;
    let base_path = match &joined {
        Some(joined) => joined.view()?,
        None => base_path,
    };
    let merged = merge_paths_in(base_path, ref_path, authority.is_some(), scratch)?;
    let cleaned = normalized_path_in(merged.view()?, (true, false), merge, scratch)?;
    match authority {
        Some(authority) => scratch.text(&["//", authority, cleaned.view()?, ref_suffix]),
        None => scratch.text(&[
            schemeless_path_lead(cleaned.view()?, scratch)?,
            cleaned.view()?,
            ref_suffix,
        ]),
    }
}

#[expect(
    clippy::expect_used,
    reason = "has_scheme accepted the reference, so parse_base finds its scheme"
)]
fn resolve_uri_in<S: Scratch>(
    base: &str,
    reference: &str,
    merge: UriMerge,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    // The C14N 1.1 join ignores the reference's fragment: "After parsing R
    // set R.fragment = null" (C14N 1.1 section 2.4).
    let reference = match merge {
        UriMerge::C14nJoin => {
            scratch.charge(reference.len())?;
            reference
                .split_once('#')
                .map_or(reference, |(kept, _)| kept)
        }
        UriMerge::Resolution => reference,
    };
    // Empty reference → base URI
    if reference.is_empty() {
        return match merge {
            UriMerge::Resolution => scratch.text(&[base]),
            UriMerge::C14nJoin => c14n_join_empty_in(base, scratch),
        };
    }

    // A scheme-bearing reference supplies every target component, but RFC 3986
    // section 5.2.2 still requires dot-segment removal from its path.
    // has_scheme performs find(':') and a bounded scheme-byte scan.
    scratch.charge(reference.len().saturating_mul(2))?;
    if has_scheme(reference) {
        scratch.charge(reference.len())?;
        let (absolute, suffix) = split_path_suffix(reference);
        // parse_base: has_scheme (two scans), find(':') and at most three
        // delimiter searches in the authority. Admit before those scans.
        scratch.charge(absolute.len().saturating_mul(6))?;
        let parts = parse_base(absolute).expect("has_scheme accepted the absolute reference");
        let path = remove_dot_segments_in(parts.path, (false, true), scratch)?;
        return recompose_in(parts.scheme, parts.authority, path.view()?, suffix, scratch);
    }

    // Query- and fragment-only references preserve the complete base path for
    // both absolute and relative bases (RFC 3986 section 5.2.2).
    if reference.starts_with('?') {
        scratch.charge(base.len().saturating_mul(2))?;
        return scratch.text(&[strip_query_fragment(base), reference]);
    }
    if reference.starts_with('#') {
        scratch.charge(base.len())?;
        return scratch.text(&[base.split('#').next().unwrap_or(base), reference]);
    }

    // Parse base URI components
    scratch.charge(base.len().saturating_mul(6))?;
    let Some(base_parts) = parse_base(base) else {
        return resolve_under_schemeless_base_in(base, reference, merge, scratch);
    };
    let scheme = base_parts.scheme;
    let authority = base_parts.authority;
    let base_path = base_parts.path;

    // Split reference into path and query/fragment suffix. We apply
    // remove_dot_segments only to the path portion, then reattach the
    // query/fragment to the result.
    scratch.charge(reference.len())?;
    let (ref_path, ref_suffix) = split_path_suffix(reference);

    // Reference starts with // → authority override (RFC 3986 §5.2.2:
    // the path component must still be normalized).
    if let Some(rest) = ref_path.strip_prefix("//") {
        scratch.charge(rest.len().saturating_mul(3))?;
        let mut auth_end = rest.len();
        for ch in ['/', '?', '#'] {
            if let Some(pos) = rest.find(ch)
                && pos < auth_end
            {
                auth_end = pos;
            }
        }
        let new_authority = &rest[..auth_end];
        let new_path = normalized_path_in(&rest[auth_end..], (true, false), merge, scratch)?;
        return recompose_in(
            scheme,
            Some(new_authority),
            new_path.view()?,
            ref_suffix,
            scratch,
        );
    }

    // Reference starts with / → absolute path
    if ref_path.starts_with('/') {
        let cleaned = normalized_path_in(ref_path, (true, false), merge, scratch)?;
        return recompose_in(scheme, authority, cleaned.view()?, ref_suffix, scratch);
    }

    // Relative path — merge with base path (strip query/fragment from
    // base_path first, since merge operates on the path component only).
    scratch.charge(base_path.len().saturating_mul(2))?;
    let clean_base_path = strip_query_fragment(base_path);
    let joined = joined_base_in(clean_base_path, merge, scratch)?;
    let clean_base_path = match &joined {
        Some(joined) => joined.view()?,
        None => clean_base_path,
    };
    let merged = merge_paths_in(clean_base_path, ref_path, authority.is_some(), scratch)?;
    // A base with a scheme makes the merged path final, so `a/..` keeps its
    // slash (section 5.2.4). A resolution drops the parents above its start;
    // the C14N 1.1 joining keeps them (C14N 1.1 section 2.4).
    let keep_parents = merge == UriMerge::C14nJoin;
    let cleaned = normalized_path_in(merged.view()?, (keep_parents, true), merge, scratch)?;
    recompose_in(scheme, authority, cleaned.view()?, ref_suffix, scratch)
}

/// Check if a URI string has a scheme (e.g., `http:`, `urn:`).
pub(crate) fn has_scheme(uri: &str) -> bool {
    scheme_end(uri).is_some()
}

/// The position of the `:` ending `uri`'s scheme, if it has one, found in
/// one pass that stops at the first byte a scheme cannot hold.
fn scheme_end(uri: &str) -> Option<usize> {
    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), followed by ":"
    // (RFC 3986 section 3.1).
    let bytes = uri.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    for (index, &byte) in bytes.iter().enumerate().skip(1) {
        if byte == b':' {
            return Some(index);
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return None;
        }
    }
    None
}

/// Parsed base URI components.
struct BaseParts<'a> {
    scheme: &'a str,
    /// `Some("")` = authority present but empty (e.g., `file:///path`).
    /// `None` = no authority (e.g., `urn:foo:bar`).
    authority: Option<&'a str>,
    path: &'a str,
}

/// Parse a base URI into scheme, optional authority, and path per RFC 3986.
///
/// Returns `None` if `base` has no valid RFC 3986 scheme (e.g. relative
/// paths like `a/b:c` where `:` is not a scheme delimiter).
fn parse_base(base: &str) -> Option<BaseParts<'_>> {
    // Only treat ':' as a scheme delimiter if base has a valid scheme.
    // This prevents mis-parsing relative paths containing ':' in later
    // segments (e.g. "a/b:c" would wrongly yield scheme="a/b").
    if !has_scheme(base) {
        return None;
    }
    let scheme_end = base.find(':')?;
    let scheme = &base[..scheme_end];

    let mut rest = &base[scheme_end + 1..];
    let mut authority = None;

    // If the hier-part starts with "//", an authority is present (may be empty).
    if rest.starts_with("//") {
        rest = &rest[2..];
        let mut auth_end = rest.len();
        for ch in ['/', '?', '#'] {
            if let Some(pos) = rest.find(ch)
                && pos < auth_end
            {
                auth_end = pos;
            }
        }
        authority = Some(&rest[..auth_end]);
        rest = &rest[auth_end..];
    }

    Some(BaseParts {
        scheme,
        authority,
        path: rest,
    })
}

/// Split a schemeless network-path reference into authority and path.
/// Query and fragment components must already have been removed.
fn parse_network_path(reference: &str) -> Option<(&str, &str)> {
    let rest = reference.strip_prefix("//")?;
    let authority_end = rest.find('/').unwrap_or(rest.len());
    Some((&rest[..authority_end], &rest[authority_end..]))
}

/// Recompose a URI from scheme, optional authority, and path per RFC 3986 §5.3.
///
/// `authority = Some("")` → `scheme:///path` (empty authority, e.g. `file:///`).
/// `authority = None` → `scheme:path` (no authority, e.g. `urn:foo:bar`).
fn recompose_in<S: Scratch>(
    scheme: &str,
    authority: Option<&str>,
    path: &str,
    suffix: &str,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    match authority {
        Some(auth) => scratch.text(&[scheme, "://", auth, path, suffix]),
        None => scratch.text(&[scheme, ":", path_lead(path), path, suffix]),
    }
}

/// `path` with its dot segments removed for `merge` (RFC 3986 section
/// 5.2.4, `flags` as [`remove_dot_segments_in`] takes them). The C14N 1.1
/// joining first replaces each run of `/` with a single `/`, and appends a
/// `/` to a trailing `..` segment it keeps (C14N 1.1 section 2.4).
fn normalized_path_in<S: Scratch>(
    path: &str,
    flags: (bool, bool),
    merge: UriMerge,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    if merge != UriMerge::C14nJoin {
        return remove_dot_segments_in(path, flags, scratch);
    }
    let cleaned = collapsed_dot_segments_in(path, flags, scratch)?;
    let view = cleaned.view()?;
    if view == ".." || view.ends_with("/..") {
        return scratch.text(&[view, "/"]);
    }
    Ok(cleaned)
}

/// `path` with each run of `/` replaced by a single `/` and its dot
/// segments then removed (C14N 1.1 section 2.4).
fn collapsed_dot_segments_in<S: Scratch>(
    path: &str,
    flags: (bool, bool),
    scratch: &S,
) -> Result<S::Text, C14nError> {
    // The search for a run of `/` reads the path once, charged before it.
    scratch.charge(path.len())?;
    if !path.contains("//") {
        return remove_dot_segments_in(path, flags, scratch);
    }
    scratch.charge(path.len())?;
    let mut collapsed = scratch.builder();
    collapsed.reserve(path.len())?;
    if path.starts_with('/') {
        collapsed.append("/")?;
    }
    let mut segments = 0usize;
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        if segments > 0 {
            collapsed.append("/")?;
        }
        collapsed.append(segment)?;
        segments += 1;
    }
    if segments > 0 && path.ends_with('/') {
        collapsed.append("/")?;
    }
    let collapsed = collapsed.finish()?;
    remove_dot_segments_in(collapsed.view()?, flags, scratch)
}

/// The C14N 1.1 join of an empty reference: the base's path and query, its
/// fragment dropped (the target takes the reference's, which the join
/// cleared; RFC 3986 section 5.2.2, C14N 1.1 section 2.4), a path ending in
/// ".." read as "../" as for any other join.
fn c14n_join_empty_in<S: Scratch>(base: &str, scratch: &S) -> Result<S::Text, C14nError> {
    // The fragment and query searches, and the scheme scan, which finds
    // the scheme's end in the same pass that checks it.
    scratch.charge(base.len().saturating_mul(3))?;
    let without_fragment = base.split_once('#').map_or(base, |(kept, _)| kept);
    let (path, query) = without_fragment
        .find('?')
        .map_or((without_fragment, ""), |at| without_fragment.split_at(at));
    // A scheme is not part of the path whose last segment is classified.
    let path_part = scheme_end(path).map_or(path, |colon| &path[colon + 1..]);
    let directory = if path_part == ".." || path_part.ends_with("/..") {
        "/"
    } else {
        ""
    };
    scratch.text(&[path, directory, query])
}

/// The base path `base` a `merge` joins a reference under: the C14N 1.1
/// joining reads a trailing `..` segment as `../` (C14N 1.1 section 2.4),
/// so the reference merges after it rather than replacing it. `None` when
/// the base stands as written.
fn joined_base_in<S: Scratch>(
    base: &str,
    merge: UriMerge,
    scratch: &S,
) -> Result<Option<S::Text>, C14nError> {
    if merge == UriMerge::C14nJoin && (base == ".." || base.ends_with("/..")) {
        return scratch.text(&[base, "/"]).map(Some);
    }
    Ok(None)
}

/// What a path without an authority is written after: a path cannot begin
/// with `//` without one (RFC 3986 section 3.3), so one whose dot segments
/// exposed two slashes (`/a/..//b`) keeps a `/.` before them, which names
/// the same path and leaves the second segment a segment, not a host.
fn path_lead(path: &str) -> &'static str {
    if path.starts_with("//") { "/." } else { "" }
}

/// [`path_lead`] for a reference written without a scheme: a relative path
/// whose first segment holds a colon would read as one, so it is written
/// after "./" (RFC 3986 section 4.2). Charges the scans of `path` it makes.
fn schemeless_path_lead<S: Scratch>(path: &str, scratch: &S) -> Result<&'static str, C14nError> {
    scratch.charge(path.len().saturating_mul(2))?;
    let first = path.split('/').next().unwrap_or(path);
    Ok(if first.contains(':') {
        "./"
    } else {
        path_lead(path)
    })
}

/// Split a reference into (path, suffix) where suffix is `?query#fragment`
/// (or just `#fragment`, or empty). Only considers `?` and `#` after the
/// first character to preserve leading `?`/`#` semantics (those are handled
/// separately as query-only / fragment-only references).
fn split_path_suffix(reference: &str) -> (&str, &str) {
    // Character indices remain valid UTF-8 slice boundaries for untrusted XML
    // attribute values. The first scalar is intentionally skipped because
    // leading query/fragment references are handled before this helper.
    let split_at = reference
        .char_indices()
        .skip(1)
        .find_map(|(index, ch)| matches!(ch, '?' | '#').then_some(index))
        .unwrap_or(reference.len());
    (&reference[..split_at], &reference[split_at..])
}

/// Strip query (`?...`) and fragment (`#...`) from a URI or path component.
fn strip_query_fragment(s: &str) -> &str {
    let end = s
        .find('?')
        .unwrap_or(s.len())
        .min(s.find('#').unwrap_or(s.len()));
    &s[..end]
}

/// Merge a relative reference with a base path per RFC 3986 §5.2.3.
///
/// An authority with an empty path contributes the leading `/`; an empty
/// schemeless base does not. Keeping that distinction explicit prevents a
/// relative XML Base from changing the reference kind.
#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "native scratch storage is unmetered, so the merge cannot be refused"
)]
fn merge_paths(base_path: &str, reference: &str, base_has_authority: bool) -> String {
    merge_paths_in(base_path, reference, base_has_authority, &Native).expect("native storage")
}

fn merge_paths_in<S: Scratch>(
    base_path: &str,
    reference: &str,
    base_has_authority: bool,
    scratch: &S,
) -> Result<S::Text, C14nError> {
    if base_has_authority && base_path.is_empty() {
        scratch.text(&["/", reference])
    } else {
        // Remove everything after the last segment of base path.
        // If there is no '/' in the base path (non-hierarchical path,
        // e.g. opaque URIs like `urn:foo:bar`), return the reference
        // unchanged per RFC 3986 §5.2.3.
        scratch.charge(base_path.len())?;
        match base_path.rfind('/') {
            Some(pos) => scratch.text(&[&base_path[..=pos], reference]),
            None => scratch.text(&[reference]),
        }
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    /// Non-hierarchical base path (no '/') should return reference as-is.
    #[test]
    fn non_hierarchical_base_does_not_add_slash() {
        assert_eq!(merge_paths("foo:bar", "baz", false), "baz");
    }
}

/// Remove `.` and `..` segments from a path per RFC 3986 §5.2.4.
///
/// For absolute paths (starting with `/`), `..` at the root is a no-op.
/// For relative paths, unresolved leading `..` segments are preserved.
#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "native scratch storage is unmetered, so the removal cannot be refused"
)]
fn remove_dot_segments(path: &str) -> String {
    remove_dot_segments_in(path, (true, false), &Native).expect("native storage")
}

/// Apply RFC 3986 section 5.2.4 to `path`. `preserve_unmatched_parents`
/// keeps the leading `..` segments of a relative path, for a later merge or
/// for the C14N 1.1 joining; a final target discards them. `under_scheme`
/// marks a path a scheme makes final, so one its dot segments empty is the
/// root `/`, as section 5.2.4 writes it.
fn remove_dot_segments_in<S: Scratch>(
    path: &str,
    (preserve_unmatched_parents, under_scheme): (bool, bool),
    scratch: &S,
) -> Result<S::Text, C14nError> {
    scratch.charge(path.len())?;
    let is_absolute = path.starts_with('/');
    let mut segments = scratch.values();
    // Rule 2C replaces "/../" with "/" and drops the segment before it, so a
    // final path whose first segment a ".." removed keeps that slash:
    // "a/../entry" is "/entry". A path kept for a later merge or join drops
    // it with the segment.
    let mut rooted = false;

    for segment in path.split('/') {
        scratch.charge(4)?;
        match segment {
            "." => {
                // Current directory — skip
            }
            ".." => {
                // Parent directory — RFC 3986 §5.2.4:
                // - For absolute paths, do not traverse above root (the
                //   leading "" segment from the initial '/' is preserved).
                // - For relative paths, preserve unmatched ".." segments.
                let root_segments = usize::from(is_absolute);
                let can_pop =
                    segments.len() > root_segments && !matches!(segments.last(), Some(&".."));
                if can_pop {
                    if !is_absolute && !preserve_unmatched_parents && segments.len() == 1 {
                        rooted = true;
                    }
                    segments.pop();
                } else if !is_absolute && preserve_unmatched_parents {
                    segments.push("..")?;
                }
            }
            s => segments.push(s)?,
        }
    }

    scratch.charge(segments.len())?;
    let capacity = segments
        .iter()
        .try_fold(0usize, |n, segment| {
            n.checked_add(segment.len()).and_then(|n| n.checked_add(1))
        })
        .ok_or(C14nError::OutputLimitExceeded {
            max_bytes: usize::MAX,
        })?;
    let mut result = scratch.builder();
    result.reserve(
        capacity
            .checked_add(1)
            .ok_or(C14nError::OutputLimitExceeded {
                max_bytes: usize::MAX,
            })?,
    )?;
    if rooted {
        result.append("/")?;
    }
    for (index, segment) in segments.iter().enumerate() {
        if index != 0 {
            result.append("/")?;
        }
        result.append(segment)?;
    }

    // If the input path ended with /. or /.., ensure trailing slash. A
    // schemeless relative path its dot segments emptied names the directory
    // it started in and stays relative: a slash alone would make it the
    // root. A scheme's path is final, as section 5.2.4 writes it.
    let directory = path.ends_with("/.") || path.ends_with("/..");
    let unterminated = match result.last_byte() {
        Some(last) => last != b'/',
        None => is_absolute || under_scheme,
    };
    if directory && unterminated {
        result.append("/")?;
    }

    result.finish()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[cfg_attr(
    feature = "xmldsig",
    expect(
        clippy::expect_used,
        reason = "the resolutions these fixtures make fit their ceilings; a refusal is the test's failure"
    )
)]
mod tests {
    use super::*;
    use crate::xml::dom::Document;

    // ── resolve_uri tests ────────────────────────────────────────────

    #[test]
    fn resolve_absolute_reference() {
        assert_eq!(
            resolve_uri("http://a.com/b", "http://other.com/c"),
            "http://other.com/c"
        );
    }

    /// The C14N 1.1 joining of `reference` under `base`.
    #[expect(
        clippy::expect_used,
        reason = "native scratch storage is unmetered, so the join cannot be refused"
    )]
    fn c14n_join(base: &str, reference: &str) -> String {
        resolve_uri_in(base, reference, UriMerge::C14nJoin, &Native)
            .expect("native storage")
            .view()
            .expect("native storage")
            .to_owned()
    }

    #[test]
    fn the_c14n_join_follows_its_modified_rfc_3986_steps() {
        // C14N 1.1 section 2.4 modifies RFC 3986: a base ending in ".." is
        // read as "../", the merge keeps leading "../" segments, collapses
        // runs of "/" into one and ends a trailing ".." with "/". The
        // expected values are the specification's own examples.
        assert_eq!(c14n_join("..", ".."), "../../");
        assert_eq!(c14n_join("../", "../"), "../../");
        assert_eq!(c14n_join("abc/", "../"), "");
        assert_eq!(c14n_join("..", "x/.."), "../");
        assert_eq!(c14n_join("leaf", ".."), "../");
        assert_eq!(c14n_join("a/", ".."), "");
        // "After parsing R set R.fragment = null": the join keeps no
        // fragment of the reference, whatever else it joins.
        assert_eq!(c14n_join("a/", "..#part"), "");
        assert_eq!(c14n_join("a/", "#part"), "a/");
        assert_eq!(c14n_join("http://ex/a/", "..#part"), "http://ex/");
        assert_eq!(c14n_join("a/", "b?q#part"), "a/b?q");
        // An empty reference takes the base's path and query, not its
        // fragment (RFC 3986 section 5.2.2), and a base ending in ".."
        // still reads as "../".
        assert_eq!(c14n_join("a/#old", "#new"), "a/");
        assert_eq!(c14n_join("a/?q#old", ""), "a/?q");
        assert_eq!(c14n_join("..", ""), "../");
        assert_eq!(c14n_join("x/..#old", ""), "x/../");
        // The path after a scheme is what ends in "..".
        assert_eq!(c14n_join("s:..", ""), "s:../");
        assert_eq!(c14n_join("//..", ""), "//../");
        // A relative path whose first segment holds a colon would read as
        // a scheme, so it is written after "./" (RFC 3986 section 4.2).
        assert_eq!(c14n_join("a//", "../b:c"), "./b:c");
        assert_eq!(
            c14n_join("", "no/..//.///pseudo-netpath/seg/file.ext"),
            "pseudo-netpath/seg/file.ext"
        );
        assert_eq!(c14n_join("/start/", "/parts/..//notes.xml"), "/notes.xml");
    }

    #[test]
    fn a_path_whose_dot_segments_expose_two_slashes_stays_a_path() {
        // Without an authority a path cannot begin with `//` (RFC 3986
        // section 3.3): removing `parts/..` from `/parts/..//notes.xml` must
        // not turn `notes.xml` into a host, nor `part.xsl` resolved under it.
        assert_eq!(resolve_uri("", "/parts/..//notes.xml"), "/.//notes.xml");
        assert_eq!(resolve_uri("/.//notes.xml", "part.xsl"), "/.//part.xsl");
        assert_eq!(resolve_uri("/parts/x", "..//y"), "/.//y");
        // A path under a scheme without an authority keeps the same form.
        assert_eq!(resolve_uri("tag:/a/..//b", "c"), "tag:/.//c");
        // An authority keeps the two slashes in its path.
        assert_eq!(resolve_uri("https://h/a/..//b", "c"), "https://h//c");
    }

    #[test]
    fn resolve_absolute_reference_removes_dot_segments() {
        // RFC 3986 applies dot-segment removal to an absolute reference too;
        // its existing scheme only prevents inheritance from the base URI.
        assert_eq!(
            resolve_uri(
                "https://base.example/ignored/",
                "https://example.test/a/../data.bin?version=1#payload"
            ),
            "https://example.test/data.bin?version=1#payload"
        );
    }

    #[test]
    fn resolve_absolute_reference_consumes_interior_empty_segment() {
        // RFC 3986 treats the empty segment introduced by the second slash as
        // an ordinary path segment. The following parent segment removes it;
        // only the leading empty segment represents the absolute-path root.
        assert_eq!(
            resolve_uri(
                "https://base.example/ignored/",
                "https://example.test/a//../b"
            ),
            "https://example.test/a/b"
        );
    }

    #[test]
    fn resolve_empty_reference() {
        assert_eq!(resolve_uri("http://a.com/b/c", ""), "http://a.com/b/c");
    }

    #[test]
    fn resolve_authority_override() {
        assert_eq!(
            resolve_uri("http://a.com/b", "//other.com/c"),
            "http://other.com/c"
        );
    }

    #[test]
    fn resolve_absolute_path() {
        assert_eq!(resolve_uri("http://a.com/b/c", "/d/e"), "http://a.com/d/e");
    }

    #[test]
    fn resolve_relative_path_simple() {
        assert_eq!(
            resolve_uri("http://example.com/a/b/", "c/d"),
            "http://example.com/a/b/c/d"
        );
    }

    #[test]
    fn resolve_relative_path_sibling() {
        // base path /a/b → last segment "b" removed → /a/ + c → /a/c
        assert_eq!(
            resolve_uri("http://example.com/a/b", "c"),
            "http://example.com/a/c"
        );
    }

    #[test]
    fn resolve_relative_path_parent() {
        assert_eq!(
            resolve_uri("http://example.com/a/b/c", "../d"),
            "http://example.com/a/d"
        );
    }

    #[test]
    fn resolve_relative_path_double_parent() {
        assert_eq!(
            resolve_uri("http://example.com/a/b/c/", "../../d"),
            "http://example.com/a/d"
        );
    }

    #[test]
    fn resolve_root_base_with_relative() {
        assert_eq!(
            resolve_uri("http://example.com/", "sub/"),
            "http://example.com/sub/"
        );
    }

    #[test]
    fn resolve_dot_current_dir() {
        assert_eq!(
            resolve_uri("http://example.com/a/b/", "./c"),
            "http://example.com/a/b/c"
        );
    }

    #[test]
    fn resolve_schemeless_base_merges_paths() {
        // Schemeless base: path-merge + dot removal still applies so that
        // chained relative xml:base values collapse correctly.
        assert_eq!(resolve_uri("sub/dir/", "file.xml"), "sub/dir/file.xml");
        assert_eq!(resolve_uri("a/b/", "../c"), "a/c");
        assert_eq!(resolve_uri("a/b", "c"), "a/c");
    }

    #[test]
    fn resolve_absolute_path_normalizes_against_schemeless_base() {
        assert_eq!(resolve_uri("a/b", "/x/../data.bin"), "/data.bin");
    }

    #[test]
    fn resolve_network_path_normalizes_against_schemeless_base() {
        assert_eq!(
            resolve_uri("a/b", "//cdn.example/x/../data.bin?version=1"),
            "//cdn.example/data.bin?version=1"
        );
    }

    #[test]
    fn resolve_against_network_path_base_preserves_authority() {
        // A network-path base has an authority even without a scheme. RFC 3986
        // resolution must not collapse it into an ordinary absolute path.
        assert_eq!(
            resolve_uri("//cdn.example/a/b/", "/x/../data.bin?version=1"),
            "//cdn.example/data.bin?version=1"
        );
        assert_eq!(
            resolve_uri("//cdn.example/a/b/", "../data.bin"),
            "//cdn.example/a/data.bin"
        );
        assert_eq!(
            resolve_uri("//cdn.example/a/b?old#fragment", "?new"),
            "//cdn.example/a/b?new"
        );
        assert_eq!(
            resolve_uri("//cdn.example/a/b?old#fragment", "#new"),
            "//cdn.example/a/b?old#new"
        );
        assert_eq!(
            resolve_uri("//cdn.example/a/b/", "//other.example/x/../data.bin"),
            "//other.example/data.bin"
        );
    }

    #[test]
    fn resolve_pathless_schemeless_base_preserves_relative_reference() {
        // A query-only relative base has no authority. RFC 3986 therefore
        // preserves a relative reference instead of introducing a root slash.
        assert_eq!(resolve_uri("?old", "data.bin"), "data.bin");
    }

    #[test]
    fn resolve_query_and_fragment_against_schemeless_base() {
        // RFC 3986 replaces only the query or fragment even when the effective
        // XML Base is itself relative rather than scheme-bearing.
        assert_eq!(resolve_uri("a/b?old#frag", "?new"), "a/b?new");
        assert_eq!(resolve_uri("a/b?old#frag", "#new"), "a/b?old#new");
    }

    #[test]
    fn resolve_urn_reference() {
        // URN has a scheme, should be returned as-is
        assert_eq!(
            resolve_uri("http://example.com/a", "urn:foo:bar"),
            "urn:foo:bar"
        );
    }

    #[test]
    fn resolve_rootless_absolute_uri_removes_leading_dot_segments() {
        // Once a reference supplies its own scheme, RFC 3986 section 5.2.4
        // discards unresolved leading dot segments from the final target path.
        assert_eq!(
            resolve_uri("https://example.test/base", "urn:../payload?version=1"),
            "urn:payload?version=1"
        );
        assert_eq!(
            resolve_uri("https://example.test/base", "urn:./payload"),
            "urn:payload"
        );
        // Rule 2C of section 5.2.4 replaces "/../" with "/" and drops the
        // segment before it, so the slash stays: "a/../entry" is "/entry".
        assert_eq!(
            resolve_uri("https://example.test/base", "tag:a/../entry"),
            "tag:/entry"
        );
        assert_eq!(
            resolve_uri("https://example.test/base", "tag:entry"),
            "tag:entry"
        );
    }

    #[test]
    fn resolve_parent_beyond_root() {
        // Going past root with .. should stop at root
        assert_eq!(
            resolve_uri("http://example.com/a", "../../b"),
            "http://example.com/b"
        );
    }

    #[test]
    fn resolve_file_scheme_no_authority() {
        // file: URIs may lack authority (file:/path or file:///path)
        assert_eq!(
            resolve_uri("file:///home/user/doc.xml", "sub/file.xml"),
            "file:///home/user/sub/file.xml"
        );
    }

    #[test]
    fn resolve_base_with_query_fragment() {
        // Query and fragment in base should be ignored for path merge
        assert_eq!(
            resolve_uri("http://example.com/a/b?q=1#f", "c"),
            "http://example.com/a/c"
        );
    }

    #[test]
    fn resolve_reference_with_query() {
        // Reference contains query — must be preserved in output
        assert_eq!(
            resolve_uri("http://example.com/a/b", "c?x=1"),
            "http://example.com/a/c?x=1"
        );
    }

    #[test]
    fn resolve_unicode_reference_with_query_uses_utf8_boundaries() {
        // XML attributes are Unicode strings. URI component splitting must not
        // index through the first multibyte scalar as if it were one byte.
        assert_eq!(
            resolve_uri("https://example.test/base/", "é?x"),
            "https://example.test/base/é?x"
        );
    }

    #[test]
    fn resolve_reference_with_fragment() {
        // Reference contains fragment — must be preserved in output
        assert_eq!(
            resolve_uri("http://example.com/a/b", "c#frag"),
            "http://example.com/a/c#frag"
        );
    }

    #[test]
    fn resolve_reference_with_query_and_fragment() {
        assert_eq!(
            resolve_uri("http://example.com/a/b", "c?q=1#f"),
            "http://example.com/a/c?q=1#f"
        );
    }

    #[test]
    fn resolve_absolute_path_with_query() {
        assert_eq!(
            resolve_uri("http://example.com/a", "/b/c?q"),
            "http://example.com/b/c?q"
        );
    }

    // ── xml_base_value tests ─────────────────────────────────────────

    #[test]
    fn empty_xml_base_treated_as_absent() {
        let xml = r#"<root xml:base=""><child xml:base="http://ex.com/"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let root = doc.root_element();
        // xml:base="" on root should be treated as absent
        assert_eq!(xml_base_value(root), None);
        // Non-empty xml:base should be returned
        let child = root.first_element_child().unwrap();
        assert_eq!(xml_base_value(child), Some("http://ex.com/"));
    }

    // ── remove_dot_segments tests ────────────────────────────────────

    #[test]
    fn remove_dots_simple() {
        assert_eq!(remove_dot_segments("/a/b/c"), "/a/b/c");
    }

    #[test]
    fn remove_single_dot() {
        assert_eq!(remove_dot_segments("/a/./b"), "/a/b");
    }

    #[test]
    fn remove_double_dot() {
        assert_eq!(remove_dot_segments("/a/b/../c"), "/a/c");
    }

    #[test]
    fn remove_dots_trailing_slash() {
        assert_eq!(remove_dot_segments("/a/b/.."), "/a/");
    }

    #[test]
    fn remove_dots_at_root() {
        assert_eq!(remove_dot_segments("/../a"), "/a");
    }

    #[test]
    fn remove_dots_relative_leading_dotdot() {
        // Relative paths: unmatched ".." segments must be preserved
        assert_eq!(remove_dot_segments("../../a"), "../../a");
        assert_eq!(remove_dot_segments("foo/../../bar"), "../bar");
    }

    #[test]
    fn a_relative_path_popped_to_nothing_stays_relative() {
        // `a/` refined by `..` names the directory the chain started in,
        // which is no root: a module named relative to it keeps its relative
        // key rather than becoming `/module.xsl`.
        assert_eq!(remove_dot_segments("a/.."), "");
        assert_eq!(resolve_uri("a/", ".."), "");
        assert_eq!(
            resolve_uri(&resolve_uri("a/", ".."), "module.xsl"),
            "module.xsl"
        );
        assert_eq!(remove_dot_segments("a/b/../x"), "a/x");
        assert_eq!(remove_dot_segments("/a/.."), "/");
    }

    // ── has_scheme tests ─────────────────────────────────────────────

    #[test]
    fn scheme_detection() {
        assert!(has_scheme("http://example.com"));
        assert!(has_scheme("https://x"));
        assert!(has_scheme("urn:foo:bar"));
        assert!(has_scheme("ftp://a"));
        assert!(!has_scheme("/a/b"));
        assert!(!has_scheme("a/b"));
        assert!(!has_scheme(""));
        assert!(!has_scheme("://bad"));
    }

    // ── compute_effective_xml_base tests ─────────────────────────────

    #[test]
    fn effective_base_single_ancestor() {
        let xml = r#"<root xml:base="http://example.com/"><child/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let child = doc.root_element().first_element_child().unwrap();
        // Compute from child's parent (root)
        let base = compute_effective_xml_base(child.parent().unwrap(), None);
        assert_eq!(base.as_deref(), Some("http://example.com/"));
    }

    #[test]
    fn effective_base_chain_resolved() {
        let xml = r#"<a xml:base="http://example.com/"><b xml:base="sub/"><c/></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let a = doc.root_element();
        let b = a.first_element_child().unwrap();
        let c = b.first_element_child().unwrap();

        // From c's parent (b): chain is [b: "sub/", a: "http://example.com/"]
        // Resolved: "http://example.com/" + "sub/" = "http://example.com/sub/"
        let base = compute_effective_xml_base(c.parent().unwrap(), None);
        assert_eq!(base.as_deref(), Some("http://example.com/sub/"));
    }

    #[test]
    fn effective_base_three_levels() {
        let xml =
            r#"<a xml:base="http://ex.com/"><b xml:base="x/"><c xml:base="y/"><d/></c></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let a = doc.root_element();
        let b = a.first_element_child().unwrap();
        let c = b.first_element_child().unwrap();
        let d = c.first_element_child().unwrap();

        let base = compute_effective_xml_base(d.parent().unwrap(), None);
        assert_eq!(base.as_deref(), Some("http://ex.com/x/y/"));
    }

    #[test]
    fn effective_base_none_when_no_xml_base() {
        let xml = "<root><child/></root>";
        let doc = Document::parse(xml).unwrap();
        let child = doc.root_element().first_element_child().unwrap();
        assert_eq!(
            compute_effective_xml_base(child.parent().unwrap(), None),
            None
        );
    }

    #[test]
    fn effective_base_with_dotdot() {
        let xml = r#"<a xml:base="http://example.com/a/b/"><b xml:base="../c/"><d/></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let a = doc.root_element();
        let b = a.first_element_child().unwrap();
        let d = b.first_element_child().unwrap();

        // "http://example.com/a/b/" + "../c/" = "http://example.com/a/c/"
        let base = compute_effective_xml_base(d.parent().unwrap(), None);
        assert_eq!(base.as_deref(), Some("http://example.com/a/c/"));
    }

    // Without an inherited value a reference resolves against the document's
    // base directly: the resolution is charged its inputs and its result, and
    // no copy of the base, so it fits the bytes it fit before.
    #[cfg(feature = "xmldsig")]
    #[test]
    fn a_reference_without_inherited_bases_resolves_without_a_copy() {
        let doc = Document::parse("<a/>").unwrap();
        let (base, reference) = ("keys/recipient.xml", "cipher.xml");
        let exact = base.len() + reference.len() + 1 + "keys/cipher.xml".len();
        let resolved = resolve_uri_from_node_with_document_base_with_budget(
            doc.root_element(),
            reference,
            Some(base),
            &XmlBaseResolutionBudget::with_limits(8, exact),
        )
        .expect("the resolution fits its inputs and result");
        assert_eq!(resolved, "keys/cipher.xml");
    }

    // A reference in a retrieved document resolves its inherited values in
    // order from the document's base (XML Base section 4.2): `..` climbs from
    // `keys/` to the root and `keys/` comes back. Folding the values alone
    // first lets `keys/` replace the `..` segment and names `keys/keys/`.
    #[cfg(feature = "xmldsig")]
    #[test]
    fn a_retrieved_references_bases_resolve_from_the_documents_base() {
        let xml = r#"<a xml:base=".."><b xml:base="keys/"/></a>"#;
        let doc = Document::parse(xml).unwrap();
        let b = doc.root_element().first_element_child().unwrap();
        let resolved = resolve_uri_from_node_with_document_base_with_budget(
            b,
            "cipher.xml",
            Some("https://example.test/keys/recipient.xml"),
            &XmlBaseResolutionBudget::default(),
        )
        .expect("within the ceilings");
        assert_eq!(resolved, "https://example.test/keys/cipher.xml");
    }

    // Without a document base an absolute outermost value is a URI reference
    // resolved to its target (XML Base section 4.2, RFC 3986 section 5.2.2),
    // as it is against a document's base: `/a/..` is the root before `sub/`
    // merges under it. The C14N 1.1 fixup joins the values as written, but
    // reads a base ending in `..` as `../` (C14N 1.1 section 2.4), so its
    // fold reaches the root too.
    #[cfg(feature = "xmldsig")]
    #[test]
    fn an_absolute_outermost_base_is_resolved_before_its_children() {
        let xml = r#"<a xml:base="https://example.test/a/.."><b xml:base="sub/"/></a>"#;
        let doc = Document::parse(xml).unwrap();
        let b = doc.root_element().first_element_child().unwrap();
        let resolved = resolve_uri_from_node_with_document_base_with_budget(
            b,
            "part.xsl",
            None,
            &XmlBaseResolutionBudget::default(),
        )
        .expect("within the ceilings");
        assert_eq!(resolved, "https://example.test/sub/part.xsl");
        let joined = compute_effective_xml_base(b, None);
        assert_eq!(joined.as_deref(), Some("https://example.test/sub/"));
    }

    // A network-path or absolute-path outermost value has no scheme, yet it is
    // a URI reference whose dot segments go before a child merges under it, as
    // a scheme-bearing one's do: `//example.test/a/..` is the host's root, so
    // `sub/` lands at `//example.test/sub/`, not in place of the `..`.
    #[cfg(feature = "xmldsig")]
    #[test]
    fn a_schemeless_outermost_path_base_is_normalized_before_its_children() {
        for (outer, expected) in [
            ("//example.test/a/..", "//example.test/sub/part.xsl"),
            ("/a/..", "/sub/part.xsl"),
        ] {
            let xml = format!(r#"<a xml:base="{outer}"><b xml:base="sub/"/></a>"#);
            let doc = Document::parse(&xml).unwrap();
            let b = doc.root_element().first_element_child().unwrap();
            let resolved = resolve_uri_from_node_with_document_base_with_budget(
                b,
                "part.xsl",
                None,
                &XmlBaseResolutionBudget::default(),
            )
            .expect("within the ceilings");
            assert_eq!(resolved, expected, "{outer}");
        }
    }

    // RFC 3986 section 5.2.4 leaves `/` of `a/..` once a scheme makes the
    // path final: `s:a/b` and `..` resolve to `s:/`. Only a schemeless
    // relative path awaiting a later merge stays empty.
    // The C14N 1.1 joining of omitted ancestors' values (C14N 1.1 section
    // 2.4) keeps the leading `../` segments a final resolution drops, under
    // a scheme too: `s:a/b` and `../../c` join to `s:../c`.
    #[test]
    fn c14n_joining_keeps_leading_parents_under_a_scheme() {
        let xml = r#"<a xml:base="s:a/b"><b xml:base="../../c"><c/></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let c = doc
            .root_element()
            .first_element_child()
            .unwrap()
            .first_element_child()
            .unwrap();
        let joined = compute_effective_xml_base(c, None);
        assert_eq!(joined.as_deref(), Some("s:../c"));
    }

    #[test]
    fn a_scheme_bearing_path_emptied_by_dot_segments_keeps_its_slash() {
        assert_eq!(resolve_uri("s:a/b", ".."), "s:/");
        assert_eq!(resolve_uri("a/", ".."), "");
    }
}
