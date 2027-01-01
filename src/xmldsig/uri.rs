//! URI dereference for `XMLDSig` `<Reference>` elements.
//!
//! Implements same-document URI resolution per
//! [XMLDSig §4.3.3.2](https://www.w3.org/TR/xmldsig-core1/#sec-Same-Document):
//!
//! - **Empty URI** (`""` or absent): the entire document, excluding comments.
//! - **Bare-name `#id`**: the element whose ID attribute matches `id`, as a subtree
//!   with comments removed by the `XMLDSig` same-document dereference rule.
//! - **`#xpointer(/)`**: the entire document, including comments.
//! - **`#xpointer(id('id'))` / `#xpointer(id("id"))`**: element by ID, with comments retained.
//!
//! External URI bytes are resolved only from an explicit caller-owned map; this
//! module never performs network or filesystem I/O.

use crate::c14n::scratch::{Accounted, Bytes as _, Native, Scratch, Text as _};
use alloc::{
    borrow::{Cow, ToOwned},
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::cell::{Cell, RefCell};

use crate::collections::Map;

use crate::xml::dom::{Document, Node, NodeId};

use crate::c14n::xml_base::{
    XmlBaseResolutionBudget, XmlBaseResolutionError, resolve_uri_from_node_with_budget,
};
use crate::policy::SameDocumentIdSemantics;
use crate::xml::{XmlIdIndex, is_xml_ncname};

use super::types::{
    NodeSet, NodeSetMaterializationBudget, TransformData, TransformError, transform_resource_limit,
};

/// A `#name` URI under one resolver's fragment grammar and ID semantics.
pub(crate) enum BareNameNode<'a> {
    /// Another form: a non-fragment URI, an `XPointer`, or a rejected fragment.
    NotBareName,
    /// A bare name that no single element carries.
    Unresolved,
    /// The single node carrying the ID.
    Node(Node<'a, 'a>),
}

/// Original resource identity, before choosing operation-owned projection storage.
pub(crate) enum ReferenceInput<'a> {
    Xml {
        root: Node<'a, 'a>,
        with_comments: bool,
    },
    Binary {
        bytes: &'a [u8],
        uri: &'a str,
    },
    /// The part a fragment selects inside external bytes, parsed when the
    /// chain starts.
    Fragment {
        bytes: &'a [u8],
        uri: &'a str,
        selection: ResourceSelection,
    },
}

/// What a fragment selects inside an external resource (`doc.xml#id`),
/// resolved under the operation's fragment grammar and ID registrations
/// before the resource is parsed. The forms are the same-document ones
/// (`XMLDSig` 1.1 section 4.4.3.3): a bare name selects the element carrying
/// the ID without comments, `xpointer(id('ID'))` with them and `xpointer(/)`
/// the whole document with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSelection {
    target: SelectionTarget,
    registrations: Vec<crate::IdAttributeRegistration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectionTarget {
    Root,
    Id { id: String, with_comments: bool },
}

/// Where a selection lands in a parsed resource.
pub(crate) enum SelectedNode<'d, 'input, S: crate::xml::dom::storage::Storage> {
    /// The node the selection names, and whether comments stay in it.
    Found(Node<'d, 'input, S>, bool),
    /// No single element carries the ID, which the diagnostic names.
    Missing,
}

impl ResourceSelection {
    /// The ID a bare name or `xpointer(id())` names; `None` for the root.
    pub(crate) fn id(&self) -> Option<&str> {
        match &self.target {
            SelectionTarget::Root => None,
            SelectionTarget::Id { id, .. } => Some(id),
        }
    }

    /// The node this selection names in `document`, a parse of the resource:
    /// its root, or the one element carrying the ID under the standard ID
    /// spellings and the operation's registrations, as the same-document
    /// index finds it. Every element visited is first admitted by `admit`.
    ///
    /// # Errors
    /// The refusal of `admit`.
    pub(crate) fn select<'d, 'input, S: crate::xml::dom::storage::Storage>(
        &self,
        document: &'d Document<'input, S>,
        mut admit: impl FnMut() -> Result<(), TransformError>,
    ) -> Result<SelectedNode<'d, 'input, S>, TransformError> {
        let (id, with_comments) = match &self.target {
            SelectionTarget::Root => return Ok(SelectedNode::Found(document.root(), true)),
            SelectionTarget::Id { id, with_comments } => (id.as_str(), *with_comments),
        };
        let mut found = None;
        for node in document.descendants() {
            admit()?;
            if !node.is_element() {
                continue;
            }
            let carries = node.attributes().any(|attribute| {
                attribute.value() == id
                    && crate::xml::is_id_attribute(node, attribute, &self.registrations)
            });
            if carries {
                // A value two elements carry names neither, as in the
                // same-document index.
                if found.is_some() {
                    return Ok(SelectedNode::Missing);
                }
                found = Some(node);
            }
        }
        Ok(found.map_or(SelectedNode::Missing, |node| {
            SelectedNode::Found(node, with_comments)
        }))
    }
}

/// The bytes the caller supplied for an external reference, charged to the
/// external-resource budget.
struct ChargedResource<'a> {
    /// The resource's key in the caller's set, without the fragment.
    key: &'a str,
    bytes: &'a [u8],
    /// What a non-empty fragment selects in the bytes.
    selection: Option<ResourceSelection>,
}

/// The resource an external `uri` names and the fragment selecting in it, if
/// a non-empty one: RFC 3986 section 3.5 keeps the fragment out of the
/// resource's identity, so `doc.xml#a`, `doc.xml#b` and `doc.xml#` name one
/// resource.
fn split_fragment(uri: &str) -> (&str, Option<&str>) {
    match uri.split_once('#') {
        Some((resource, fragment)) => (resource, (!fragment.is_empty()).then_some(fragment)),
        None => (uri, None),
    }
}

/// The key a resolved external `uri` is supplied and listed under: the
/// resource without its fragment.
pub(crate) fn resource_key(uri: &str) -> &str {
    split_fragment(uri).0
}

pub(crate) enum NormalizedFragment<'uri, B> {
    Borrowed(&'uri str),
    Owned(B),
}

impl<B: core::ops::Deref<Target = [u8]>> NormalizedFragment<'_, B> {
    pub(crate) fn view(&self, scratch: &impl Scratch) -> Result<&str, TransformError> {
        match self {
            Self::Borrowed(text) => Ok(text),
            Self::Owned(bytes) => {
                scratch.charge(bytes.len())?;
                core::str::from_utf8(bytes).map_err(|_| invalid_fragment())
            }
        }
    }
}

fn invalid_fragment() -> TransformError {
    TransformError::InvalidFragment
}

/// Whether an external `uri` selects part of its resource with a non-empty
/// fragment, which `XMLDSig` 1.1 section 4.4.3.2 leaves optional: a consumer
/// of octets refuses it rather than silently cover the whole resource, and a
/// `Reference` parses the resource only when its policy dereferences such
/// fragments. An empty fragment names the whole resource (RFC 3986 section
/// 4.1).
fn selects_external_fragment(uri: &str) -> bool {
    uri.split_once('#')
        .is_some_and(|(_, fragment)| !fragment.is_empty())
}

/// Whether dereferencing the `Reference` `uri` gives octets: an external
/// resource taken whole. A same-document URI and a fragment of an external
/// resource give a node set (`XMLDSig` 1.1 section 4.4.3.2), so admission,
/// generated canonicalization and the audit follow the data the chain
/// receives; a policy refusing such fragments refuses them when dereferenced.
pub(crate) fn dereferences_to_octets(uri: &str) -> bool {
    !uri.is_empty() && !uri.starts_with('#') && !selects_external_fragment(uri)
}

/// Whether a node set the `Reference` `uri` gives holds nodes of the
/// operation's own document: a fragment of an external resource selects in
/// a parse of that resource instead, never in a caller's tree.
pub(crate) fn dereferences_in_document(uri: &str) -> bool {
    uri.is_empty() || uri.starts_with('#')
}

/// The refusal dereferencing gives the resolved external `uri` when it
/// selects part of its resource, so a listing never asks for bytes the
/// operation could not take.
///
/// # Errors
/// [`TransformError`] for a non-empty fragment.
#[cfg(feature = "xmlenc")]
pub(crate) fn refuse_external_fragment(uri: &str) -> Result<(), TransformError> {
    if selects_external_fragment(uri) {
        return Err(Native.diagnostic(UriFailureKind::ExternalFragment, &[uri]));
    }
    Ok(())
}

pub(crate) enum UriFailureKind {
    MissingId,
    Unsupported,
    ExternalFragment,
}

pub(crate) trait UriScratch: Scratch {
    fn diagnostic(&self, kind: UriFailureKind, parts: &[&str]) -> TransformError;
}

impl UriScratch for Native {
    fn diagnostic(&self, kind: UriFailureKind, parts: &[&str]) -> TransformError {
        match kind {
            UriFailureKind::MissingId => TransformError::ElementNotFound(parts.concat()),
            UriFailureKind::Unsupported => TransformError::UnsupportedUri(parts.concat()),
            UriFailureKind::ExternalFragment => {
                TransformError::ExternalResourceFragment(parts.concat())
            }
        }
    }
}

impl<W: structured_asn1::memory::Work> UriScratch for Accounted<'_, W> {
    fn diagnostic(&self, kind: UriFailureKind, parts: &[&str]) -> TransformError {
        match self.text(parts) {
            Ok(text) => match kind {
                UriFailureKind::MissingId => {
                    TransformError::AccountedElementNotFound(text.into_owned())
                }
                UriFailureKind::Unsupported => {
                    TransformError::AccountedUnsupportedUri(text.into_owned())
                }
                UriFailureKind::ExternalFragment => {
                    TransformError::AccountedExternalResourceFragment(text.into_owned())
                }
            },
            Err(cause) => cause.into(),
        }
    }
}

enum FragmentFailure<'uri> {
    MissingId(&'uri str),
    Unsupported(&'uri str),
}

impl FragmentFailure<'_> {
    fn diagnostic(self, scratch: &impl UriScratch) -> TransformError {
        match self {
            Self::MissingId(id) => scratch.diagnostic(UriFailureKind::MissingId, &[id]),
            Self::Unsupported(fragment) => {
                scratch.diagnostic(UriFailureKind::Unsupported, &["#", fragment])
            }
        }
    }
}

/// Validate signing URI policy independently of request-scoped resource bytes.
#[cfg(feature = "xmldsig-sign")]
pub(crate) fn validate_signing_reference_uri(
    uri: &str,
    policy: &crate::policy::SigningPolicy,
) -> Result<(), crate::policy::PolicyViolation> {
    if !policy.uris.references.allows_written(uri) {
        return Err(crate::policy::PolicyViolation::Uri {
            operation: "signing",
            reason: "signing reference URI class is not permitted",
        });
    }
    Ok(())
}

/// Require a request resource boundary before processing a detached signing URI.
#[cfg(feature = "xmldsig-sign")]
pub(crate) fn validate_signing_reference_request(
    uri: &str,
    has_external_resources: bool,
) -> Result<(), crate::policy::PolicyViolation> {
    if !uri.is_empty() && !uri.starts_with('#') && !has_external_resources {
        return Err(crate::policy::PolicyViolation::Uri {
            operation: "signing",
            reason: "external signing references require request-scoped resource bytes",
        });
    }
    Ok(())
}

/// External resources a caller supplies on demand: the operation asks
/// `source` for the octets under one of the caller's `keys` only when it
/// dereferences that resource, and keeps them once fetched. A resource
/// longer than the operation can take is refused without being kept, and
/// that refusal ends the operation: no later resource is fetched. A
/// verification that fails
/// on its `SignatureValue` dereferences no reference, so a forged signature
/// makes the caller fetch nothing it names.
///
/// Keys are the resolved URI identities
/// [`UriReferenceResolver::external_resource_key`] yields; a key the caller
/// did not list, or one `source` answers with `Err`, is unavailable, as a
/// key absent from a resource map is. `Err` carries the octets the failed
/// fetch transferred, which the operation spends as it spends a found
/// resource's, so failing fetches stay within its limits. The octets are bounded by the
/// operation's external-resource limits when they are used, so a resource is
/// fetched only once the ones before it fit. Key material a `KeyInfo` names
/// (an external `KeyInfoReference` or `RetrievalMethod`) is read before the
/// `SignatureValue` is checked and so never comes from this source; a
/// verifier that needs it supplies a resource map instead.
///
/// # Examples
///
/// ```
/// use xml_sec::xmldsig::uri::LazyExternalResources;
///
/// let fetch = |uri: &str, _most: usize| {
///     if uri == "urn:payload" { Ok(b"payload".to_vec()) } else { Err(0) }
/// };
/// let resources = LazyExternalResources::new(["urn:payload".to_owned()], &fetch);
/// assert_eq!(resources.len(), 1);
/// ```
pub struct LazyExternalResources<'s> {
    slots: Slots<'s>,
    source: &'s LazyResourceSource<'s>,
    /// The octets among them the caller holds up front
    /// ([`Self::with_supplied`]).
    supplied: Option<&'s BTreeMap<String, Vec<u8>>>,
    /// The reservation of those octets an earlier part of the operation
    /// holds ([`Self::with_supplied_read_in`]).
    read_earlier: Option<&'s super::SuppliedReservation>,
}

/// The source of a [`LazyExternalResources`]: given a key and the most
/// octets the operation can take, the resource's octets, or `Err` with the
/// octets a failed fetch transferred.
pub type LazyResourceSource<'s> = dyn Fn(&str, usize) -> Result<Vec<u8>, usize> + 's;

/// The octets of a fetched resource, once it was used; `None` inside is a
/// failed fetch.
type Fetched = core::cell::OnceCell<Option<Vec<u8>>>;

/// The listed resources by key.
enum Slots<'s> {
    Fetched(BTreeMap<String, Fetched>),
    /// The caller's own, in strictly ascending order of their keys.
    Held(&'s [HeldResource<'s>]),
}

/// One listed resource.
enum Slot<'a> {
    Fetched(&'a Fetched),
    Held(&'a HeldResource<'a>),
}

/// A resource whose key and octets the caller holds, for
/// [`LazyExternalResources::held`].
#[derive(Debug)]
pub struct HeldResource<'s> {
    key: &'s str,
    octets: &'s [u8],
    /// Whether a use within its limits has read them.
    is_read: core::cell::Cell<bool>,
}

impl<'s> HeldResource<'s> {
    /// The resource `octets` under `key`.
    #[must_use]
    pub fn new(key: &'s str, octets: &'s [u8]) -> Self {
        Self {
            key,
            octets,
            is_read: core::cell::Cell::new(false),
        }
    }

    /// The key it is listed under.
    #[must_use]
    pub fn key(&self) -> &'s str {
        self.key
    }
}

/// What a lookup of an external resource found.
enum Lookup<'a> {
    /// The resource under its stored key.
    Found(&'a str, &'a [u8]),
    /// None; a failed fetch transferred `read` octets first.
    Missing { read: usize },
}

impl<'s> LazyExternalResources<'s> {
    /// Resources under `keys`, each fetched from `source` when first used.
    /// `source` is told the most octets the operation can still take of the
    /// resource: it may stop reading one octet past them, as a longer
    /// resource is refused whatever its length and its octets are not kept.
    #[must_use]
    pub fn new(keys: impl IntoIterator<Item = String>, source: &'s LazyResourceSource<'s>) -> Self {
        Self {
            slots: Slots::Fetched(keys.into_iter().map(|key| (key, Fetched::new())).collect()),
            source,
            supplied: None,
            read_earlier: None,
        }
    }

    /// Resources whose keys and octets the caller holds, read in place and
    /// never copied. Like fetched ones they serve authenticated references
    /// alone and are bounded when used.
    ///
    /// The caller's own slice is the index, so nothing is allocated here.
    /// `None` unless it is in strictly ascending order of the keys: two
    /// resources under one key would make the order of the slice decide which
    /// of them is signed.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::uri::{HeldResource, LazyExternalResources};
    ///
    /// let mut held = [
    ///     HeldResource::new("urn:payload", b"payload"),
    ///     HeldResource::new("urn:annex", b"annex"),
    /// ];
    /// assert!(LazyExternalResources::held(&held).is_none());
    /// held.sort_unstable_by_key(HeldResource::key);
    /// let resources = LazyExternalResources::held(&held).expect("two keys in order");
    /// assert_eq!(resources.len(), 2);
    /// ```
    #[must_use]
    pub fn held(resources: &'s [HeldResource<'s>]) -> Option<Self> {
        resources
            .is_sorted_by(|one, next| one.key < next.key)
            .then_some(Self {
                slots: Slots::Held(resources),
                source: &|_, _| Err(0),
                supplied: None,
                read_earlier: None,
            })
    }

    /// Declares the resources among the keys whose octets the caller already
    /// holds, `supplied`, as `source` serves them: they are the operation's
    /// input from its start, so their length is reserved from the aggregate
    /// total before a stylesheet reads, as for a resource map, and counted
    /// once when one of them is read.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::uri::LazyExternalResources;
    ///
    /// let supplied = BTreeMap::from([("urn:payload".to_owned(), b"payload".to_vec())]);
    /// let fetch = |uri: &str, _most: usize| supplied.get(uri).cloned().ok_or(0);
    /// let resources = LazyExternalResources::new(["urn:payload".to_owned()], &fetch)
    ///     .with_supplied(&supplied);
    /// assert_eq!(resources.len(), 1);
    /// ```
    #[must_use]
    pub fn with_supplied(mut self, supplied: &'s BTreeMap<String, Vec<u8>>) -> Self {
        self.supplied = Some(supplied);
        self
    }

    /// Declares that an earlier part of the operation already read some of
    /// the supplied bytes ([`Self::with_supplied`]), as its `reservation`
    /// records: their octets were charged there, so they are not reserved
    /// again, while the rest stay reserved until read.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::SuppliedReservation;
    /// use xml_sec::xmldsig::uri::LazyExternalResources;
    ///
    /// let supplied = BTreeMap::from([("urn:key".to_owned(), b"key".to_vec())]);
    /// let reservation = SuppliedReservation::reserving(&supplied);
    /// // A KeyInfo read of the operation took urn:key before its references.
    /// reservation.release("urn:key");
    /// let fetch = |uri: &str, _most: usize| supplied.get(uri).cloned().ok_or(0);
    /// let resources = LazyExternalResources::new(["urn:key".to_owned()], &fetch)
    ///     .with_supplied(&supplied)
    ///     .with_supplied_read_in(&reservation);
    /// assert_eq!(resources.len(), 1);
    /// ```
    #[must_use]
    pub fn with_supplied_read_in(mut self, reservation: &'s super::SuppliedReservation) -> Self {
        self.read_earlier = Some(reservation);
        self
    }

    /// How many resources the caller listed.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.slots {
            Slots::Fetched(slots) => slots.len(),
            Slots::Held(slots) => slots.len(),
        }
    }

    /// Whether the caller listed no resource.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The resource listed under `uri`, with its stored key.
    fn slot(&self, uri: &str) -> Option<(&str, Slot<'_>)> {
        match &self.slots {
            Slots::Fetched(slots) => slots
                .get_key_value(uri)
                .map(|(key, slot)| (key.as_str(), Slot::Fetched(slot))),
            Slots::Held(slots) => {
                let position = slots.binary_search_by_key(&uri, |slot| slot.key).ok()?;
                let slot = &slots[position];
                Some((slot.key, Slot::Held(slot)))
            }
        }
    }

    /// The listed key `uri` and its octets, fetched on first use for an
    /// operation that can take `most` of them; `Err` with the length of a
    /// resource longer than that, whose octets are dropped, never kept. A
    /// failed fetch reports the octets it transferred once, when it fails.
    fn get_key_value(&self, uri: &str, most: usize) -> Result<Lookup<'_>, usize> {
        let Some((key, slot)) = self.slot(uri) else {
            return Ok(Lookup::Missing { read: 0 });
        };
        let slot = match slot {
            Slot::Held(held) if held.octets.len() > most => return Err(held.octets.len()),
            Slot::Held(held) => {
                held.is_read.set(true);
                return Ok(Lookup::Found(key, held.octets));
            }
            Slot::Fetched(slot) => slot,
        };
        let mut read = 0;
        if slot.get().is_none() {
            let fetched = match (self.source)(key, most) {
                Ok(bytes) if bytes.len() > most => return Err(bytes.len()),
                // Past `most` the resource is too long for this operation, not
                // missing: like a found one, it is not remembered, so an
                // operation with a larger allowance fetches it again.
                Err(transferred) if transferred > most => return Err(transferred),
                Ok(bytes) => Some(bytes),
                Err(transferred) => {
                    read = transferred;
                    None
                }
            };
            slot.get_or_init(|| fetched);
        }
        Ok(match slot.get().and_then(|bytes| bytes.as_deref()) {
            Some(bytes) => Lookup::Found(key, bytes),
            None => Lookup::Missing { read },
        })
    }

    /// The address of the listed key `uri`'s slot, which names the resource
    /// for the whole operation without fetching it: the set stays borrowed
    /// and unchanged while the operation runs.
    fn slot_address(&self, uri: &str) -> Option<usize> {
        self.slot(uri).map(|(_, slot)| match slot {
            Slot::Fetched(slot) => core::ptr::from_ref(slot).addr(),
            Slot::Held(slot) => core::ptr::from_ref(slot).addr(),
        })
    }

    /// The octets of `uri` if an earlier use within its limits read them;
    /// never reads.
    fn at_hand(&self, uri: &str) -> Option<&[u8]> {
        match self.slot(uri)?.1 {
            Slot::Held(held) => held.is_read.get().then_some(held.octets),
            Slot::Fetched(slot) => slot.get()?.as_deref(),
        }
    }
}

/// The external resources of an operation: bytes the caller supplied up
/// front, or a [`LazyExternalResources`] that fetches them when used.
#[derive(Clone, Copy)]
pub(crate) enum ExternalResourceSet<'a> {
    Map(&'a BTreeMap<String, Vec<u8>>),
    Lazy(&'a LazyExternalResources<'a>),
}

impl<'a> ExternalResourceSet<'a> {
    /// The key `uri` and its octets; a lazy resource is fetched here for an
    /// operation that can take `most` of them.
    fn get_key_value(self, uri: &str, most: usize) -> Result<Lookup<'a>, usize> {
        match self {
            Self::Map(resources) => Ok(resources
                .get_key_value(uri)
                .map_or(Lookup::Missing { read: 0 }, |(key, bytes)| {
                    Lookup::Found(key.as_str(), bytes.as_slice())
                })),
            Self::Lazy(resources) => resources.get_key_value(uri, most),
        }
    }

    /// Whether the caller offers octets under `uri`, without fetching them.
    #[cfg(feature = "xmldsig-sign")]
    fn lists(self, uri: &str) -> bool {
        match self {
            Self::Map(resources) => resources.contains_key(uri),
            Self::Lazy(resources) => resources.slot(uri).is_some(),
        }
    }

    /// The octets of `uri` already at hand: supplied up front, or fetched by
    /// an earlier dereference; never fetches.
    fn at_hand(self, uri: &str) -> Option<&'a [u8]> {
        match self {
            Self::Map(resources) => resources.get(uri).map(Vec::as_slice),
            Self::Lazy(resources) => resources.at_hand(uri),
        }
    }

    /// The octets of `uri` when the caller supplied them up front. Key
    /// material is read before the `SignatureValue` is checked, so it never
    /// comes from a lazy set, whose source is asked only for authenticated
    /// references.
    fn key_material(self, uri: &str) -> Option<&'a [u8]> {
        match self {
            Self::Map(resources) => resources.get(uri).map(Vec::as_slice),
            Self::Lazy(_) => None,
        }
    }

    /// Where `uri`'s resource lives and how long it is, for an identity
    /// that never reads or fetches its bytes; the length of a lazy resource
    /// is unknown until it is fetched.
    fn location(self, uri: &str) -> Option<(usize, usize)> {
        match self {
            Self::Map(resources) => resources
                .get(uri)
                .map(|bytes| (bytes.as_ptr().addr(), bytes.len())),
            Self::Lazy(resources) => resources.slot_address(uri).map(|address| (address, 0)),
        }
    }

    /// The address of the caller's set, which stays borrowed for the whole
    /// operation and so identifies its bytes without reading them.
    fn address(self) -> usize {
        match self {
            Self::Map(resources) => core::ptr::from_ref(resources).addr(),
            Self::Lazy(resources) => core::ptr::from_ref(resources).addr(),
        }
    }

    /// Whether `other` is this set, the caller's same borrowed map or lazy
    /// source.
    #[cfg(feature = "xslt")]
    fn is_same_set(self, other: Self) -> bool {
        match (self, other) {
            (Self::Map(left), Self::Map(right)) => core::ptr::eq(left, right),
            (Self::Lazy(left), Self::Lazy(right)) => core::ptr::eq(left, right),
            _ => false,
        }
    }

    /// The bytes supplied up front, validated before any is used; a lazy
    /// set is bounded as each resource is used.
    pub(crate) fn supplied(self) -> Option<&'a BTreeMap<String, Vec<u8>>> {
        match self {
            Self::Map(resources) => Some(resources),
            Self::Lazy(_) => None,
        }
    }

    /// The octets the caller holds up front, which the operation reserves
    /// from its total: a resource map, or those a lazy set declares
    /// ([`LazyExternalResources::with_supplied`]).
    #[cfg(feature = "xslt")]
    fn reserved(self) -> Option<&'a BTreeMap<String, Vec<u8>>> {
        match self {
            Self::Map(resources) => Some(resources),
            Self::Lazy(resources) => resources.supplied,
        }
    }

    /// The reservation in which an earlier part of the operation recorded
    /// the supplied bytes it read ([`LazyExternalResources::with_supplied_read_in`]).
    #[cfg(feature = "xslt")]
    fn read_earlier(self) -> Option<&'a SharedReservation> {
        match self {
            Self::Map(_) => None,
            Self::Lazy(resources) => resources.read_earlier?.shared.as_ref(),
        }
    }
}

/// External resource byte limits: one resource, and all of them together.
pub(crate) struct ExternalResourceBudget {
    remaining_total: Cell<usize>,
    /// The octets the operation transferred, at most the total: a refusal
    /// closes the remainder without reporting it as read.
    spent: Cell<usize>,
    per_resource: usize,
    total: usize,
    /// The first limit that refused a resource, as `(resource, maximum,
    /// actual)`: a refusal ends the operation, so no later resource is
    /// fetched and every later lookup reports it.
    refused: Cell<Option<(&'static str, usize, usize)>>,
    /// The caller refused a stylesheet's read: no later stylesheet of the
    /// operation reads again, and each reports that refusal.
    #[cfg(feature = "xslt")]
    stylesheet_refused: Cell<bool>,
    /// The supplied resources the operation has not read yet. A stylesheet's
    /// reads share it: the engine's resolver releases what they read in
    /// place, so no transform copies the keys. Only a stylesheet's read is
    /// offered less for it; a build without XSLT keeps it for the record a
    /// counted decryption hands on of the supplied resources it read. Made on
    /// first use, so an operation that reads nothing allocates none.
    #[cfg(feature = "std")]
    reservation: core::cell::OnceCell<SharedReservation>,
    /// Whether a read is recorded although no reservation holds it: only an
    /// operation that hands its reads on asks after them
    /// ([`ExternalResourceContext::recording_reads`]); any other keeps no
    /// history of what it read.
    #[cfg(feature = "std")]
    records_reads: Cell<bool>,
}

/// The [`Reservation`] the parts of an operation share, and with the
/// resolvers of its stylesheets, which the XSLT engine requires to be
/// shareable. A build without XSLT keeps one for the caller's own record of
/// the resources an earlier part read ([`super::SuppliedReservation`]).
// no-std: spin::Mutex
#[cfg(feature = "std")]
pub(crate) type SharedReservation = alloc::sync::Arc<std::sync::Mutex<Reservation>>;

/// Releases `key` from `shared`, the first time only.
#[cfg(feature = "std")]
pub(crate) fn release_reserved(shared: &SharedReservation, key: &str) {
    // A poisoned lock only follows a panic, which the reservation's updates
    // never leave half done.
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .release(key);
}

/// Releases from `shared` every supplied resource `part`, the reservation of
/// a part of the same operation, records as read: that part charged their
/// octets, so the operation holds them reserved no longer.
#[cfg(all(feature = "xmlenc", feature = "std"))]
pub(crate) fn release_read_by(shared: &SharedReservation, part: &SharedReservation) {
    // One reservation already agrees with itself.
    if alloc::sync::Arc::ptr_eq(shared, part) {
        return;
    }
    // A poisoned lock only follows a panic, which the reservation's updates
    // never leave half done. The two locks are distinct, and the operation
    // updates its reservations on one thread.
    let part = part
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .release_read_in(&part);
}

/// Whether `shared` records the supplied resource `key` as read by any part
/// of the operation: its own part, or an earlier one it took the reads of.
#[cfg(feature = "std")]
pub(crate) fn was_released(shared: &SharedReservation, key: &str) -> bool {
    // A poisoned lock only follows a panic, which the reservation's updates
    // never leave half done.
    let reservation = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reservation.released.contains(key) || reservation.read_earlier.contains(key)
}

/// The octets `shared` still holds.
#[cfg(feature = "std")]
pub(crate) fn reserved_bytes(shared: &SharedReservation) -> usize {
    // A poisoned lock only follows a panic, which the reservation's updates
    // never leave half done.
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .reserved
}

/// Octets supplied up front that the operation has not charged yet: they are
/// its input from the start, so a stylesheet reads within what they leave of
/// the total.
#[cfg(feature = "std")]
#[derive(Clone, Default)]
pub(crate) struct Reservation {
    /// The octets of the pending resources.
    reserved: usize,
    /// The supplied resources still reserved, by key, with their length: the
    /// first read of one, by a reference or a stylesheet, releases it, and a
    /// resource read again releases nothing more.
    pending: BTreeMap<String, usize>,
    /// The supplied resources read so far, whose octets the operation charged:
    /// a later part that reserves the bytes again leaves these out.
    released: alloc::collections::BTreeSet<String>,
    /// The supplied resources earlier parts read, taken on from them: not
    /// this part's reads, yet carried on with them, so a part continuing
    /// from this one leaves them out too.
    read_earlier: alloc::collections::BTreeSet<String>,
}

#[cfg(feature = "std")]
impl Reservation {
    /// The reservation of `resources`, supplied up front, none read yet.
    pub(crate) fn of(resources: &BTreeMap<String, Vec<u8>>) -> Self {
        // A map past the total is refused before it is used; a reservation
        // past it leaves no room, so it may stop at the largest value.
        let reserved = resources
            .values()
            .fold(0_usize, |sum, bytes| sum.saturating_add(bytes.len()));
        // The keys are copied once per operation: the reservation is shared
        // across the parts and resolvers of the operation and borrows no map.
        let pending = resources
            .iter()
            .map(|(key, bytes)| (key.clone(), bytes.len()))
            .collect();
        Self {
            reserved,
            pending,
            released: alloc::collections::BTreeSet::new(),
            read_earlier: alloc::collections::BTreeSet::new(),
        }
    }

    /// Moves the supplied resource `key`, now read, out of the reservation,
    /// the first time only. A resource this reservation never held is
    /// recorded as read all the same: a part of the operation charged its
    /// octets, which the caller that handed it in asks after.
    pub(crate) fn release(&mut self, key: &str) {
        if let Some((key, length)) = self.pending.remove_entry(key) {
            // The reservation holds every pending resource once, but stops at
            // the largest value for a map no total admits, which is refused
            // before it is read; there the remainder only shrinks toward zero.
            self.reserved = self.reserved.saturating_sub(length);
            // The key moves, so recording the read copies nothing.
            self.released.insert(key);
        } else if !self.released.contains(key) {
            self.released.insert(key.to_owned());
        }
    }

    /// Records every resource `part`, a part of the operation, read: they
    /// leave this reservation as this reservation's own reads do.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn release_read_in(&mut self, part: &Self) {
        for key in &part.released {
            self.release(key);
        }
    }

    /// Leaves out every resource `earlier`, an earlier part of the
    /// operation, read: their octets were charged there, so this part does
    /// not reserve them again. They are not this part's reads, so they are
    /// not recorded as its own: what it hands on as its reads is what it
    /// read. A part continuing from this one leaves them out as well.
    #[cfg(any(feature = "xmldsig-sign", feature = "xslt"))]
    pub(crate) fn leave_out_read_in(&mut self, earlier: &Self) {
        for key in earlier.released.iter().chain(&earlier.read_earlier) {
            if let Some(length) = self.pending.remove(key) {
                // As in `release`, the remainder only shrinks toward zero.
                self.reserved = self.reserved.saturating_sub(length);
            }
            if !self.released.contains(key) && !self.read_earlier.contains(key) {
                self.read_earlier.insert(key.clone());
            }
        }
    }

    /// The reserved octets held for resources other than `key`.
    #[cfg(feature = "xslt")]
    pub(crate) fn held_beside(&self, key: &str) -> usize {
        let own = self.pending.get(key).copied().unwrap_or(0);
        // The reservation holds `key` unless it stopped at the largest value,
        // for a map no total admits.
        self.reserved.saturating_sub(own)
    }
}

pub(crate) enum ExternalResourceMapError {
    Policy(crate::policy::PolicyViolation),
    TotalLengthOverflow,
}

/// Holds each resource of `resources` to `max_resource_bytes`, and those an
/// earlier part of the operation has not `read_earlier` together to
/// `max_total_bytes`, what that part left of the operation's total: it
/// charged the octets it read.
pub(crate) fn validate_external_resource_map(
    resources: &BTreeMap<String, Vec<u8>>,
    max_resource_bytes: usize,
    max_total_bytes: usize,
    read_earlier: impl Fn(&str) -> bool,
) -> Result<(), ExternalResourceMapError> {
    let mut total = 0usize;
    for (key, bytes) in resources {
        if bytes.len() > max_resource_bytes {
            return Err(ExternalResourceMapError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::EXTERNAL_RESOURCE_BYTES,
                    maximum: max_resource_bytes,
                    actual: bytes.len(),
                },
            ));
        }
        if read_earlier(key) {
            continue;
        }
        total = total
            .checked_add(bytes.len())
            .ok_or(ExternalResourceMapError::TotalLengthOverflow)?;
    }
    if total > max_total_bytes {
        return Err(ExternalResourceMapError::Policy(
            crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                maximum: max_total_bytes,
                actual: total,
            },
        ));
    }
    Ok(())
}

/// Request-scoped external bytes and their shared aggregate work budget.
///
/// Signing reparses its staged document while filling dependent digests. This
/// context keeps the external-resource budget continuous across every resolver
/// rebound instead of silently resetting it for each parsed generation.
#[cfg(feature = "xmldsig-sign")]
pub(crate) struct ExternalResourceContext<'a> {
    resources: Option<&'a BTreeMap<String, Vec<u8>>>,
    budget: Rc<ExternalResourceBudget>,
    reference_locations: super::UriTypeSet,
    plain_path_reading: super::PlainPathReading,
}

#[cfg(feature = "xmldsig-sign")]
impl<'a> ExternalResourceContext<'a> {
    pub(crate) fn new(
        resources: Option<&'a BTreeMap<String, Vec<u8>>>,
        max_resource_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            resources,
            budget: Rc::new(ExternalResourceBudget::with_limits(
                max_resource_bytes,
                max_total_bytes,
            )),
            reference_locations: super::UriTypeSet::ALL,
            plain_path_reading: super::PlainPathReading::PercentDecoded,
        }
    }

    /// Takes on how an earlier part of the operation ended its reads.
    pub(crate) fn with_reads_ended(self, ended: super::transforms::ReadsEnded) -> Self {
        self.budget.resume_ended(ended);
        self
    }

    /// Reserves the supplied resources from the total, for an operation
    /// whose stylesheets may read, or that hands its reservation on to a
    /// later part that may: they read within what the reservation leaves.
    /// One whose stylesheets cannot read and that hands nothing on keeps no
    /// reservation, so it copies none of the resources' keys.
    #[cfg(feature = "xslt")]
    pub(crate) fn reserving_supplied(self) -> Self {
        if let Some(resources) = self.resources {
            self.budget.reserve_supplied(resources);
        }
        self
    }

    /// What remains of the total for a stylesheet's read of a resource not
    /// supplied up front.
    #[cfg(all(test, feature = "xslt"))]
    pub(crate) fn stylesheet_room(&self) -> usize {
        self.budget.stylesheet_room()
    }

    /// Takes on the supplied resources an earlier part of the operation read,
    /// as `earlier` records them, which are not reserved again.
    pub(crate) fn with_supplied_read_in(
        self,
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_variables, reason = "an alloc-only build keeps no reservation")
        )]
        earlier: Option<&super::SuppliedReservation>,
    ) -> Self {
        #[cfg(feature = "std")]
        if let Some(shared) = earlier.and_then(|earlier| earlier.shared.as_ref()) {
            self.budget.release_read_earlier(shared);
        }
        self
    }

    /// The octets the operation's reads transferred, and how they ended.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn spent(&self) -> (usize, super::transforms::ReadsEnded) {
        (self.budget.used_total(), self.budget.ended())
    }

    /// Records every resource the operation reads, held in its reservation or
    /// not, for a part that hands its reads on to the operation it continues
    /// ([`Self::release_read_from`]).
    #[cfg(all(feature = "xmlenc", feature = "std"))]
    pub(crate) fn recording_reads(self) -> Self {
        self.budget.records_reads.set(true);
        self
    }

    /// Releases from `shared`, the reservation of the operation this part
    /// continues, the supplied resources this part read.
    #[cfg(all(feature = "xmlenc", feature = "std"))]
    pub(crate) fn release_read_from(&self, shared: &super::SuppliedReservation) {
        // A part that never made its reservation read nothing to release.
        if let (Some(shared), Some(part)) = (&shared.shared, self.budget.reservation.get()) {
            release_read_by(shared, part);
        }
    }

    /// The `Reference` URI classes whose external locations a resolved
    /// reference may be read from ([`UriReferenceResolver::with_reference_locations`]).
    pub(crate) fn with_reference_locations(mut self, classes: super::UriTypeSet) -> Self {
        self.reference_locations = classes;
        self
    }

    /// How the caller's reader opens a reference without a scheme
    /// ([`UriReferenceResolver::with_plain_path_reading`]).
    pub(crate) fn with_plain_path_reading(mut self, reading: super::PlainPathReading) -> Self {
        self.plain_path_reading = reading;
        self
    }

    /// The reading [`Self::with_plain_path_reading`] set.
    #[cfg(feature = "xmlenc")]
    pub(crate) const fn plain_path_reading(&self) -> super::PlainPathReading {
        self.plain_path_reading
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.resources.is_some()
    }

    /// Refuses any more reads once a limit refused one, this part's or an
    /// earlier part's of the operation.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn admit(&self) -> Result<(), TransformError> {
        self.budget.admit()
    }

    /// Whether the caller supplied bytes under `key`, without reading them.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn has(&self, key: &str) -> bool {
        self.resources
            .is_some_and(|resources| resources.contains_key(key))
    }

    pub(crate) fn bind<'doc>(
        &'doc self,
        doc: &'doc Document<'doc>,
        registrations: &[crate::IdAttributeRegistration],
        same_document_id_semantics: SameDocumentIdSemantics,
    ) -> UriReferenceResolver<'doc>
    where
        'a: 'doc,
    {
        let mut resolver = UriReferenceResolver::with_id_registrations(doc, registrations)
            .with_same_document_id_semantics(same_document_id_semantics)
            .with_reference_locations(self.reference_locations)
            .with_plain_path_reading(self.plain_path_reading);
        resolver.external_resources = self.resources.map(ExternalResourceSet::Map);
        resolver.external_resource_budget = Rc::clone(&self.budget);
        resolver
    }
}

impl Default for ExternalResourceBudget {
    fn default() -> Self {
        Self::with_limits(
            crate::hard_limits::EXTERNAL_RESOURCE_BYTE_CEILING,
            crate::hard_limits::EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING,
        )
    }
}

impl ExternalResourceBudget {
    pub(crate) fn with_limits(max_resource_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            remaining_total: Cell::new(max_total_bytes),
            spent: Cell::new(0),
            per_resource: max_resource_bytes,
            total: max_total_bytes,
            refused: Cell::new(None),
            #[cfg(feature = "xslt")]
            stylesheet_refused: Cell::new(false),
            #[cfg(feature = "std")]
            reservation: core::cell::OnceCell::new(),
            #[cfg(feature = "std")]
            records_reads: Cell::new(false),
        }
    }

    /// The operation's reservation, made empty on first use.
    #[cfg(feature = "std")]
    fn shared(&self) -> &SharedReservation {
        self.reservation.get_or_init(SharedReservation::default)
    }

    /// Runs `f` over the operation's reservation.
    #[cfg(feature = "std")]
    fn with_reservation<R>(&self, f: impl FnOnce(&mut Reservation) -> R) -> R {
        // A poisoned lock only follows a panic, which the reservation's
        // updates never leave half done.
        f(&mut self
            .shared()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// The reservation the operation's stylesheet reads share.
    #[cfg(feature = "xslt")]
    pub(crate) fn reservation(&self) -> SharedReservation {
        alloc::sync::Arc::clone(self.shared())
    }

    /// The reservation as it stands now, for a part of the operation that
    /// goes on from this point: later reads here do not change it.
    #[cfg(feature = "xslt")]
    fn reservation_now(&self) -> SharedReservation {
        // A reservation never made holds nothing; reading it makes none.
        let now = self
            .reservation
            .get()
            .map_or_else(Reservation::default, |shared| {
                shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
        alloc::sync::Arc::new(std::sync::Mutex::new(now))
    }

    /// Reserves the octets of `resources`, supplied up front, from the
    /// total: they are charged as they are read.
    #[cfg(feature = "xslt")]
    pub(crate) fn reserve_supplied(&self, resources: &BTreeMap<String, Vec<u8>>) {
        let supplied = Reservation::of(resources);
        self.with_reservation(|reservation| *reservation = supplied);
    }

    /// Releases the supplied resources an earlier part of the operation read,
    /// as its reservation `earlier` records them: their octets were charged
    /// there, so reserving them again would count them twice.
    #[cfg(all(feature = "std", any(feature = "xmldsig-sign", feature = "xslt")))]
    pub(crate) fn release_read_earlier(&self, earlier: &SharedReservation) {
        // Nothing reserved here, so nothing to leave out.
        let Some(own) = self.reservation.get() else {
            return;
        };
        // Sharing one reservation, the parts already agree.
        if alloc::sync::Arc::ptr_eq(earlier, own) {
            return;
        }
        // A poisoned lock only follows a panic, which the reservation's
        // updates never leave half done. The two locks are distinct, and the
        // operation updates its reservations on one thread.
        let earlier = earlier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.with_reservation(|reservation| reservation.leave_out_read_in(&earlier));
    }

    /// Moves the supplied resource `key`, now read, out of the reservation,
    /// the first time only.
    #[cfg(feature = "std")]
    pub(crate) fn release(&self, key: &str) {
        // Without a reservation nothing is held, and an operation that hands
        // no reads on keeps no record of them.
        if self.reservation.get().is_none() && !self.records_reads.get() {
            return;
        }
        self.with_reservation(|reservation| reservation.release(key));
    }

    /// Shares the reservation an earlier part of the operation holds, resource
    /// by resource, so a read in this part releases its resource's room for
    /// the whole operation.
    #[cfg(feature = "xslt")]
    pub(crate) fn share_reservation(&mut self, shared: &SharedReservation) {
        self.reservation = core::cell::OnceCell::from(alloc::sync::Arc::clone(shared));
    }

    /// The octets supplied up front and not read yet.
    #[cfg(feature = "xslt")]
    fn reserved(&self) -> usize {
        // A reservation never made holds nothing; reading it makes none.
        self.reservation.get().map_or(0, |shared| {
            shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reserved
        })
    }

    /// What remains of the total.
    #[cfg(feature = "xslt")]
    pub(crate) fn remaining_total(&self) -> usize {
        self.remaining_total.get()
    }

    /// How the operation's reads ended so far, for its next part.
    pub(crate) fn ended(&self) -> super::transforms::ReadsEnded {
        super::transforms::ReadsEnded {
            limit: self.refused.get(),
            #[cfg(feature = "xslt")]
            stylesheets: self.stylesheet_refused.get(),
        }
    }

    /// Takes on how an earlier part of the operation ended its reads: a
    /// refusal there ends this part's reads as it would in one call.
    pub(crate) fn resume_ended(&self, ended: super::transforms::ReadsEnded) {
        if self.refused.get().is_none() {
            self.refused.set(ended.limit);
        }
        #[cfg(feature = "xslt")]
        if ended.stylesheets {
            self.stylesheet_refused.set(true);
        }
    }

    /// Records the caller's refusal of a stylesheet's read for the rest of
    /// the operation.
    #[cfg(feature = "xslt")]
    pub(crate) fn refuse_stylesheet_reads(&self) {
        self.stylesheet_refused.set(true);
    }

    /// Whether the caller refused a stylesheet's read earlier in the operation.
    #[cfg(feature = "xslt")]
    pub(crate) fn stylesheet_reads_refused(&self) -> bool {
        self.stylesheet_refused.get()
    }

    /// The most octets of one resource.
    #[cfg(feature = "xslt")]
    pub(crate) fn per_resource(&self) -> usize {
        self.per_resource
    }

    /// What remains of the total for a stylesheet's read of a resource not
    /// supplied up front, the octets supplied and not read yet set aside.
    #[cfg(all(test, feature = "xslt"))]
    pub(crate) fn stylesheet_room(&self) -> usize {
        // Reserved octets past the remainder leave no room.
        self.remaining_total.get().saturating_sub(self.reserved())
    }

    /// Takes `bytes` an earlier part of the operation read off the total;
    /// the caller checked that the total holds them.
    pub(crate) fn charge_total(&self, bytes: usize) {
        self.remaining_total.set(self.remaining_total.get() - bytes);
        // Within the remainder, so within the total with what was spent.
        self.spent.set(self.spent.get() + bytes);
    }

    /// The octets read of the total so far.
    pub(crate) fn used_total(&self) -> usize {
        self.spent.get()
    }

    /// Refuses a lookup before its bytes are fetched once a limit refused
    /// one; nothing is measured again, the first refusal is reported.
    pub(crate) fn admit(&self) -> Result<(), TransformError> {
        if let Some((resource, maximum, actual)) = self.refused.get() {
            return Err(transform_resource_limit(resource, maximum, actual));
        }
        Ok(())
    }

    /// The most octets one more resource can have within both limits.
    fn allowance(&self) -> usize {
        self.per_resource.min(self.remaining_total.get())
    }

    /// Records the refusal of a stylesheet's resource of `bytes` octets past
    /// the room the reserved octets leave of the total, which ends the
    /// operation's fetching.
    #[cfg(feature = "xslt")]
    pub(crate) fn refuse_stylesheet_resource(&self, bytes: usize) -> TransformError {
        // The room left the reserved octets aside, so they join the overrun.
        // A read refused before the source was asked transferred nothing:
        // only the total stopped it, and the refusal names one octet past
        // its room.
        if bytes == 0 {
            let refusal = self.total_refusal(self.reserved(), 1);
            return self.record_refusal(refusal, 0);
        }
        self.refuse_beside(bytes, self.reserved(), bytes)
    }

    /// Records the refusal of a resource of `bytes` octets past the
    /// [`Self::allowance`], which ends the operation's fetching.
    pub(crate) fn refuse(&self, bytes: usize) -> TransformError {
        self.refuse_beside(bytes, 0, bytes)
    }

    /// [`Self::refuse`] for a resource whose room left `aside` octets of the
    /// remainder for others: past the per-resource limit, or past the total
    /// with what was spent, `aside` and `bytes` together. `transferred` of
    /// its octets were read.
    fn refuse_beside(&self, bytes: usize, aside: usize, transferred: usize) -> TransformError {
        let refusal = if bytes > self.per_resource {
            (
                crate::policy::resource_name::EXTERNAL_RESOURCE_BYTES,
                self.per_resource,
                bytes,
            )
        } else {
            self.total_refusal(aside, bytes)
        };
        self.record_refusal(refusal, transferred)
    }

    /// The total's refusal of `bytes` more octets beside `aside` and what
    /// was spent.
    fn total_refusal(&self, aside: usize, bytes: usize) -> (&'static str, usize, usize) {
        // The reported total is a diagnostic, capped at the largest value it
        // can name.
        (
            crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
            self.total,
            self.used_total()
                .saturating_add(aside)
                .saturating_add(bytes),
        )
    }

    /// Records `refusal` of a resource `transferred` of whose octets were
    /// read, which ends the operation's fetching.
    fn record_refusal(
        &self,
        refusal: (&'static str, usize, usize),
        transferred: usize,
    ) -> TransformError {
        // The refused resource's octets were transferred too: they count as
        // read up to the total, which the closed remainder then stands for.
        let room = self.total - self.spent.get();
        self.spent.set(self.spent.get() + transferred.min(room));
        self.remaining_total.set(0);
        self.refused.set(Some(refusal));
        let (resource, maximum, actual) = refusal;
        transform_resource_limit(resource, maximum, actual)
    }

    pub(crate) fn charge(&self, bytes: usize) -> Result<(), TransformError> {
        if bytes > self.allowance() {
            return Err(self.refuse(bytes));
        }
        // Within the allowance, so within what remains of the total.
        self.charge_total(bytes);
        Ok(())
    }
}

/// Resolves same-document URI references against a parsed XML document.
///
/// Builds an ID index on construction for fragment lookups. Supports caller-provided ID attribute names (important for SAML
/// which uses `ID` rather than the xml:id mechanism).
///
/// # Example
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use xml_sec::Document;
/// use xml_sec::xmldsig::uri::UriReferenceResolver;
///
/// let xml = r#"<root><item ID="abc">content</item></root>"#;
/// let doc = Document::parse(xml)?;
/// let resolver = UriReferenceResolver::new(&doc);
///
/// assert!(resolver.has_id("abc"));
/// assert_eq!(resolver.id_count(), 1);
/// # Ok(())
/// # }
/// ```
pub struct UriReferenceResolver<'a> {
    doc: &'a Document<'a>,
    view: Option<crate::DocumentView<'a>>,
    resource_identity: Option<String>,
    id_registrations: Vec<crate::IdAttributeRegistration>,
    id_index: ResolverIdIndex<'a>,
    external_resources: Option<ExternalResourceSet<'a>>,
    external_resource_budget: Rc<ExternalResourceBudget>,
    same_document_id_semantics: SameDocumentIdSemantics,
    external_resource_fragments: crate::policy::ExternalResourceFragments,
    /// The external locations a reference's resource may be read from,
    /// checked on the URI as resolved against its XML Base.
    reference_locations: super::UriTypeSet,
    /// How the caller's reader opens a reference without a scheme, which
    /// decides that location.
    plain_path_reading: super::PlainPathReading,
    /// Whether the supplied resources are reserved from the total for the
    /// stylesheets' reads: an operation none of whose stylesheets can read,
    /// and that hands no reservation on, keeps none.
    #[cfg(feature = "xslt")]
    reserves_supplied: bool,
    /// Set when only one element of the document is held whole.
    held: Option<HeldElement>,
}

/// The only element of a document that is held with all its content.
struct HeldElement {
    node: NodeId,
    /// The IDs key material was found by inside it. Whether they are unique
    /// in the document is known when all of it was read.
    relied: RefCell<Vec<String>>,
}

enum ResolverIdIndex<'a> {
    Borrowed(XmlIdIndex<'a>),
    Retained(Map<String, NodeId>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TraversalDocumentIdentity {
    Owned(crate::DocumentIdentity),
    External(String),
    Borrowed(usize),
}

impl<'a> ResolverIdIndex<'a> {
    fn node(&self, document: &'a Document<'a>, id: &str) -> Option<Node<'a, 'a>> {
        match self {
            Self::Borrowed(index) => index.node(id),
            Self::Retained(index) => index.get(id).and_then(|node| document.get_node(*node)),
        }
    }

    fn contains(&self, id: &str) -> bool {
        match self {
            Self::Borrowed(index) => index.contains(id),
            Self::Retained(index) => index.contains_key(id),
        }
    }

    fn node_id(&self, id: &str) -> Option<NodeId> {
        match self {
            Self::Borrowed(index) => index.node_id(id),
            Self::Retained(index) => index.get(id).copied(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Borrowed(index) => index.len(),
            Self::Retained(index) => index.len(),
        }
    }
}

impl<'a> UriReferenceResolver<'a> {
    pub(crate) fn id_registrations(&self) -> &[crate::IdAttributeRegistration] {
        &self.id_registrations
    }
    /// Build a resolver with default ID attribute names (`ID`, `Id`, `id`).
    #[must_use]
    pub fn new(doc: &'a Document<'a>) -> Self {
        Self::with_id_attrs(doc, &[])
    }

    /// Build a resolver scanning additional ID attribute names beyond the defaults.
    ///
    /// The defaults (`ID`, `Id`, `id`) are always included; `extra_attrs`
    /// adds to them (does not replace). Pass an empty slice to use only defaults.
    ///
    /// Attribute names use the semantic DOM's local-name view, independent of
    /// the selected XML parser backend. For example, `wsu:Id="..."` is
    /// registered as `"Id"`, not `"wsu:Id"` or `"{namespace}Id"`.
    #[must_use]
    pub fn with_id_attrs(doc: &'a Document<'a>, extra_attrs: &[&str]) -> Self {
        let id_registrations = extra_attrs
            .iter()
            .map(|name| crate::IdAttributeRegistration::global(*name))
            .collect::<Vec<_>>();
        Self {
            doc,
            view: None,
            resource_identity: None,
            id_index: ResolverIdIndex::Borrowed(XmlIdIndex::with_registrations(
                doc,
                &id_registrations,
            )),
            id_registrations,
            external_resources: None,
            external_resource_budget: Rc::new(ExternalResourceBudget::default()),
            same_document_id_semantics: SameDocumentIdSemantics::Specification,
            external_resource_fragments: crate::policy::ExternalResourceFragments::Refuse,
            #[cfg(feature = "xslt")]
            reserves_supplied: true,
            held: None,
            reference_locations: super::UriTypeSet::ALL,
            plain_path_reading: super::PlainPathReading::PercentDecoded,
        }
    }

    /// Build a resolver with typed global and element-scoped ID registrations.
    #[must_use]
    pub fn with_id_registrations(
        doc: &'a Document<'a>,
        registrations: &[crate::IdAttributeRegistration],
    ) -> Self {
        let id_registrations = registrations.to_vec();
        Self {
            doc,
            view: None,
            resource_identity: None,
            id_index: ResolverIdIndex::Borrowed(XmlIdIndex::with_registrations(
                doc,
                &id_registrations,
            )),
            id_registrations,
            external_resources: None,
            external_resource_budget: Rc::new(ExternalResourceBudget::default()),
            same_document_id_semantics: SameDocumentIdSemantics::Specification,
            external_resource_fragments: crate::policy::ExternalResourceFragments::Refuse,
            #[cfg(feature = "xslt")]
            reserves_supplied: true,
            held: None,
            reference_locations: super::UriTypeSet::ALL,
            plain_path_reading: super::PlainPathReading::PercentDecoded,
        }
    }

    pub(crate) fn with_document_view(
        view: crate::DocumentView<'a>,
        registrations: &[crate::IdAttributeRegistration],
    ) -> Self {
        let id_registrations = registrations.to_vec();
        Self {
            doc: view.document(),
            view: Some(view),
            resource_identity: None,
            id_index: ResolverIdIndex::Retained(view.id_index(&id_registrations)),
            id_registrations,
            external_resources: None,
            external_resource_budget: Rc::new(ExternalResourceBudget::default()),
            same_document_id_semantics: SameDocumentIdSemantics::Specification,
            external_resource_fragments: crate::policy::ExternalResourceFragments::Refuse,
            #[cfg(feature = "xslt")]
            reserves_supplied: true,
            held: None,
            reference_locations: super::UriTypeSet::ALL,
            plain_path_reading: super::PlainPathReading::PercentDecoded,
        }
    }

    pub(crate) fn with_same_document_id_semantics(
        mut self,
        semantics: SameDocumentIdSemantics,
    ) -> Self {
        self.same_document_id_semantics = semantics;
        self
    }

    /// Whether a fragment may select part of an external resource.
    pub(crate) fn with_external_resource_fragments(
        mut self,
        fragments: crate::policy::ExternalResourceFragments,
    ) -> Self {
        self.external_resource_fragments = fragments;
        self
    }

    /// The `Reference` URI classes whose external locations a reference's
    /// resource may be read from, checked on the resolved URI: a relative
    /// URI under a remote `xml:base` is remote.
    pub(crate) fn with_reference_locations(mut self, classes: super::UriTypeSet) -> Self {
        self.reference_locations = classes;
        self
    }

    /// How the caller's reader opens a reference without a scheme.
    pub(crate) fn with_plain_path_reading(mut self, reading: super::PlainPathReading) -> Self {
        self.plain_path_reading = reading;
        self
    }

    /// How the caller's reader opens a reference without a scheme, for the
    /// location checks of key references outside this resolver.
    pub(crate) const fn plain_path_reading(&self) -> super::PlainPathReading {
        self.plain_path_reading
    }

    /// Refuses a reference resource at a location the policy does not admit,
    /// before it is looked up; `uri` is resolved.
    fn admit_reference_location(&self, uri: &str) -> Result<(), TransformError> {
        let location = super::ExternalUriLocation::of_read(uri, self.plain_path_reading);
        if self.reference_locations.allows_location(location) {
            return Ok(());
        }
        Err(TransformError::Policy(
            crate::policy::PolicyViolation::Uri {
                operation: "reference",
                reason: "resolved reference URI location is not permitted",
            },
        ))
    }

    /// Rebind document-local URI resolution while retaining caller-owned
    /// external resources and their aggregate byte budget.
    pub(crate) fn for_document_view<'b>(
        &self,
        view: crate::DocumentView<'b>,
    ) -> UriReferenceResolver<'b>
    where
        'a: 'b,
    {
        UriReferenceResolver {
            doc: view.document(),
            view: Some(view),
            resource_identity: None,
            id_index: ResolverIdIndex::Retained(view.id_index(&self.id_registrations)),
            id_registrations: self.id_registrations.clone(),
            external_resources: self.external_resources,
            external_resource_budget: Rc::clone(&self.external_resource_budget),
            same_document_id_semantics: self.same_document_id_semantics,
            external_resource_fragments: self.external_resource_fragments,
            reference_locations: self.reference_locations,
            plain_path_reading: self.plain_path_reading,
            #[cfg(feature = "xslt")]
            reserves_supplied: self.reserves_supplied,
            held: None,
        }
    }

    /// Marks the document as one of which only `element` is held whole.
    #[cfg(feature = "xml-backend-xmloxide")]
    pub(crate) fn holding_only(mut self, element: NodeId) -> Self {
        self.held = Some(HeldElement {
            node: element,
            relied: RefCell::default(),
        });
        self
    }

    /// Refuses `target`, the element `uri` refers key material to, unless it
    /// is held.
    pub(crate) fn admit_key_reference(
        &self,
        uri: &str,
        target: Option<Node<'_, '_>>,
    ) -> Result<(), super::NotStreamable> {
        let Some(held) = &self.held else {
            return Ok(());
        };
        let inside =
            target.is_some_and(|target| target.ancestors().any(|node| node.id() == held.node));
        let id = uri
            .strip_prefix('#')
            .and_then(|fragment| {
                Self::normalize_fragment(fragment, None, self.same_document_id_semantics).ok()
            })
            .and_then(|fragment| Some(self.same_document_id_fragment(&fragment)?.0.to_owned()));
        let (true, Some(id)) = (inside, id) else {
            return Err(super::NotStreamable::KeyReference { uri: uri.into() });
        };
        held.relied.borrow_mut().push(id);
        Ok(())
    }

    /// The IDs key material was found by, which the document must hold once.
    #[cfg(feature = "xml-backend-xmloxide")]
    pub(crate) fn relied_ids(&self) -> Vec<String> {
        self.held
            .as_ref()
            .map(|held| held.relied.take())
            .unwrap_or_default()
    }

    /// Rebind document-local URI resolution to a stable external resource.
    ///
    /// The identity survives reparsing, so recursive reference traversal can
    /// distinguish equal fragments in different resources without overlooking
    /// a cycle that returns to the same resource.
    pub(crate) fn for_external_document_view<'b>(
        &self,
        view: crate::DocumentView<'b>,
        resource_identity: &str,
    ) -> UriReferenceResolver<'b>
    where
        'a: 'b,
    {
        let mut resolver = self.for_document_view(view);
        resolver.resource_identity = Some(resource_identity.to_owned());
        resolver
    }

    pub(crate) fn traversal_document_identity(&self) -> TraversalDocumentIdentity {
        if let Some(identity) = &self.resource_identity {
            TraversalDocumentIdentity::External(identity.clone())
        } else if let Some(view) = self.view {
            TraversalDocumentIdentity::Owned(view.identity())
        } else {
            TraversalDocumentIdentity::Borrowed(core::ptr::from_ref(self.doc).addr())
        }
    }

    /// Attach an explicit caller-owned external-resource map.
    ///
    /// No network or filesystem access is performed by this resolver. Keys are
    /// RFC 3986 resolved URI identities: paths have dot segments removed and
    /// the query is retained; the fragment is not part of the resource's
    /// identity (RFC 3986 section 3.5), so `doc.xml#id` is looked up as
    /// `doc.xml`.
    #[must_use]
    pub fn with_external_resources(self, resources: &'a BTreeMap<String, Vec<u8>>) -> Self {
        self.with_external_resource_set(ExternalResourceSet::Map(resources))
    }

    /// Attach caller-supplied external resources fetched only when a
    /// reference is dereferenced; see [`LazyExternalResources`].
    #[must_use]
    pub fn with_lazy_external_resources(self, resources: &'a LazyExternalResources<'a>) -> Self {
        self.with_external_resource_set(ExternalResourceSet::Lazy(resources))
    }

    /// What this resolver's dereferences have spent of the operation's
    /// external-resource allowances, and how its reads ended: the usage a
    /// [`execute_transforms_resuming`](super::execute_transforms_resuming)
    /// chain over a dereferenced input starts from, so the input's octets
    /// count toward the aggregate limit once.
    ///
    /// The usage is taken at this point: the octets read and the supplied
    /// resources still reserved together. The operation goes on in the chain
    /// that starts from it; a later dereference through this resolver is not
    /// part of that chain and changes neither.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use xml_sec::Document;
    /// use xml_sec::xmldsig::uri::UriReferenceResolver;
    ///
    /// let resources = BTreeMap::from([("doc.xml".to_owned(), b"<doc/>".to_vec())]);
    /// let host = Document::parse("<Transform/>").unwrap();
    /// let resolver = UriReferenceResolver::new(&host).with_external_resources(&resources);
    /// resolver.dereference("doc.xml").unwrap();
    /// assert_eq!(resolver.chain_usage().external_resource_bytes, 6);
    /// ```
    #[must_use]
    pub fn chain_usage(&self) -> super::ChainUsage {
        super::ChainUsage {
            external_resource_bytes: self.external_resource_budget.used_total(),
            // Only a stylesheet's read is offered less for the reservation.
            #[cfg(feature = "xslt")]
            supplied_reservation: super::transforms::SuppliedReservation {
                shared: Some(self.external_resource_budget.reservation_now()),
            },
            reads_ended: self.external_resource_budget.ended(),
            ..super::ChainUsage::default()
        }
    }

    /// Attach the operation's external resources, supplied or lazy.
    pub(crate) fn with_external_resource_set(mut self, resources: ExternalResourceSet<'a>) -> Self {
        // The set already attached keeps its reservation, which records what
        // was read of it; reserving it again would hold those octets twice.
        #[cfg(feature = "xslt")]
        let same = self
            .external_resources
            .is_some_and(|current| current.is_same_set(resources));
        self.external_resources = Some(resources);
        #[cfg(feature = "xslt")]
        if !same {
            self.reserve_supplied();
        }
        self
    }

    /// Keeps no reservation of the supplied resources, for an operation none
    /// of whose stylesheets can read and that hands no reservation on: it
    /// copies none of their keys. Set before the resources are attached.
    #[cfg(feature = "xslt")]
    pub(crate) fn without_supplied_reservation(mut self) -> Self {
        self.reserves_supplied = false;
        self
    }

    /// Takes on how an earlier part of the operation ended its reads: a
    /// refusal there ends this part's reads too.
    pub(crate) fn with_reads_ended(self, ended: super::transforms::ReadsEnded) -> Self {
        self.external_resource_budget.resume_ended(ended);
        self
    }

    /// Reserves the bytes supplied up front from the operation's budget, for
    /// its stylesheets' reads to leave them room; without XSLT nothing reads
    /// around them.
    #[cfg(feature = "xslt")]
    fn reserve_supplied(&self) {
        if !self.reserves_supplied {
            return;
        }
        match self
            .external_resources
            .and_then(ExternalResourceSet::reserved)
        {
            Some(resources) => {
                self.external_resource_budget.reserve_supplied(resources);
                if let Some(earlier) = self
                    .external_resources
                    .and_then(ExternalResourceSet::read_earlier)
                {
                    self.external_resource_budget.release_read_earlier(earlier);
                }
            }
            // A set that supplies nothing up front replaces the reservation of
            // the one it replaced, which goes with that set's bytes.
            None if self.external_resources.is_some() => self
                .external_resource_budget
                .reserve_supplied(&BTreeMap::new()),
            None => {}
        }
    }

    /// The key under which a caller-owned external-resource map
    /// ([`Self::with_external_resources`]) holds the resource the external
    /// reference `uri` names from `origin`, the element that carries it:
    /// `uri` resolved against the XML Base `origin` inherits (RFC 3986
    /// section 5.2), dot segments removed, query kept and fragment dropped,
    /// within the XML Base limits of `resources`. The fragment selects inside
    /// the resource and is not part of its identity (RFC 3986 section 3.5),
    /// so every fragment of one resource shares its key.
    ///
    /// # Errors
    /// [`TransformError`] when the resolution exceeds those limits.
    pub fn external_resource_key(
        origin: Node<'_, '_>,
        uri: &str,
        resources: &crate::policy::ResourcePolicy,
    ) -> Result<String, TransformError> {
        let budget = XmlBaseResolutionBudget::with_limits(
            resources.max_xml_base_components,
            resources.max_xml_base_resolution_bytes,
        );
        Self::external_resource_key_in(origin, uri, &budget)
    }

    /// [`Self::external_resource_key`] charged to `budget`, which several
    /// resolutions of one operation share.
    pub(crate) fn external_resource_key_in(
        origin: Node<'_, '_>,
        uri: &str,
        budget: &XmlBaseResolutionBudget,
    ) -> Result<String, TransformError> {
        let mut resolved = resolve_uri_from_node_with_budget(origin, uri, budget)
            .map_err(map_xml_base_resolution_error)?;
        if let Some(at) = resolved.find('#') {
            resolved.truncate(at);
        }
        Ok(resolved)
    }

    /// The operation's external-resource budget, which its references and
    /// its stylesheets' reads share.
    #[cfg(feature = "xslt")]
    pub(crate) fn external_resource_budget(&self) -> &ExternalResourceBudget {
        &self.external_resource_budget
    }

    pub(crate) fn with_external_resource_limits(
        mut self,
        max_resource_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        self.external_resource_budget = Rc::new(ExternalResourceBudget::with_limits(
            max_resource_bytes,
            max_total_bytes,
        ));
        #[cfg(feature = "xslt")]
        self.reserve_supplied();
        self
    }

    /// What a non-empty `fragment` of an external resource selects, when the
    /// policy dereferences such fragments; the refusal otherwise, naming the
    /// external `uri` as written. A refusal's text is held in `scratch`, so a
    /// replay's diagnostics stay charged to its account.
    fn resource_selection(
        &self,
        uri: &str,
        fragment: &str,
        scratch: &impl UriScratch,
    ) -> Result<ResourceSelection, TransformError> {
        if self.external_resource_fragments == crate::policy::ExternalResourceFragments::Refuse {
            return Err(scratch.diagnostic(UriFailureKind::ExternalFragment, &[uri]));
        }
        let normalized = Self::normalize_fragment(fragment, None, self.same_document_id_semantics)?;
        let fragment = normalized.as_ref();
        let target = if is_xpointer_root(fragment) {
            SelectionTarget::Root
        } else {
            let (id, with_comments) = Self::id_fragment(fragment, self.same_document_id_semantics)
                .ok_or_else(|| scratch.diagnostic(UriFailureKind::Unsupported, &[uri]))?;
            SelectionTarget::Id {
                id: id.to_owned(),
                with_comments,
            }
        };
        Ok(ResourceSelection {
            target,
            registrations: self.id_registrations.clone(),
        })
    }

    /// The caller-supplied resource for `uri` with its stored key, charged to
    /// the external-resource budget. The resource is looked up without its
    /// fragment; a non-empty fragment yields what it selects, or the
    /// policy's refusal before any lookup.
    fn charged_resource(
        &self,
        uri: &str,
        scratch: &impl UriScratch,
    ) -> Result<Option<ChargedResource<'a>>, TransformError> {
        let (resource, fragment) = split_fragment(uri);
        let selection = fragment
            .map(|fragment| self.resource_selection(uri, fragment, scratch))
            .transpose()?;
        let uri = resource;
        self.external_resource_budget.admit()?;
        let most = self.external_resource_budget.allowance();
        let found = match self.external_resources {
            Some(resources) => resources
                .get_key_value(uri, most)
                .map_err(|length| self.external_resource_budget.refuse(length))?,
            None => Lookup::Missing { read: 0 },
        };
        let (uri, bytes) = match found {
            Lookup::Found(uri, bytes) => (uri, bytes),
            // A failed fetch's octets are spent, a refusal past the limits
            // included; the resource is still unavailable.
            Lookup::Missing { read: 0 } => return Ok(None),
            Lookup::Missing { read } => {
                self.external_resource_budget.charge(read)?;
                return Ok(None);
            }
        };
        self.charge_resource(uri, bytes)?;
        Ok(Some(ChargedResource {
            key: uri,
            bytes,
            selection,
        }))
    }

    /// The octets of the external resource `uri` names, for a consumer of
    /// octets (a `CipherReference`), which a fragment cannot select in.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn external_resource(&self, uri: &str) -> Result<Option<&'a [u8]>, TransformError> {
        if selects_external_fragment(uri) {
            return Err(Native.diagnostic(UriFailureKind::ExternalFragment, &[uri]));
        }
        self.admit_reference_location(uri)?;
        Ok(self
            .charged_resource(uri, &Native)?
            .map(|resource| resource.bytes))
    }

    /// The input the external `uri` gives, a refusal's text held in
    /// `scratch`.
    fn external_resource_input(
        &self,
        uri: &str,
        scratch: &impl UriScratch,
    ) -> Result<Option<ReferenceInput<'a>>, TransformError> {
        self.admit_reference_location(uri)?;
        Ok(self.charged_resource(uri, scratch)?.map(
            |ChargedResource {
                 key,
                 bytes,
                 selection,
             }| match selection {
                None => ReferenceInput::Binary { bytes, uri: key },
                Some(selection) => ReferenceInput::Fragment {
                    bytes,
                    uri: key,
                    selection,
                },
            },
        ))
    }

    /// The external resource `uri` names as key material (an external
    /// `KeyInfoReference` or `RetrievalMethod`), charged like any external
    /// resource; only bytes supplied up front are key material.
    pub(crate) fn key_material_resource(
        &self,
        uri: &str,
    ) -> Result<Option<&'a [u8]>, TransformError> {
        // The whole resource is not the part a fragment selects.
        if selects_external_fragment(uri) {
            return Err(Native.diagnostic(UriFailureKind::ExternalFragment, &[uri]));
        }
        // An empty fragment still names the resource by its fragment-free key.
        self.external_resource_budget.admit()?;
        let key = resource_key(uri);
        let Some(bytes) = self
            .external_resources
            .and_then(|resources| resources.key_material(key))
        else {
            return Ok(None);
        };
        self.charge_resource(key, bytes)?;
        Ok(Some(bytes))
    }

    /// Charges the resource `key` of `bytes` to the operation's total; one
    /// supplied up front leaves its reservation.
    fn charge_resource(
        &self,
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_variables, reason = "an alloc-only build keeps no reservation")
        )]
        key: &str,
        bytes: &[u8],
    ) -> Result<(), TransformError> {
        #[cfg(feature = "std")]
        let before = self.external_resource_budget.used_total();
        let charged = self.external_resource_budget.charge(bytes.len());
        // A refusal counts the octets as read up to the total: a resource it
        // counted whole leaves the reservation as a read one does, so what
        // the operation charged and what it holds reserved agree.
        #[cfg(feature = "std")]
        if charged.is_ok() || self.external_resource_budget.used_total() - before == bytes.len() {
            self.external_resource_budget.release(key);
        }
        charged
    }

    /// The identity of the resource `uri` names, planned without reading or
    /// fetching it: a lazy resource is fetched, and charged, only when its
    /// reference is dereferenced. A fragment selects inside the resource and
    /// is not part of its identity.
    pub(crate) fn external_resource_identity(
        &self,
        uri: &str,
    ) -> Option<crate::operation::OperationResourceIdentity> {
        let (uri, _) = split_fragment(uri);
        self.external_resources
            .and_then(|resources| resources.location(uri))
            .map(|(address, length)| {
                crate::operation::OperationResourceIdentity::BorrowedExternal {
                    uri: uri.to_owned(),
                    address,
                    length,
                }
            })
    }

    /// SHA-256 identity of the bytes mapped to the resource `uri` names,
    /// whatever fragment selects in it, when they are at hand; a lazy
    /// resource no reference dereferenced has none.
    pub(crate) fn external_resource_fingerprint(&self, uri: &str) -> Option<[u8; 32]> {
        use sha2::Digest as _;

        let (uri, _) = split_fragment(uri);
        self.external_resources
            .and_then(|resources| resources.at_hand(uri))
            .map(|bytes| sha2::Sha256::digest(bytes).into())
    }

    pub(crate) fn external_resource_set_identity(
        &self,
    ) -> crate::operation::OperationResourceIdentity {
        crate::operation::OperationResourceIdentity::BorrowedResourceSet(
            self.external_resources
                .map_or(0, ExternalResourceSet::address),
        )
    }

    /// Dereference a URI string to a [`TransformData`].
    ///
    /// # URI forms
    ///
    /// | URI | Result |
    /// |-----|--------|
    /// | `""` (empty) | Entire document, comments excluded |
    /// | `"#foo"` | Subtree rooted at element with ID `foo`, comments excluded |
    /// | `"#xpointer(/)"` | Entire document, comments included |
    /// | `"#xpointer(id('foo'))"` | Subtree rooted at element with ID `foo`, comments included |
    /// | external URI in caller map | `TransformData::Resource` borrowing the mapped bytes and their resolved map key |
    /// | external URI with a fragment, in caller map | `TransformData::ResourceFragment` when the policy dereferences such fragments, which a transform chain parses; `Err(ExternalResourceFragment)` otherwise |
    /// | external URI not in caller map | `Err(ExternalResourceUnavailable)` |
    /// | other | `Err(UnsupportedUri)` |
    ///
    /// # Errors
    ///
    /// Returns [`TransformError`] for an unsupported or malformed URI, an ID
    /// that matches no element or several elements, an external resource
    /// absent from the caller-supplied map, or one beyond its byte limits.
    pub fn dereference(&self, uri: &str) -> Result<TransformData<'a>, TransformError> {
        self.dereference_with_optional_budget(uri, None)
    }

    pub(crate) fn dereference_with_budget(
        &self,
        uri: &str,
        budget: &NodeSetMaterializationBudget,
    ) -> Result<TransformData<'a>, TransformError> {
        self.dereference_with_optional_budget(uri, Some(budget))
    }

    pub(crate) fn dereference_from_with_budget(
        &self,
        uri: &str,
        origin: Node<'_, '_>,
        budget: &NodeSetMaterializationBudget,
        xml_base_budget: &XmlBaseResolutionBudget,
    ) -> Result<TransformData<'a>, TransformError> {
        // XMLDSig assigns special dereference semantics to lexical empty and
        // fragment-only references. Only external references use XML Base.
        if uri.is_empty() || uri.starts_with('#') {
            return self.dereference_with_budget(uri, budget);
        }
        let resolved = resolve_uri_from_node_with_budget(origin, uri, xml_base_budget)
            .map_err(map_xml_base_resolution_error)?;
        self.dereference_external(&resolved)
    }

    /// The key [`Self::dereference_from_with_budget`] would look the
    /// external `uri` up by from `origin`, when the caller offers no octets
    /// under it; `None` for a same-document URI or an offered resource.
    /// Nothing is fetched or charged; the key is the resource without its
    /// fragment, and a fragment the policy refuses is refused as
    /// dereferencing refuses it.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn missing_external_from(
        &self,
        uri: &str,
        origin: Node<'_, '_>,
        xml_base_budget: &XmlBaseResolutionBudget,
    ) -> Result<Option<String>, TransformError> {
        if uri.is_empty() || uri.starts_with('#') {
            return Ok(None);
        }
        let resolved = resolve_uri_from_node_with_budget(origin, uri, xml_base_budget)
            .map_err(map_xml_base_resolution_error)?;
        let (resource, fragment) = split_fragment(&resolved);
        if let Some(fragment) = fragment {
            self.resource_selection(&resolved, fragment, &Native)?;
        }
        // Refused as dereferencing refuses it, whether or not bytes are
        // offered: the location is the resolved URI's.
        self.admit_reference_location(resource)?;
        let offered = self
            .external_resources
            .is_some_and(|resources| resources.lists(resource));
        Ok((!offered).then(|| resource.to_owned()))
    }

    /// Preserve an admitted external lookup's absence. Unsupported fragment
    /// syntax, ambiguous IDs and resource failures are never recast as absence.
    pub(crate) fn replay_input_from_with_budget<S: UriScratch>(
        &self,
        uri: &str,
        origin: Node<'_, '_>,
        budget: &NodeSetMaterializationBudget,
        xml_base_budget: &XmlBaseResolutionBudget,
        scratch: &S,
    ) -> Result<Option<ReferenceInput<'a>>, TransformError> {
        if uri.is_empty() {
            return Ok(Some(ReferenceInput::Xml {
                root: self.doc.root(),
                with_comments: false,
            }));
        }
        if let Some(fragment) = uri.strip_prefix('#') {
            let normalized = Self::normalize_fragment_in(
                fragment,
                Some(budget),
                self.same_document_id_semantics,
                scratch,
            )?;
            let fragment = normalized.view(scratch)?;
            scratch.charge(fragment.len())?;
            return self
                .normalized_fragment_input(fragment)
                .map(Some)
                .map_err(|cause| cause.diagnostic(scratch));
        }
        let resolved = crate::c14n::xml_base::resolve_uri_from_node_in(
            origin,
            uri,
            None,
            xml_base_budget,
            scratch,
        )
        .map_err(map_xml_base_execution_error)?;
        let resolved = resolved.view().map_err(map_xml_base_execution_error)?;
        scratch
            .charge(resolved.len())
            .map_err(map_xml_base_execution_error)?;
        if selects_external_fragment(resolved) {
            if self.external_resource_fragments == crate::policy::ExternalResourceFragments::Refuse
            {
                // The diagnostic stays charged to the replay's scratch.
                return Err(scratch.diagnostic(UriFailureKind::ExternalFragment, &[resolved]));
            }
            // The selection keeps the fragment's ID, charged as the
            // same-document fragment of a replay is.
            scratch.charge(resolved.len())?;
        }
        self.external_resource_input(resolved, scratch)
    }

    fn dereference_with_optional_budget(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
    ) -> Result<TransformData<'a>, TransformError> {
        if uri.is_empty() {
            // Empty URI = entire document without comments
            // XMLDSig §4.3.3.2: "the reference is to the document [...],
            // and the comment nodes are not included"
            let nodes = match self.view {
                Some(view) => NodeSet::entire_document_without_comments_from_view(view, budget)?,
                None => match budget {
                    Some(budget) => {
                        NodeSet::entire_document_without_comments_with_budget(self.doc, budget)?
                    }
                    None => NodeSet::entire_document_without_comments(self.doc)?,
                },
            };
            Ok(TransformData::NodeSet(nodes))
        } else if let Some(fragment) = uri.strip_prefix('#') {
            self.dereference_fragment(fragment, budget)
        } else {
            self.dereference_external(uri)
        }
    }

    /// The caller-supplied resource an external reference names by `uri`,
    /// whatever form `uri` took once resolved: a resolution that leaves only
    /// a fragment still selects part of that resource, not of this document.
    fn dereference_external(&self, uri: &str) -> Result<TransformData<'a>, TransformError> {
        self.external_resource_input(uri, &Native)?
            .map(|input| match input {
                ReferenceInput::Binary { bytes, uri } => TransformData::Resource { bytes, uri },
                ReferenceInput::Fragment {
                    bytes,
                    uri,
                    selection,
                } => TransformData::ResourceFragment {
                    bytes,
                    uri,
                    selection,
                },
                ReferenceInput::Xml { .. } => unreachable!("external resources are octets"),
            })
            .ok_or_else(|| TransformError::ExternalResourceUnavailable(uri.to_string()))
    }

    /// Resolve a URI fragment (the part after `#`).
    ///
    /// Handles:
    /// - `xpointer(/)` → entire document (with comments, per `XPointer` spec)
    /// - `xpointer(id('foo'))` → element by ID, retaining comments
    /// - bare name `foo` → element by ID attribute
    fn dereference_fragment(
        &self,
        fragment: &str,
        budget: Option<&NodeSetMaterializationBudget>,
    ) -> Result<TransformData<'a>, TransformError> {
        let normalized =
            Self::normalize_fragment(fragment, budget, self.same_document_id_semantics)?;
        let fragment = normalized.as_ref();
        self.dereference_normalized_fragment(fragment, budget)
    }

    fn dereference_normalized_fragment(
        &self,
        fragment: &str,
        budget: Option<&NodeSetMaterializationBudget>,
    ) -> Result<TransformData<'a>, TransformError> {
        let ReferenceInput::Xml {
            root,
            with_comments,
        } = self
            .normalized_fragment_input(fragment)
            .map_err(|cause| cause.diagnostic(&Native))?
        else {
            unreachable!("a same-document fragment resolves to XML");
        };
        NodeSet::projected(root, with_comments, budget).map(TransformData::NodeSet)
    }

    fn normalized_fragment_input<'uri>(
        &self,
        fragment: &'uri str,
    ) -> Result<ReferenceInput<'a>, FragmentFailure<'uri>> {
        if fragment.is_empty() {
            // Bare "#" is not a valid same-document reference
            return Err(FragmentFailure::Unsupported(fragment));
        }

        if is_xpointer_root(fragment) {
            // XPointer root: entire document WITH comments (unlike empty URI).
            // Per XMLDSig §4.3.3.3: "the XPointer expression [...] includes
            // comment nodes"
            Ok(ReferenceInput::Xml {
                root: self.doc.root(),
                with_comments: true,
            })
        } else {
            let (id, with_comments) = self
                .same_document_id_fragment(fragment)
                .ok_or(FragmentFailure::Unsupported(fragment))?;
            self.id_index
                .node(self.doc, id)
                .map(|root| ReferenceInput::Xml {
                    root,
                    with_comments,
                })
                .ok_or(FragmentFailure::MissingId(id))
        }
    }

    fn same_document_id_fragment<'uri>(&self, fragment: &'uri str) -> Option<(&'uri str, bool)> {
        Self::id_fragment(fragment, self.same_document_id_semantics)
    }

    pub(crate) fn id_fragment(
        fragment: &str,
        semantics: SameDocumentIdSemantics,
    ) -> Option<(&str, bool)> {
        if fragment.is_empty() {
            return None;
        }
        if let Some(id) = parse_xpointer_id_fragment(fragment) {
            // Explicit XPointer dereference retains comments, unlike every
            // barename mode, including libxmlsec1's internal wrapper.
            if id.is_empty() {
                return None;
            }
            return Some((id, true));
        }
        if fragment.starts_with("xpointer(") {
            return None;
        }
        match semantics {
            SameDocumentIdSemantics::Specification if !is_xml_ncname(fragment) => {
                return None;
            }
            SameDocumentIdSemantics::XmlSecBarename if fragment.contains('\'') => {
                return None;
            }
            SameDocumentIdSemantics::Specification
            | SameDocumentIdSemantics::XmlSecBarename
            | SameDocumentIdSemantics::XmlSecVisa3d => {}
        }
        Some((fragment, false))
    }

    /// Check if an ID is registered in the resolver's index.
    #[must_use]
    pub fn has_id(&self, id: &str) -> bool {
        self.id_index.contains(id)
    }

    /// Resolve an unambiguous XML ID to its element node.
    ///
    /// Returns `None` when the ID is absent or duplicated, matching fragment
    /// dereferencing and operation start-node selection.
    #[must_use]
    pub fn node_for_id(&self, id: &str) -> Option<Node<'a, 'a>> {
        self.id_index.node(self.doc, id)
    }

    /// Resolve a same-document URI to an element under the configured grammar.
    /// An empty URI selects the document element for element-valued consumers.
    ///
    /// # Errors
    ///
    /// Returns [`TransformError`] for an unsupported or malformed URI,
    /// including `#xpointer(/)`, which selects the document node.
    pub fn node_for_same_document_reference(
        &self,
        uri: &str,
    ) -> Result<Option<Node<'a, 'a>>, TransformError> {
        self.node_for_same_document_reference_with_budget(uri, None)
    }

    pub(crate) fn node_for_same_document_reference_with_budget(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
    ) -> Result<Option<Node<'a, 'a>>, TransformError> {
        self.node_for_same_document_reference_in(uri, budget, &Native)
    }

    pub(crate) fn node_for_same_document_reference_in(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
        scratch: &impl UriScratch,
    ) -> Result<Option<Node<'a, 'a>>, TransformError> {
        if uri.is_empty() {
            return Ok(Some(self.doc.root_element()));
        }
        let target = self.node_id_for_reference_resource_in(uri, budget, scratch)?;
        if target == Some(self.doc.root().id()) {
            return Err(scratch.diagnostic(UriFailureKind::Unsupported, &[uri]));
        }
        Ok(target.and_then(|id| self.doc.get_node(id)))
    }

    /// Resolve a `#name` URI only when it is a bare name under this resolver's
    /// fragment normalization and ID semantics.
    pub(crate) fn bare_name_node_in(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
        scratch: &impl UriScratch,
    ) -> Result<BareNameNode<'a>, TransformError> {
        let Some(fragment) = uri.strip_prefix('#') else {
            return Ok(BareNameNode::NotBareName);
        };
        let normalized = match Self::normalize_fragment_in(
            fragment,
            budget,
            self.same_document_id_semantics,
            scratch,
        ) {
            Ok(normalized) => normalized,
            Err(TransformError::InvalidFragment) => return Ok(BareNameNode::NotBareName),
            Err(error) => return Err(error),
        };
        let fragment = normalized.view(scratch)?;
        scratch.charge(fragment.len())?;
        // `same_document_id_fragment` returns `None` only when the grammar
        // rejects the fragment. A missing or duplicated ID takes the first arm,
        // where the index lookup finds no single node.
        Ok(match self.same_document_id_fragment(fragment) {
            Some((id, false)) => self
                .id_index
                .node(self.doc, id)
                .map_or(BareNameNode::Unresolved, BareNameNode::Node),
            Some((_, true)) | None => BareNameNode::NotBareName,
        })
    }

    /// Give `visit` the ID that `uri` names an element by, as dereference reads
    /// it; none for a URI that names none or is of another form.
    pub(crate) fn with_same_document_id_in<R>(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
        scratch: &impl UriScratch,
        visit: impl FnOnce(Option<&str>) -> R,
    ) -> Result<R, TransformError> {
        let Some(fragment) = uri.strip_prefix('#') else {
            return Ok(visit(None));
        };
        let semantics = self.same_document_id_semantics;
        let normalized = match Self::normalize_fragment_in(fragment, budget, semantics, scratch) {
            Ok(normalized) => normalized,
            Err(TransformError::InvalidFragment) => return Ok(visit(None)),
            Err(error) => return Err(error),
        };
        let fragment = normalized.view(scratch)?;
        scratch.charge(fragment.len())?;
        let id = Self::id_fragment(fragment, semantics);
        Ok(visit(id.map(|(id, _)| id)))
    }

    /// Borrowed association prefilter, sharing the normal URI grammar and ID
    /// index without constructing errors for unrelated or malformed references.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn same_document_reference_targets(&self, uri: &str, target: NodeId) -> bool {
        if uri.is_empty() {
            return self.doc.root_element().id() == target;
        }
        let Some(fragment) = uri.strip_prefix('#') else {
            return false;
        };
        let Ok(normalized) =
            Self::normalize_fragment(fragment, None, self.same_document_id_semantics)
        else {
            return false;
        };
        let fragment = normalized.as_ref();
        if fragment.is_empty() || is_xpointer_root(fragment) {
            return false;
        }
        let Some((id, _)) = self.same_document_id_fragment(fragment) else {
            return false;
        };
        self.id_index.node_id(id) == Some(target)
    }

    /// Resolve a same-document URI to a stable node identity under the
    /// configured grammar, for secondary consumers such as Manifest trust.
    pub(crate) fn node_id_for_same_document_reference(
        &self,
        uri: &str,
    ) -> Result<Option<NodeId>, TransformError> {
        let target = self.node_id_for_reference_resource(uri, None)?;
        if uri.is_empty() || target == Some(self.doc.root().id()) {
            return Err(TransformError::UnsupportedUri(uri.to_owned()));
        }
        Ok(target)
    }

    /// Classify the resource once using the same normalization as dereference;
    /// unlike element-only consumers, evidence may bind the document root.
    pub(crate) fn node_id_for_reference_resource(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
    ) -> Result<Option<NodeId>, TransformError> {
        self.node_id_for_reference_resource_in(uri, budget, &Native)
    }

    fn node_id_for_reference_resource_in(
        &self,
        uri: &str,
        budget: Option<&NodeSetMaterializationBudget>,
        scratch: &impl UriScratch,
    ) -> Result<Option<NodeId>, TransformError> {
        if uri.is_empty() {
            return Ok(Some(self.doc.root().id()));
        }
        let fragment = uri
            .strip_prefix('#')
            .ok_or_else(|| scratch.diagnostic(UriFailureKind::Unsupported, &[uri]))?;
        let normalized = Self::normalize_fragment_in(
            fragment,
            budget,
            self.same_document_id_semantics,
            scratch,
        )?;
        let fragment = normalized.view(scratch)?;
        scratch.charge(fragment.len())?;
        if fragment.is_empty() {
            return Err(scratch.diagnostic(UriFailureKind::Unsupported, &[uri]));
        }
        if is_xpointer_root(fragment) {
            return Ok(Some(self.doc.root().id()));
        }
        let (id, _) = self
            .same_document_id_fragment(fragment)
            .ok_or_else(|| scratch.diagnostic(UriFailureKind::Unsupported, &[uri]))?;
        Ok(self.id_index.node_id(id))
    }

    pub(crate) fn node_for_node_id(&self, id: NodeId) -> Option<Node<'a, 'a>> {
        self.doc.get_node(id)
    }

    /// Get the number of registered IDs.
    #[must_use]
    pub fn id_count(&self) -> usize {
        self.id_index.len()
    }

    pub(crate) fn normalize_fragment<'uri>(
        fragment: &'uri str,
        budget: Option<&NodeSetMaterializationBudget>,
        semantics: SameDocumentIdSemantics,
    ) -> Result<Cow<'uri, str>, TransformError> {
        match Self::normalize_fragment_in(fragment, budget, semantics, &Native)? {
            NormalizedFragment::Borrowed(text) => Ok(Cow::Borrowed(text)),
            NormalizedFragment::Owned(bytes) => Ok(Cow::Owned(
                String::from_utf8(bytes).map_err(|_| invalid_fragment())?,
            )),
        }
    }

    pub(crate) fn normalize_fragment_in<'uri, S: Scratch>(
        fragment: &'uri str,
        budget: Option<&NodeSetMaterializationBudget>,
        semantics: SameDocumentIdSemantics,
        scratch: &S,
    ) -> Result<NormalizedFragment<'uri, S::Bytes>, TransformError> {
        let invalid = invalid_fragment;
        if fragment.len() > crate::hard_limits::XML_DOCUMENT_BYTE_CEILING {
            return Err(invalid());
        }
        scratch.charge(fragment.len())?;
        let mut result = NormalizedFragment::Borrowed(fragment);
        // XPointer Framework sections 3 and 4 reverse URI escaping before
        // evaluating the pointer. libxmlsec1's barename/Visa3D modes instead
        // use literal bare ID strings. Explicit pointers still follow the
        // Framework, independently of the selected barename compatibility mode.
        // https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#escaping
        if fragment.contains('%')
            && (semantics == SameDocumentIdSemantics::Specification
                || has_encoded_xpointer_prefix(fragment))
        {
            if let Some(budget) = budget {
                budget.reserve_workspace(fragment.len())?;
            }
            let mut decoded = scratch.bytes();
            decoded.reserve(fragment.len())?;
            scratch.charge(fragment.len())?;
            let bytes = fragment.as_bytes();
            let mut position = 0;
            let mut chunk = [0; 1024];
            let mut used = 0;
            while position < bytes.len() {
                let byte = if bytes[position] == b'%' {
                    let high = bytes
                        .get(position + 1)
                        .and_then(|byte| hex_digit(*byte))
                        .ok_or_else(invalid)?;
                    let low = bytes
                        .get(position + 2)
                        .and_then(|byte| hex_digit(*byte))
                        .ok_or_else(invalid)?;
                    position += 3;
                    high * 16 + low
                } else {
                    let byte = bytes[position];
                    position += 1;
                    byte
                };
                chunk[used] = byte;
                used += 1;
                if used == chunk.len() {
                    decoded.append(&chunk)?;
                    used = 0;
                }
            }
            decoded.append(&chunk[..used])?;
            result = NormalizedFragment::Owned(decoded);
        }
        let text = result.view(scratch)?;
        if text.starts_with("xpointer(") {
            scratch.charge(text.len())?;
            check_xpointer_scheme_data(text)?;
            scratch.charge(text.len())?;
            if text.contains('^') {
                if let NormalizedFragment::Borrowed(text) = result {
                    if let Some(budget) = budget {
                        budget.reserve_workspace(text.len())?;
                    }
                    let mut bytes = scratch.bytes();
                    bytes.reserve(text.len())?;
                    bytes.append(text.as_bytes())?;
                    result = NormalizedFragment::Owned(bytes);
                }
                let NormalizedFragment::Owned(ref mut bytes) = result else {
                    unreachable!()
                };
                scratch.charge(bytes.len())?;
                let mut escaped = false;
                let mut write = 0;
                for read in 0..bytes.len() {
                    let character = bytes[read];
                    if escaped {
                        escaped = false;
                    } else if character == b'^' {
                        escaped = true;
                        continue;
                    }
                    bytes[write] = character;
                    write += 1;
                }
                bytes.truncate(write);
            }
        }
        Ok(result)
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Check that `xpointer(...)` scheme data is balanced and ends the pointer.
///
/// `XPointer` Framework [7] balances parentheses even inside `XPath`
/// literals; only `^(`, `^)` and `^^` are escaping pairs.
/// <https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#NT-SchemeData>
fn check_xpointer_scheme_data(text: &str) -> Result<(), TransformError> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut position = "xpointer".len();
    while position < bytes.len() {
        match bytes[position] {
            b'^' => {
                if !matches!(bytes.get(position + 1), Some(b'(' | b')' | b'^')) {
                    return Err(invalid_fragment());
                }
                position += 2;
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err(invalid_fragment());
                }
                depth -= 1;
                if depth == 0 && position + 1 != bytes.len() {
                    return Err(invalid_fragment());
                }
            }
            _ => {}
        }
        position += 1;
    }
    if depth != 0 {
        return Err(invalid_fragment());
    }
    Ok(())
}

fn has_encoded_xpointer_prefix(fragment: &str) -> bool {
    // Recognize URI-escaped scheme syntax without materializing a candidate.
    let mut bytes = fragment.bytes();
    for expected in b"xpointer(" {
        let Some(mut actual) = bytes.next() else {
            return false;
        };
        if actual == b'%' {
            let Some(high) = bytes.next().and_then(hex_digit) else {
                return false;
            };
            let Some(low) = bytes.next().and_then(hex_digit) else {
                return false;
            };
            actual = high * 16 + low;
        }
        if actual != *expected {
            return false;
        }
    }
    true
}

/// Whether a same-document fragment is the `xpointer(/)` whole-document
/// pointer as verification resolves it, whitespace around the `/` included.
/// Callers that classify `Reference` URIs outside verification use it to read
/// them the same way.
///
/// # Examples
///
/// ```
/// use xml_sec::xmldsig::uri::is_xpointer_root;
///
/// assert!(is_xpointer_root("xpointer(/)"));
/// assert!(is_xpointer_root("xpointer( / )"));
/// assert!(!is_xpointer_root("xpointer(id('props'))"));
/// ```
#[must_use]
pub fn is_xpointer_root(fragment: &str) -> bool {
    fragment
        .strip_prefix("xpointer(")
        .and_then(|value| value.strip_suffix(')'))
        .is_some_and(|expression| xml_space_trim(expression) == "/")
}

pub(crate) fn map_xml_base_execution_error(error: crate::c14n::C14nError) -> TransformError {
    match error {
        crate::c14n::C14nError::XmlBaseComponentsTooLarge { max, actual } => {
            map_xml_base_resolution_error(XmlBaseResolutionError::Components {
                maximum: max,
                actual,
            })
        }
        crate::c14n::C14nError::XmlBaseResolutionTooLarge { max_bytes, actual } => {
            map_xml_base_resolution_error(XmlBaseResolutionError::Bytes {
                maximum: max_bytes,
                actual,
            })
        }
        error => error.into(),
    }
}

pub(crate) fn map_xml_base_resolution_error(error: XmlBaseResolutionError) -> TransformError {
    match error {
        XmlBaseResolutionError::Components { maximum, actual } => transform_resource_limit(
            crate::policy::resource_name::XML_BASE_COMPONENTS,
            maximum,
            actual,
        ),
        XmlBaseResolutionError::Bytes { maximum, actual } => transform_resource_limit(
            crate::policy::resource_name::XML_BASE_RESOLUTION_BYTES,
            maximum,
            actual,
        ),
    }
}

/// The ID a same-document `xpointer(id('value'))` or `xpointer(id("value"))`
/// fragment names, as verification resolves it, whitespace between the
/// tokens included; `None` for any other fragment. Callers that classify
/// `Reference` URIs outside verification use it to read them the same way.
///
/// # Examples
///
/// ```
/// use xml_sec::xmldsig::uri::parse_xpointer_id_fragment;
///
/// assert_eq!(parse_xpointer_id_fragment("xpointer(id('props'))"), Some("props"));
/// assert_eq!(parse_xpointer_id_fragment("xpointer( id ( \"props\" ) )"), Some("props"));
/// assert_eq!(parse_xpointer_id_fragment("props"), None);
/// ```
#[must_use]
pub fn parse_xpointer_id_fragment(fragment: &str) -> Option<&str> {
    // XPath 1.0 section 3.7 [29]: a Literal cannot contain its delimiter.
    // Whitespace may separate tokens, but must not split the function name.
    // https://www.w3.org/TR/1999/REC-xpath-19991116/#exprlex
    let expression = fragment.strip_prefix("xpointer(")?.strip_suffix(')')?;
    let argument = xml_space_trim(expression)
        .strip_prefix("id")?
        .trim_start_matches(is_xml_space)
        .strip_prefix('(')?;
    let literal = xml_space_trim(argument.strip_suffix(')')?);
    let quote = literal.as_bytes().first().copied()?;
    if !matches!(quote, b'\'' | b'"')
        || literal.len() < 2
        || literal.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &literal[1..literal.len() - 1];
    if value.as_bytes().contains(&quote) {
        return None;
    }
    Some(value)
}

fn is_xml_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n')
}

fn xml_space_trim(value: &str) -> &str {
    value.trim_matches(is_xml_space)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[expect(
    clippy::expect_used,
    reason = "the resources and references these fixtures dereference fit their allowances; a refusal is the test's failure"
)]
mod tests {
    use super::super::types::NodeSet;
    use super::*;

    #[test]
    fn fragment_current_execution_admits_work_and_capacity() {
        // Escaping must be paid by the current query, not the retained parser;
        // refused and completed temporaries release their capacity immediately.
        use crate::c14n::scratch::Accounted;
        use structured_asn1::memory::{Memory, MemoryAccount};

        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
        for (source, expected) in [
            ("target", "target"),
            ("caf%C3%A9", "café"),
            ("xpointer(id('a^(b^)'))", "xpointer(id('a(b)'))"),
            ("%78pointer(id('a%5E(b%5E)'))", "xpointer(id('a(b)'))"),
        ] {
            let normalized = UriReferenceResolver::normalize_fragment_in(
                source,
                None,
                SameDocumentIdSemantics::Specification,
                &Accounted(&work),
            )
            .unwrap();
            assert_eq!(normalized.view(&Accounted(&work)).unwrap(), expected);
            drop(normalized);
            assert_eq!(work.used(), 0);
        }
        let tiny = Memory::new(std::sync::Arc::new(MemoryAccount::new(1, 1 << 20)));
        assert!(
            UriReferenceResolver::normalize_fragment_in(
                "tar%67et",
                None,
                SameDocumentIdSemantics::Specification,
                &Accounted(&tiny),
            )
            .is_err()
        );
        let zero = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 0)));
        assert!(
            UriReferenceResolver::normalize_fragment_in(
                "target",
                None,
                SameDocumentIdSemantics::Specification,
                &Accounted(&zero),
            )
            .is_err()
        );
    }

    #[test]
    fn fragment_query_local_and_aggregate_boundaries_agree() {
        // A retained source must not replace a query's local ceiling with its
        // aggregate account. Exact admission succeeds; one-less refuses before
        // returning a normalized view, releasing all temporary storage.
        use crate::c14n::scratch::Accounted;
        use structured_asn1::{
            Encoding, Limits, Parser,
            memory::{Memory, MemoryAccount},
        };
        let source = "%78pointer(id('caf%C3%A9%5E(x%5E)'))";
        let run = |local: u64, aggregate: usize| {
            let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(4096, aggregate)));
            let parser = Parser::new(
                Encoding::Der,
                Limits {
                    max_work: local,
                    ..Limits::default()
                },
                memory.clone(),
            );
            let reader = parser.read(&[], 0).unwrap();
            let work = reader.execution();
            let before = memory.work_used();
            let result = (|| {
                let fragment = UriReferenceResolver::normalize_fragment_in(
                    source,
                    None,
                    SameDocumentIdSemantics::Specification,
                    &Accounted(&work),
                )?;
                assert_eq!(fragment.view(&Accounted(&work))?, "xpointer(id('café(x)'))");
                Ok::<_, TransformError>(())
            })();
            assert_eq!(memory.used(), 0);
            (result, memory.work_used() - before)
        };
        let (result, cost) = run(1 << 20, 1 << 20);
        result.unwrap();
        assert!(cost > source.len());
        for (local, aggregate, success) in [
            (cost as u64, cost, true),
            (cost as u64 - 1, cost, false),
            (cost as u64, cost - 1, false),
            (0, cost, false),
            (cost as u64, 0, false),
        ] {
            let (result, _) = run(local, aggregate);
            if success {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(TransformError::C14n(
                        crate::c14n::C14nError::SharedExecution(
                            structured_asn1::memory::MemoryError::WorkExceeded
                        )
                    ))
                ));
            }
        }
    }

    #[test]
    fn escaped_fragments_preserve_target_and_comment_semantics() {
        // Framework URI/caret escaping must identify the same node; only the
        // explicit XPointer form retains comments (XMLDSig 4.4.3.3).
        let document =
            Document::parse(r#"<root><item ID="café"><!--kept--></item><item ID="a(b)"/></root>"#)
                .unwrap();
        let resolver = UriReferenceResolver::new(&document);
        let plain = resolver
            .dereference("#caf%C3%A9")
            .unwrap()
            .into_node_set()
            .unwrap();
        let pointer = resolver
            .dereference("#xpointer(id('caf%C3%A9'))")
            .unwrap()
            .into_node_set()
            .unwrap();
        let comment = document
            .descendants()
            .find(crate::xml::dom::Node::is_comment)
            .unwrap();
        assert!(!plain.contains(comment));
        assert!(pointer.contains(comment));
        assert!(resolver.dereference("#xpointer(id('a^(b^)'))").is_ok());
        assert!(resolver.dereference("#xpointer( / )").is_ok());
        for uri in [
            "#caf%",
            "#caf%FF",
            "#xpointer(id('a^x'))",
            "#xpointer(id('a(b'))",
            "#xpointer(id('a') or 'b')",
        ] {
            assert!(resolver.dereference(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn fragment_decoding_reserves_workspace_before_allocation() {
        // A reference cannot bypass the cumulative projection budget through
        // its URI-decoding workspace, while a borrowed fragment costs nothing.
        let budget = NodeSetMaterializationBudget::with_limit(0);
        assert!(
            UriReferenceResolver::normalize_fragment(
                "target",
                Some(&budget),
                SameDocumentIdSemantics::Specification
            )
            .is_ok()
        );
        assert!(matches!(
            UriReferenceResolver::normalize_fragment(
                "tar%67et",
                Some(&budget),
                SameDocumentIdSemantics::Specification
            ),
            Err(TransformError::Policy(_))
        ));
        assert!(matches!(
            UriReferenceResolver::normalize_fragment(
                "xpointer(id('a^(b^)'))",
                Some(&budget),
                SameDocumentIdSemantics::Specification
            ),
            Err(TransformError::Policy(_))
        ));
    }

    #[test]
    fn xpointer_id_requires_one_complete_literal() {
        // XPath 1.0 Literal excludes its own delimiter; accepting a compound
        // expression here incorrectly resolves a different element.
        assert_eq!(parse_xpointer_id_fragment("xpointer(id('a' or 'b'))"), None);
        assert_eq!(
            parse_xpointer_id_fragment("xpointer(id(\"a\" or \"b\"))"),
            None
        );
        assert_eq!(
            parse_xpointer_id_fragment("xpointer( id ( 'target' ) )"),
            Some("target")
        );
    }

    #[test]
    fn empty_same_document_node_reference_selects_the_document_element() {
        // Element-valued consumers of the Reference URI contract interpret an
        // empty URI as the root element of the current XML document.
        let document = Document::parse("<root><child/></root>").unwrap();
        let resolver = UriReferenceResolver::new(&document);

        assert_eq!(
            resolver
                .node_for_same_document_reference("")
                .unwrap()
                .unwrap(),
            document.root_element()
        );
    }

    #[test]
    fn empty_uri_returns_whole_document() {
        let xml = "<root><child>text</child></root>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("").unwrap();
        let node_set = data.into_node_set().unwrap();

        // Whole document: root and child should be in the set
        let root = doc.root_element();
        assert!(node_set.contains(root));
        let child = root.first_child().unwrap();
        assert!(node_set.contains(child));
    }

    #[test]
    fn empty_uri_excludes_comments() {
        let xml = "<root><!-- comment --><child/></root>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("").unwrap();
        let node_set = data.into_node_set().unwrap();

        // Comment should be excluded
        for node in doc.descendants() {
            if node.is_comment() {
                assert!(
                    !node_set.contains(node),
                    "comment should be excluded for empty URI"
                );
            }
        }
        // Element should still be included
        assert!(node_set.contains(doc.root_element()));
    }

    #[test]
    fn fragment_uri_resolves_by_id_attr() {
        let xml = r#"<root><item ID="abc">content</item><item ID="def">other</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("#abc").unwrap();
        let node_set = data.into_node_set().unwrap();

        // The element with ID="abc" and its children should be in the set
        let abc_elem = doc
            .descendants()
            .find(|n| n.attribute("ID") == Some("abc"))
            .unwrap();
        assert!(node_set.contains(abc_elem));

        // The text child "content" should also be in the set
        let text_child = abc_elem.first_child().unwrap();
        assert!(node_set.contains(text_child));

        // The root element should NOT be in the set (subtree only)
        assert!(!node_set.contains(doc.root_element()));

        // The element with ID="def" should NOT be in the set
        let def_elem = doc
            .descendants()
            .find(|n| n.attribute("ID") == Some("def"))
            .unwrap();
        assert!(!node_set.contains(def_elem));
    }

    #[test]
    fn fragment_uri_resolves_lowercase_id() {
        let xml = r#"<root><item id="lower">text</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("#lower").unwrap();
        let node_set = data.into_node_set().unwrap();

        let elem = doc
            .descendants()
            .find(|n| n.attribute("id") == Some("lower"))
            .unwrap();
        assert!(node_set.contains(elem));
    }

    #[test]
    fn fragment_uri_resolves_mixed_case_id() {
        let xml = r#"<root><ds:Signature Id="sig1" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        assert!(resolver.has_id("sig1"));
        let data = resolver.dereference("#sig1").unwrap();
        assert!(data.into_node_set().is_ok());
    }

    #[test]
    fn fragment_uri_not_found() {
        let xml = "<root><child>text</child></root>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("#nonexistent");
        assert!(result.is_err());
        match result.unwrap_err() {
            TransformError::ElementNotFound(id) => assert_eq!(id, "nonexistent"),
            other => panic!("expected ElementNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn missing_fragment_diagnostic_obeys_current_capacity() {
        // An unresolved attacker-controlled ID must not escape as an uncharged
        // String when the query cannot retain its diagnostic.
        use crate::c14n::scratch::Accounted;
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};

        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc);
        let uri = format!("#{}", "x".repeat(65536));
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1024, 1 << 22)));
        let result = resolver.replay_input_from_with_budget(
            &uri,
            doc.root_element(),
            &NodeSetMaterializationBudget::default(),
            &XmlBaseResolutionBudget::default(),
            &Accounted(&work),
        );
        assert!(matches!(
            result,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded)
            ))
        ));
        assert_eq!(work.used(), 0);
    }

    #[test]
    fn rejected_fragment_diagnostics_obey_current_capacity() {
        // Unsupported parsed pointers also carry attacker-controlled text;
        // malformed normalization itself needs no owned diagnostic at all.
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc);
        let uri = format!("#xpointer('{}')", "x".repeat(65536));
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1024, 1 << 22)));
        assert!(matches!(
            resolver.replay_input_from_with_budget(
                &uri,
                doc.root_element(),
                &NodeSetMaterializationBudget::default(),
                &XmlBaseResolutionBudget::default(),
                &Accounted(&work),
            ),
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded)
            ))
        ));
        assert_eq!(work.used(), 0);
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(0, 1024)));
        assert!(matches!(
            resolver.replay_input_from_with_budget(
                "#xpointer(^)",
                doc.root_element(),
                &NodeSetMaterializationBudget::default(),
                &XmlBaseResolutionBudget::default(),
                &Accounted(&work),
            ),
            Err(TransformError::InvalidFragment)
        ));
        assert_eq!(work.used(), 0);
    }

    #[test]
    fn key_material_refuses_a_fragment_of_an_external_resource() {
        // A fragment selects part of a resource, so the whole resource is
        // not the key material it names, even under an exact map key.
        let doc = Document::parse("<root/>").unwrap();
        let resources = BTreeMap::from([("urn:cert#part".to_owned(), vec![0x30, 0x00])]);
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);
        assert!(matches!(
            resolver.key_material_resource("urn:cert#part"),
            Err(TransformError::ExternalResourceFragment(_))
        ));
        let resources = BTreeMap::from([("urn:cert".to_owned(), vec![0x30, 0x00])]);
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);
        assert_eq!(
            resolver.key_material_resource("urn:cert").unwrap(),
            Some(&[0x30, 0x00][..])
        );
        // An empty fragment names the whole resource, looked up by the key
        // that leaves the fragment out (RFC 3986 section 3.5).
        assert_eq!(
            resolver.key_material_resource("urn:cert#").unwrap(),
            Some(&[0x30, 0x00][..])
        );
    }

    #[test]
    fn held_resources_are_read_in_place_and_within_the_limits() {
        // The caller's own octets are not copied, serve no key material before
        // the signature value is checked, and count as fetched ones do.
        let (small, large) = ([1_u8; 4], [2_u8; 9]);
        let held = [
            HeldResource::new("urn:large", &large),
            HeldResource::new("urn:small", &small),
        ];
        let resources = LazyExternalResources::held(&held).unwrap();
        // Out of order, and one key twice.
        for other in [["urn:small", "urn:large"], ["urn:small", "urn:small"]] {
            let held = other.map(|key| HeldResource::new(key, &small));
            assert!(LazyExternalResources::held(&held).is_none());
        }
        let set = ExternalResourceSet::Lazy(&resources);
        let Ok(Lookup::Found("urn:small", octets)) = set.get_key_value("urn:small", 8) else {
            panic!("the resource is held");
        };
        assert_eq!(octets.as_ptr_range(), small.as_ptr_range());
        assert!(matches!(set.get_key_value("urn:large", 8), Err(9)));
        assert!(matches!(
            set.get_key_value("urn:other", 8),
            Ok(Lookup::Missing { read: 0 })
        ));
        assert!(set.key_material("urn:small").is_none());

        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(8, 16);
        // A fragment is refused before the resource is read, so nothing of
        // it is hashed past the limit either.
        assert!(matches!(
            resolver.dereference("urn:large#part"),
            Err(TransformError::ExternalResourceFragment(_))
        ));
        assert_eq!(
            resolver.external_resource_fingerprint("urn:large#part"),
            None
        );
        assert!(resolver.dereference("urn:small").is_ok());
        assert!(
            resolver
                .external_resource_fingerprint("urn:small")
                .is_some()
        );
        assert!(matches!(
            resolver.dereference("urn:large"),
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    maximum: 8,
                    actual: 9,
                    ..
                }
            ))
        ));
        assert_eq!(resolver.external_resource_fingerprint("urn:large"), None);
    }

    #[test]
    fn no_resource_is_fetched_once_the_aggregate_limit_refused_one() {
        // The aggregate allowance is the operation's: once a resource passes
        // it, every later lookup is refused before the caller is asked for
        // bytes, whichever signature of a batch makes it.
        let fetched = core::cell::Cell::new(0_usize);
        let fetch = |_: &str, _: usize| {
            fetched.set(fetched.get() + 1);
            Ok(vec![0; 8])
        };
        let resources =
            LazyExternalResources::new(["urn:first".to_owned(), "urn:second".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(8, 4);
        assert!(resolver.dereference("urn:first").is_err());
        assert_eq!(fetched.get(), 1);
        // The later refusal reports the total that passed the allowance,
        // 4 + (8 - 4), not a new measurement.
        assert!(matches!(
            resolver.dereference("urn:second"),
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    maximum: 4,
                    actual: 8,
                    ..
                }
            ))
        ));
        assert_eq!(fetched.get(), 1, "nothing is fetched past the refusal");
    }

    // The octets a failed fetch transferred are spent as a found resource's
    // are: they count toward the total once, and past the limits they end
    // the operation's fetching as an oversized resource does.
    #[test]
    fn a_failed_fetchs_octets_are_spent() {
        let fetch = |uri: &str, _: usize| Err(if uri == "urn:small" { 5 } else { 9 });
        let resources =
            LazyExternalResources::new(["urn:small".to_owned(), "urn:large".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(8, 10);
        assert!(resolver.dereference("urn:small").is_err());
        assert!(resolver.dereference("urn:small").is_err());
        assert_eq!(resolver.external_resource_budget.used_total(), 5);
        assert!(matches!(
            resolver.dereference("urn:large"),
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit { .. }
            ))
        ));
    }

    // A failed fetch past the operation's allowance is the resource being too
    // long for that operation, not a missing resource: it is not remembered,
    // so a fresh operation with a larger allowance fetches it again.
    #[test]
    fn an_over_limit_failed_fetch_is_not_remembered_as_missing() {
        let fetched = core::cell::Cell::new(0_usize);
        let fetch = |_: &str, most: usize| {
            fetched.set(fetched.get() + 1);
            if most >= 5 { Ok(vec![0; 5]) } else { Err(5) }
        };
        let resources = LazyExternalResources::new(["urn:a".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let narrow = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(4, 10);
        assert!(matches!(
            narrow.dereference("urn:a"),
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit { .. }
            ))
        ));
        let wide = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(6, 10);
        wide.dereference("urn:a")
            .expect("the larger allowance fetches the resource");
        assert_eq!(fetched.get(), 2);
    }

    // A refusal ends the operation's fetching, but what it reports as read is
    // what was transferred: two failed fetches of two and five octets under a
    // four-octet resource limit read seven of the ten-octet total, and the
    // usage still carries the refusal that blocks every later fetch.
    #[test]
    fn a_refusal_reports_the_octets_transferred_not_the_total() {
        let fetch = |uri: &str, _: usize| Err(if uri == "urn:small" { 2 } else { 5 });
        let resources =
            LazyExternalResources::new(["urn:small".to_owned(), "urn:large".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(4, 10);
        assert!(resolver.dereference("urn:small").is_err());
        assert!(resolver.dereference("urn:large").is_err());
        let usage = resolver.chain_usage();
        assert_eq!(usage.external_resource_bytes, 7);
        assert!(usage.reads_ended.limit().is_some());
    }

    // Attaching the set the resolver already holds keeps its reservation: the
    // resource read before stays released, so its octets are not reported as
    // both spent and reserved. A different set is reserved anew.
    #[cfg(feature = "xslt")]
    #[test]
    fn reattaching_the_same_resources_keeps_their_reservation() {
        let resources = BTreeMap::from([("doc.xml".to_owned(), b"<doc/>".to_vec())]);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);
        resolver.dereference("doc.xml").unwrap();
        let resolver = resolver.with_external_resources(&resources);
        let usage = resolver.chain_usage();
        assert_eq!(usage.external_resource_bytes, 6);
        assert_eq!(usage.supplied_reservation.bytes(), 0);
        let other = resources.clone();
        let resolver = resolver.with_external_resources(&other);
        assert_eq!(resolver.chain_usage().supplied_reservation.bytes(), 6);
    }

    // A stylesheet's resource past the room the reservation leaves, yet within
    // what remains of the total, is refused for the aggregate: the overrun
    // counts what was spent, what is reserved and the resource, and the
    // refusal reports it instead of subtracting the larger remainder.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_stylesheet_resource_past_the_reserved_room_is_refused_for_the_total() {
        let resources = BTreeMap::from([("urn:payload".to_owned(), vec![0; 6])]);
        let budget = ExternalResourceBudget::with_limits(8, 10);
        budget.reserve_supplied(&resources);
        assert_eq!(budget.stylesheet_room(), 4);
        let refusal = budget.refuse_stylesheet_resource(5);
        assert!(
            matches!(
                refusal,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                    maximum: 10,
                    actual: 11,
                })
            ),
            "{refusal:?}"
        );
    }

    // A stylesheet read refused before the source is asked, the reservation
    // having taken all the room, transferred nothing: the refusal names one
    // octet past the total, but nothing is reported as read.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_refusal_before_the_source_is_asked_reads_nothing() {
        let resources = BTreeMap::from([("urn:payload".to_owned(), vec![0; 10])]);
        let budget = ExternalResourceBudget::with_limits(10, 10);
        budget.reserve_supplied(&resources);
        let refusal = budget.refuse_stylesheet_resource(0);
        assert!(
            matches!(
                refusal,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                    maximum: 10,
                    actual: 11,
                })
            ),
            "{refusal:?}"
        );
        assert_eq!(budget.used_total(), 0);
    }

    // An operation continued after an earlier part ended its reads keeps them
    // ended: a caller's stylesheet refusal closes the stylesheets' reads and
    // a limit refusal refuses every later fetch, before any is asked for.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_continued_operation_keeps_its_reads_ended() {
        let fetched = core::cell::Cell::new(0_usize);
        let fetch = |_: &str, _: usize| {
            fetched.set(fetched.get() + 1);
            Ok(vec![0; 2])
        };
        let resources = LazyExternalResources::new(["urn:a".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let ended = super::super::transforms::ReadsEnded {
            limit: Some((
                crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
                10,
                11,
            )),
            stylesheets: true,
        };
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(8, 10)
            .with_reads_ended(ended);
        assert!(
            resolver
                .external_resource_budget()
                .stylesheet_reads_refused()
        );
        assert!(resolver.dereference("urn:a").is_err());
        assert_eq!(fetched.get(), 0, "nothing is fetched after the refusal");
    }

    // Bytes a lazy set declares the caller holds up front are reserved as a
    // resource map's are: a stylesheet reads within what they leave, and
    // fetching one moves its octets from the reservation to the total.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_lazy_sets_supplied_bytes_are_reserved() {
        let supplied = BTreeMap::from([("urn:payload".to_owned(), vec![0; 6])]);
        let fetch = |uri: &str, _: usize| supplied.get(uri).cloned().ok_or(0);
        let resources = LazyExternalResources::new(
            ["urn:payload".to_owned(), "urn:callback".to_owned()],
            &fetch,
        )
        .with_supplied(&supplied);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_lazy_external_resources(&resources)
            .with_external_resource_limits(8, 10);
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 4);
        resolver
            .dereference("urn:payload")
            .expect("the payload fits");
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 4);
    }

    // Supplied bytes an earlier part of the operation read (a KeyInfo read)
    // were charged there: a later part reserving the supplied bytes leaves
    // them out, and keeps the unread ones reserved.
    #[cfg(feature = "xslt")]
    #[test]
    fn supplied_bytes_read_earlier_are_not_reserved_again() {
        let supplied = BTreeMap::from([
            ("urn:key".to_owned(), vec![0; 4]),
            ("urn:payload".to_owned(), vec![0; 3]),
        ]);
        let earlier = super::super::SuppliedReservation::reserving(&supplied);
        earlier.release("urn:key");
        let fetch = |uri: &str, _: usize| supplied.get(uri).cloned().ok_or(0);
        let resources = LazyExternalResources::new(["urn:payload".to_owned()], &fetch)
            .with_supplied(&supplied)
            .with_supplied_read_in(&earlier);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_external_resource_limits(8, 10)
            .with_lazy_external_resources(&resources);
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 7);
    }

    // A chain's usage carries every supplied resource the operation read,
    // the earlier parts' reads it took on included: a third part continuing
    // from the second's usage reserves neither resource again.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_chains_usage_carries_the_reads_it_took_on() {
        let supplied = BTreeMap::from([
            ("urn:key".to_owned(), vec![0; 6]),
            ("urn:payload".to_owned(), vec![0; 4]),
        ]);
        let first = super::super::SuppliedReservation::reserving(&supplied);
        first.release("urn:key");
        let fetch = |uri: &str, _: usize| supplied.get(uri).cloned().ok_or(0);
        let doc = Document::parse("<root/>").unwrap();
        let second_set = LazyExternalResources::new(["urn:payload".to_owned()], &fetch)
            .with_supplied(&supplied)
            .with_supplied_read_in(&first);
        let second = UriReferenceResolver::new(&doc)
            .with_external_resource_limits(16, 32)
            .with_lazy_external_resources(&second_set);
        second.dereference("urn:payload").expect("the payload fits");
        let usage = second.chain_usage();
        // The usage says both were read, the inherited one too, so a signing
        // continuation handed it leaves both out of its total.
        assert!(usage.supplied_reservation.was_read("urn:payload"));
        assert!(usage.supplied_reservation.was_read("urn:key"));
        let third_set = LazyExternalResources::new(["urn:payload".to_owned()], &fetch)
            .with_supplied(&supplied)
            .with_supplied_read_in(&usage.supplied_reservation);
        let third = UriReferenceResolver::new(&doc)
            .with_external_resource_limits(16, 32)
            .with_lazy_external_resources(&third_set);
        assert_eq!(third.external_resource_budget().stylesheet_room(), 32);
    }

    // A lazy set that declares no supplied bytes replacing a resource map
    // leaves nothing reserved: the map's reservation goes with the map, so
    // the stylesheet room is the whole total, as when the lazy set is
    // attached alone.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_replaced_maps_reservation_goes_with_it() {
        let supplied = BTreeMap::from([("urn:payload".to_owned(), vec![0; 6])]);
        let fetch = |_: &str, _: usize| Err(0);
        let lazy = LazyExternalResources::new(["urn:callback".to_owned()], &fetch);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_external_resource_limits(8, 10)
            .with_external_resources(&supplied)
            .with_lazy_external_resources(&lazy);
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 10);
    }

    // A supplied resource dereferenced again is charged again, but its
    // reservation was released the first time: another resource's
    // reservation stays set aside from a stylesheet's room.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_resource_read_twice_releases_its_reservation_once() {
        let resources = BTreeMap::from([
            ("urn:a".to_owned(), vec![0; 2]),
            ("urn:b".to_owned(), vec![0; 6]),
        ]);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_external_resources(&resources)
            .with_external_resource_limits(8, 10);
        resolver.dereference("urn:a").expect("a fits");
        resolver.dereference("urn:a").expect("a fits again");
        // Four spent on a, six set aside for b.
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 0);
    }

    // Bytes supplied up front are the operation's external input from its
    // start: a stylesheet reads within what they leave of the total, so the
    // References that digest them later still fit it, and digesting one
    // moves its octets from the reservation to the total, once.
    #[cfg(feature = "xslt")]
    #[test]
    fn supplied_resources_are_reserved_from_a_stylesheets_room() {
        let resources = BTreeMap::from([("urn:payload".to_owned(), vec![0; 6])]);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_external_resources(&resources)
            .with_external_resource_limits(8, 10);
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 4);
        resolver
            .dereference("urn:payload")
            .expect("the payload fits");
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 4);
        #[cfg(feature = "xmldsig-sign")]
        {
            let context =
                ExternalResourceContext::new(Some(&resources), 8, 10).reserving_supplied();
            let bound = context.bind(&doc, &[], SameDocumentIdSemantics::default());
            assert_eq!(bound.external_resource_budget().stylesheet_room(), 4);
        }
    }

    // An operation none of whose stylesheets can read keeps no reservation:
    // nothing is set aside and no key is copied, while its References are
    // still held to the same total.
    #[cfg(feature = "xslt")]
    #[test]
    fn an_operation_without_stylesheet_reads_reserves_nothing() {
        let resources = BTreeMap::from([("urn:payload".to_owned(), vec![0; 6])]);
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .without_supplied_reservation()
            .with_external_resources(&resources)
            .with_external_resource_limits(8, 10);
        assert_eq!(resolver.external_resource_budget().stylesheet_room(), 10);
        assert_eq!(resolver.chain_usage().supplied_reservation.bytes(), 0);
        resolver
            .dereference("urn:payload")
            .expect("the payload fits");
        assert_eq!(resolver.chain_usage().external_resource_bytes, 6);
        // Nothing is handed on, so the read leaves no history: the
        // reservation is never made and no key is copied.
        assert!(
            resolver
                .external_resource_budget()
                .reservation
                .get()
                .is_none()
        );
        #[cfg(feature = "xmldsig-sign")]
        {
            let context = ExternalResourceContext::new(Some(&resources), 8, 10);
            let bound = context.bind(&doc, &[], SameDocumentIdSemantics::default());
            assert_eq!(bound.external_resource_budget().stylesheet_room(), 10);
        }
    }

    #[test]
    fn external_fragment_diagnostic_obeys_current_capacity() {
        // The refused URI is attacker-controlled text too: the diagnostic is
        // charged to the query as the resolution was, so it fails when the
        // query cannot retain it rather than escaping as an uncharged String.
        use crate::c14n::scratch::Accounted;
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
        let doc = Document::parse("<root/>").unwrap();
        let resolver = UriReferenceResolver::new(&doc);
        let uri = format!("urn:doc#{}", "x".repeat(600));
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1024, 1 << 22)));
        assert!(matches!(
            resolver.replay_input_from_with_budget(
                &uri,
                doc.root_element(),
                &NodeSetMaterializationBudget::default(),
                &XmlBaseResolutionBudget::default(),
                &Accounted(&work),
            ),
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded)
            ))
        ));
        assert_eq!(work.used(), 0);
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 16, 1 << 22)));
        assert!(matches!(
            resolver.replay_input_from_with_budget(
                &uri,
                doc.root_element(),
                &NodeSetMaterializationBudget::default(),
                &XmlBaseResolutionBudget::default(),
                &Accounted(&work),
            ),
            Err(TransformError::AccountedExternalResourceFragment(_))
        ));
    }

    #[test]
    fn external_uri_without_caller_bytes_is_unavailable() {
        // No I/O: an external URI resolves only from caller-supplied bytes,
        // and their absence is reported as such, not as an unsupported URI.
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("http://example.com/doc.xml");
        match result {
            Err(TransformError::ExternalResourceUnavailable(uri)) => {
                assert_eq!(uri, "http://example.com/doc.xml");
            }
            other => panic!("expected ExternalResourceUnavailable, got: {other:?}"),
        }
    }

    #[test]
    fn unsupported_xpointer_expression() {
        // XPointer expressions other than xpointer(/) and xpointer(id(...))
        // should return UnsupportedUri, not fall through to ID lookup
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("#xpointer(foo())");
        assert!(result.is_err());
        match result.unwrap_err() {
            TransformError::UnsupportedUri(uri) => {
                assert_eq!(uri, "#xpointer(foo())");
            }
            other => panic!("expected UnsupportedUri, got: {other:?}"),
        }

        // Generic XPointer with XPath should also be unsupported
        let result = resolver.dereference("#xpointer(//element)");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::UnsupportedUri(_)
        ));
    }

    #[test]
    fn empty_fragment_rejected() {
        // Bare "#" (empty fragment) is not a valid same-document reference
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("#");
        assert!(result.is_err());
        match result.unwrap_err() {
            TransformError::UnsupportedUri(uri) => assert_eq!(uri, "#"),
            other => panic!("expected UnsupportedUri, got: {other:?}"),
        }
    }

    #[test]
    fn foreign_document_node_rejected() {
        // NodeSet.contains() must reject nodes from a different document
        let xml1 = "<root><child/></root>";
        let xml2 = "<other><item/></other>";
        let doc1 = Document::parse(xml1).unwrap();
        let doc2 = Document::parse(xml2).unwrap();

        let node_set = NodeSet::entire_document_without_comments(&doc1).unwrap();

        // Node from doc2 should NOT be in doc1's node set
        let foreign_node = doc2.root_element();
        assert!(
            !node_set.contains(foreign_node),
            "foreign document node should be rejected"
        );

        // Node from doc1 should be in the set
        let own_node = doc1.root_element();
        assert!(node_set.contains(own_node));
    }

    #[test]
    fn custom_id_attr_name() {
        // roxmltree stores `wsu:Id` with local name "Id" — already in DEFAULT_ID_ATTRS.
        // Test with a truly custom attribute name instead.
        let xml = r#"<root><elem myid="custom1">data</elem></root>"#;
        let doc = Document::parse(xml).unwrap();

        // Default resolver doesn't know about "myid"
        let resolver_default = UriReferenceResolver::new(&doc);
        assert!(!resolver_default.has_id("custom1"));

        // Custom resolver with "myid" added
        let resolver_custom = UriReferenceResolver::with_id_attrs(&doc, &["myid"]);
        assert!(resolver_custom.has_id("custom1"));

        let data = resolver_custom.dereference("#custom1").unwrap();
        assert!(data.into_node_set().is_ok());
    }

    #[test]
    fn absolute_external_uri_uses_normalized_resource_identity() {
        // Caller maps are keyed by the resolved RFC 3986 identity, not by an
        // unnormalized spelling embedded in an untrusted Signature document.
        let xml = r#"<root xml:base="https://base.example/ignored/">
            <reference URI="https://example.test/a/../data.bin"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([(
            "https://example.test/data.bin".to_owned(),
            b"payload".to_vec(),
        )]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn absolute_external_uri_does_not_consume_xml_base_components() {
        // A scheme-bearing reference supplies its own base and must remain
        // resolvable even when inherited XML Base components are disallowed.
        let xml = r#"<root xml:base="ignored/"><reference URI="https://example.test/a/../data.bin"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([(
            "https://example.test/data.bin".to_owned(),
            b"payload".to_vec(),
        )]);
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &NodeSetMaterializationBudget::default(),
                &XmlBaseResolutionBudget::with_limits(0, 1_024),
            )
            .expect("absolute references must bypass inherited XML Base traversal");

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn external_uri_without_xml_base_uses_normalized_resource_identity() {
        // RFC 3986 normalization defines the caller map key even when the
        // document does not provide an explicit XML Base ancestor.
        let xml = r#"<root><reference URI="https://example.test/a/../data.bin"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([(
            "https://example.test/data.bin".to_owned(),
            b"payload".to_vec(),
        )]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .expect("the normalized resource key must resolve without xml:base");

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn a_fragment_of_an_external_resource_is_refused() {
        // An external resource is octets: a reference selecting part of one
        // is refused rather than covering the whole resource, even when the
        // caller supplied bytes under the full URI (XMLDSig 1.1 section
        // 4.4.3.2 leaves external fragments optional).
        let xml = r#"<root><reference URI="https://example.test/data.xml#chapter1"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([(
            "https://example.test/data.xml#chapter1".to_owned(),
            b"<doc><chapter id='chapter1'/></doc>".to_vec(),
        )]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let error = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .expect_err("a fragment of an external resource is not selected");

        assert!(
            matches!(&error, TransformError::ExternalResourceFragment(uri)
                if uri == "https://example.test/data.xml#chapter1"),
            "{error:?}"
        );
    }

    #[test]
    fn pathless_relative_xml_base_preserves_relative_resource_identity() {
        // Query-only xml:base values do not turn a relative URI into an
        // absolute-path reference when resolving caller-owned resources.
        let xml = r#"<root xml:base="?old">
            <reference URI="data.bin"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([("data.bin".to_owned(), b"payload".to_vec())]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn relative_xml_base_normalizes_absolute_external_path() {
        // An absolute-path reference replaces a relative base path, but RFC
        // 3986 dot-segment removal still defines the caller resource identity.
        let xml = r#"<root xml:base="a/b">
            <reference URI="/x/../data.bin"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([("/data.bin".to_owned(), b"payload".to_vec())]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn network_path_xml_base_preserves_external_resource_authority() {
        // A schemeless authority remains part of the resolved caller-owned
        // resource identity when an absolute-path URI replaces the base path.
        let xml = r#"<root xml:base="//cdn.example/a/b/">
            <reference URI="/x/../data.bin"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources =
            BTreeMap::from([("//cdn.example/data.bin".to_owned(), b"payload".to_vec())]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn unicode_external_uri_resolves_without_panicking() {
        // Untrusted XML may start a relative URI with a multibyte scalar; the
        // resolver must produce its UTF-8 resource identity without panicking.
        let xml = r#"<root xml:base="https://example.test/base/">
            <reference URI="é?x"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([(
            "https://example.test/base/é?x".to_owned(),
            b"payload".to_vec(),
        )]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn absolute_rootless_external_uri_discards_leading_parent_segment() {
        let xml = r#"<root xml:base="https://example.test/base/">
            <reference URI="urn:../payload"/>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let reference = doc
            .descendants()
            .find(|node| node.has_tag_name("reference"))
            .unwrap();
        let resources = BTreeMap::from([("urn:payload".to_owned(), b"payload".to_vec())]);
        let budget = NodeSetMaterializationBudget::default();
        let xml_base_budget = XmlBaseResolutionBudget::default();
        let resolver = UriReferenceResolver::new(&doc).with_external_resources(&resources);

        let data = resolver
            .dereference_from_with_budget(
                reference.attribute("URI").unwrap(),
                reference,
                &budget,
                &xml_base_budget,
            )
            .unwrap();

        assert_eq!(data.into_binary().unwrap(), b"payload");
    }

    #[test]
    fn namespaced_id_attr_found_by_local_name() {
        // roxmltree strips prefix: `wsu:Id` → local name "Id", which is in DEFAULT_ID_ATTRS
        let xml =
            r#"<root><elem wsu:Id="ts1" xmlns:wsu="http://example.com/wsu">data</elem></root>"#;
        let doc = Document::parse(xml).unwrap();

        let resolver = UriReferenceResolver::new(&doc);
        assert!(resolver.has_id("ts1"));
    }

    #[test]
    fn id_count_reports_unique_ids() {
        let xml = r#"<root ID="r1"><a ID="a1"/><b Id="b1"/><c id="c1"/></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        // 4 elements with ID-like attributes
        assert_eq!(resolver.id_count(), 4);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        // Duplicate IDs are removed from the index to prevent signature-wrapping
        // attacks — lookups for ambiguous IDs fail instead of picking arbitrarily.
        let xml = r#"<root><a ID="dup">first</a><b ID="dup">second</b></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        // "dup" appears twice → removed from index
        assert!(!resolver.has_id("dup"));
        let result = resolver.dereference("#dup");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::ElementNotFound(_)
        ));
    }

    #[test]
    fn triple_duplicate_ids_stay_rejected() {
        // Verify that 3+ occurrences don't re-insert (the HashSet tracks
        // permanently removed IDs so Entry::Vacant after remove doesn't re-add)
        let xml = r#"<root><a ID="dup">1</a><b ID="dup">2</b><c ID="dup">3</c></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        assert!(!resolver.has_id("dup"));
        assert!(resolver.dereference("#dup").is_err());
    }

    #[test]
    fn node_set_exclude_subtree() {
        let xml = r"<root><keep>yes</keep><remove><deep>no</deep></remove></root>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("").unwrap();
        let mut node_set = data.into_node_set().unwrap();

        // Find and exclude the <remove> subtree
        let remove_elem = doc
            .descendants()
            .find(|n| n.is_element() && n.has_tag_name("remove"))
            .unwrap();
        node_set.exclude_subtree(remove_elem);

        // <keep> should still be in the set
        let keep_elem = doc
            .descendants()
            .find(|n| n.is_element() && n.has_tag_name("keep"))
            .unwrap();
        assert!(node_set.contains(keep_elem));

        // <remove> and its children should be excluded
        assert!(!node_set.contains(remove_elem));
        let deep_elem = doc
            .descendants()
            .find(|n| n.is_element() && n.has_tag_name("deep"))
            .unwrap();
        assert!(!node_set.contains(deep_elem));
    }

    #[test]
    fn bare_name_subtree_excludes_comments() {
        // XMLDSig's bare-name same-document shortcut removes comment nodes.
        let xml = r#"<root><item ID="x"><!-- comment --><child/></item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("#x").unwrap();
        let node_set = data.into_node_set().unwrap();

        for node in doc.descendants() {
            if node.is_comment() {
                assert!(
                    !node_set.contains(node),
                    "comment must be excluded from #id"
                );
            }
        }
    }

    #[test]
    fn xpointer_root_returns_whole_document_with_comments() {
        let xml = "<root><!-- comment --><child/></root>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("#xpointer(/)").unwrap();
        let node_set = data.into_node_set().unwrap();

        // Unlike empty URI, xpointer(/) includes comments
        for node in doc.descendants() {
            if node.is_comment() {
                assert!(
                    node_set.contains(node),
                    "comment should be included for #xpointer(/)"
                );
            }
        }
        assert!(node_set.contains(doc.root_element()));
    }

    #[test]
    fn xpointer_id_single_quotes() {
        // XPointer ID dereference retains comments, unlike bare-name fragments.
        let xml = r#"<root><item ID="abc"><!-- retained -->content</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference("#xpointer(id('abc'))").unwrap();
        let node_set = data.into_node_set().unwrap();

        let elem = doc
            .descendants()
            .find(|n| n.attribute("ID") == Some("abc"))
            .unwrap();
        assert!(node_set.contains(elem));
        assert!(
            elem.children()
                .any(|node| node.is_comment() && node_set.contains(node))
        );
    }

    #[test]
    fn xpointer_id_double_quotes() {
        let xml = r#"<root><item ID="xyz">content</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let data = resolver.dereference(r#"#xpointer(id("xyz"))"#).unwrap();
        let node_set = data.into_node_set().unwrap();

        let elem = doc
            .descendants()
            .find(|n| n.attribute("ID") == Some("xyz"))
            .unwrap();
        assert!(node_set.contains(elem));
    }

    #[test]
    fn xpointer_id_not_found() {
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("#xpointer(id('missing'))");
        assert!(result.is_err());
        match result.unwrap_err() {
            TransformError::ElementNotFound(id) => assert_eq!(id, "missing"),
            other => panic!("expected ElementNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn xpointer_id_empty_value_rejected() {
        // xpointer(id('')) parses to empty string — reject as UnsupportedUri
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        let result = resolver.dereference("#xpointer(id(''))");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::UnsupportedUri(_)
        ));
    }

    #[test]
    fn bare_fragment_rejects_non_ncname_without_visa3d_compatibility() {
        // XMLDSig bare-name fragments use an XML Name. Numeric identifiers are
        // accepted by libxmlsec1 only through its explicit Visa3D compatibility
        // mode and must not leak into the standards-default resolver.
        let xml = r#"<root><item ID="12345">content</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        assert!(matches!(
            resolver.dereference("#12345"),
            Err(TransformError::UnsupportedUri(uri)) if uri == "#12345"
        ));
    }

    #[test]
    fn visa3d_compatibility_resolves_non_ncname_id_directly() {
        // The compatibility mode is deliberately narrow: it changes only the
        // bare-fragment lookup grammar and retains duplicate-safe ID indexing.
        let xml = r#"<root><item ID="12345">content</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_same_document_id_semantics(SameDocumentIdSemantics::XmlSecVisa3d);

        assert!(resolver.dereference("#12345").is_ok());
    }

    #[test]
    fn xmlsec_barename_compatibility_matches_donor_literal_and_comment_semantics() {
        // The donor internally wraps a barename in XPointer to accept numeric
        // IDs, but still selects TreeWithoutComments; an apostrophe cannot be
        // represented in the wrapper's single-quoted expression.
        let xml = r#"<root><item ID="12345"><!-- excluded -->numeric</item><item ID="visa'3d">quoted</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc)
            .with_same_document_id_semantics(SameDocumentIdSemantics::XmlSecBarename);

        let nodes = resolver
            .dereference("#12345")
            .unwrap()
            .into_node_set()
            .unwrap();
        assert!(
            doc.descendants()
                .filter(crate::xml::dom::Node::is_comment)
                .all(|node| !nodes.contains(node))
        );
        assert!(matches!(
            resolver.dereference("#visa'3d"),
            Err(TransformError::UnsupportedUri(uri)) if uri == "#visa'3d"
        ));
    }

    #[test]
    fn explicit_xpointer_decoding_is_independent_of_barename_mode() {
        // Compatibility modes change bare IDs, not explicit XPointer escaping.
        let document = Document::parse("<root><item ID='café'/></root>").unwrap();
        for semantics in [
            SameDocumentIdSemantics::Specification,
            SameDocumentIdSemantics::XmlSecBarename,
            SameDocumentIdSemantics::XmlSecVisa3d,
        ] {
            let resolver =
                UriReferenceResolver::new(&document).with_same_document_id_semantics(semantics);
            for uri in [
                "#xpointer(id('caf%C3%A9'))",
                "#%78pointer%28id('caf%C3%A9')%29",
            ] {
                assert!(resolver.dereference(uri).is_ok(), "{semantics:?}: {uri}");
            }
        }
    }

    #[test]
    fn parse_xpointer_id_variants() {
        // Valid forms
        assert_eq!(
            super::parse_xpointer_id_fragment("xpointer(id('foo'))"),
            Some("foo")
        );
        assert_eq!(
            super::parse_xpointer_id_fragment(r#"xpointer(id("bar"))"#),
            Some("bar")
        );

        // Invalid forms
        assert_eq!(super::parse_xpointer_id_fragment("xpointer(/)"), None);
        assert_eq!(super::parse_xpointer_id_fragment("xpointer(id(foo))"), None); // no quotes
        assert_eq!(super::parse_xpointer_id_fragment("not-xpointer"), None);
        assert_eq!(super::parse_xpointer_id_fragment(""), None);

        // Malformed: single quote char — must not panic (was slicing bug)
        assert_eq!(super::parse_xpointer_id_fragment("xpointer(id('))"), None);
        assert_eq!(
            super::parse_xpointer_id_fragment(r#"xpointer(id("))"#),
            None
        );
    }

    #[test]
    fn same_document_reference_nodes_reject_non_id_fragments() {
        let document = Document::parse(r#"<root><item ID="target"/></root>"#).unwrap();
        let resolver = UriReferenceResolver::new(&document);
        for uri in [
            "#target",
            "#xpointer(id('target'))",
            r#"#xpointer(id("target"))"#,
        ] {
            assert!(
                resolver
                    .node_id_for_same_document_reference(uri)
                    .unwrap()
                    .is_some()
            );
        }
        for uri in [
            "",
            "target",
            "#",
            "#xpointer(/)",
            "#xpointer(id(''))",
            "#xpointer(id(target))",
        ] {
            assert!(
                resolver.node_id_for_same_document_reference(uri).is_err(),
                "{uri}"
            );
        }
    }

    #[test]
    fn same_element_multiple_id_attrs_not_duplicate() {
        // An element with both ID="x" and Id="x" should NOT be treated as
        // duplicate — it's the same element exposing the same value via
        // different scanned attribute names.
        let xml = r#"<root><item ID="x" Id="x">data</item></root>"#;
        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        assert!(resolver.has_id("x"));
        assert!(resolver.dereference("#x").is_ok());
    }

    #[test]
    fn saml_style_document() {
        // Realistic SAML-like structure
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_resp1">
            <saml:Assertion ID="_assert1">
                <saml:Subject>user@example.com</saml:Subject>
            </saml:Assertion>
            <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sig1">
                <ds:SignedInfo/>
            </ds:Signature>
        </samlp:Response>"#;

        let doc = Document::parse(xml).unwrap();
        let resolver = UriReferenceResolver::new(&doc);

        // Should find all three IDs
        assert!(resolver.has_id("_resp1"));
        assert!(resolver.has_id("_assert1"));
        assert!(resolver.has_id("sig1"));
        assert_eq!(resolver.id_count(), 3);

        // Dereference the assertion
        let data = resolver.dereference("#_assert1").unwrap();
        let node_set = data.into_node_set().unwrap();

        // Assertion element should be in the set
        let assertion = doc
            .descendants()
            .find(|n| n.attribute("ID") == Some("_assert1"))
            .unwrap();
        assert!(node_set.contains(assertion));

        // Subject (child of assertion) should be in the set
        let subject = assertion
            .children()
            .find(|n| n.is_element() && n.has_tag_name("Subject"))
            .unwrap();
        assert!(node_set.contains(subject));

        // Response (parent) should NOT be in the set
        assert!(!node_set.contains(doc.root_element()));
    }
}
