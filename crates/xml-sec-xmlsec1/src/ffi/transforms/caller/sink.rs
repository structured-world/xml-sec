//! The sink a caller klass's object pushes into: octets within the
//! operation's allowance, or the node set it gives, read at the push.

use std::collections::BTreeMap;
use std::ffi::c_int;

use xml_sec::document::external::ExternalNode;
use xml_sec::xmldsig::caller::{CallerAllowance, CallerLimit, CallerNodeSet};

use super::super::super::nodeset::{XmlSecNodeSet, xmlSecNodeSetContains};
use super::super::super::tree::{XmlDoc, XmlNode, nodes};
use super::super::ctx::XmlSecTransformCtx;
use super::super::{
    WithContext, XmlSecTransform, XmlSecTransformKlass, context, xmlSecTransformCreate,
    xmlSecTransformDefaultGetDataType,
};

/// What a sink received.
pub(super) struct SinkState {
    /// The most the sink takes; the membership tests of every push spend
    /// one count.
    allowance: CallerAllowance,
    /// The document of the operation, the only one whose nodes the core
    /// names.
    document: *mut XmlDoc,
    pub(super) bytes: Vec<u8>,
    /// The part of the allowance the object needed more of.
    pub(super) exceeded: Option<CallerLimit>,
    /// Whether the object pushed a node set of another document.
    pub(super) foreign: bool,
    /// The node set the object pushed last, as it was at the push: a later
    /// push replaces an earlier one, as it replaces a klass's input.
    pub(super) nodes: Option<Membership>,
}

impl SinkState {
    pub(super) fn new(allowance: CallerAllowance, document: *mut XmlDoc) -> Self {
        Self {
            allowance,
            document,
            bytes: Vec::new(),
            exceeded: None,
            foreign: false,
            nodes: None,
        }
    }

    /// The membership tests the sink's reads left of its allowance.
    pub(super) fn node_tests_left(&self) -> usize {
        self.allowance.node_tests
    }
}

static SINK: XmlSecTransformKlass = XmlSecTransformKlass {
    klass_size: size_of::<XmlSecTransformKlass>(),
    obj_size: size_of::<WithContext<*mut SinkState>>(),
    name: c"caller-sink".as_ptr().cast(),
    href: std::ptr::null(),
    usage: 0,
    initialize: None,
    finalize: None,
    read_node: None,
    write_node: None,
    set_key_req: None,
    set_key: None,
    verify: None,
    get_data_type: Some(xmlSecTransformDefaultGetDataType),
    push_bin: Some(sink_push_bin),
    pop_bin: None,
    push_xml: Some(sink_push_xml),
    pop_xml: None,
    execute: None,
    reserved0: std::ptr::null_mut(),
    reserved1: std::ptr::null_mut(),
};

/// A sink object filling `state`, which outlives it; null when not created.
///
/// # Safety
/// `state` outlives the object, which is destroyed before it.
pub(super) unsafe fn create(state: &mut SinkState) -> *mut XmlSecTransform {
    // SAFETY: the sink's own klass; its tail holds the state pointer.
    unsafe {
        let sink = xmlSecTransformCreate(&raw const SINK);
        if let Some(slot) = context::<*mut SinkState>(sink, &raw const SINK) {
            *slot = std::ptr::from_mut(state);
        }
        sink
    }
}

/// The state of the sink `transform`.
///
/// # Safety
/// `transform` is a sink from [`create`] whose state is live.
unsafe fn state_of<'a>(transform: *mut XmlSecTransform) -> Option<&'a mut SinkState> {
    // SAFETY: by the caller's contract.
    unsafe {
        context::<*mut SinkState>(transform, &raw const SINK).and_then(|state| state.as_mut())
    }
}

unsafe extern "C" fn sink_push_bin(
    transform: *mut XmlSecTransform,
    data: *const u8,
    size: usize,
    _final: c_int,
    _ctx: *mut XmlSecTransformCtx,
) -> c_int {
    // SAFETY: the library pushes into its own sink, whose state is live.
    let Some(state) = (unsafe { state_of(transform) }) else {
        return -1;
    };
    if size == 0 {
        return 0;
    }
    // The operation's allowance bounds what the sink holds: an object that
    // gives more is refused at the chunk that crosses it.
    if data.is_null() {
        return -1;
    }
    if state
        .allowance
        .octets
        .checked_sub(state.bytes.len())
        .is_none_or(|room| size > room)
    {
        state.exceeded = Some(CallerLimit::Octets);
        return -1;
    }
    // SAFETY: the object pushes `size` readable bytes.
    state
        .bytes
        .extend_from_slice(unsafe { std::slice::from_raw_parts(data, size) });
    0
}

unsafe extern "C" fn sink_push_xml(
    transform: *mut XmlSecTransform,
    set: *mut XmlSecNodeSet,
    _ctx: *mut XmlSecTransformCtx,
) -> c_int {
    // SAFETY: the library pushes into its own sink, whose state is live.
    let Some(state) = (unsafe { state_of(transform) }) else {
        return -1;
    };
    // Nodes of another document have no name in the operation's document.
    // SAFETY: a set the object pushed, live for the push.
    if !set.is_null() && unsafe { (*set).doc } != state.document {
        state.foreign = true;
        return -1;
    }
    // The object may release the set once the push returns, so its members
    // are read now, within the operation's allowance for tests and nodes. A
    // null set holds every node, as libxmlsec1 reads it.
    let (tests, held) = (&mut state.allowance.node_tests, state.allowance.nodes);
    // SAFETY: a set the object pushed, live for the push, or null for the
    // operation's live document.
    match unsafe { Membership::of(set, state.document, tests, held) } {
        Ok(nodes) => {
            state.nodes = Some(nodes);
            0
        }
        Err(limit) => {
            state.exceeded = Some(limit);
            -1
        }
    }
}

/// A node set as libxmlsec1's membership test answered it for every node,
/// attribute and namespace node of its document.
#[derive(Default)]
pub(super) struct Membership {
    all: bool,
    nodes: std::collections::BTreeSet<u64>,
    /// Each element's held attributes, sorted by namespace and local name,
    /// so a query costs a binary search whatever the element's width.
    attributes: BTreeMap<u64, Vec<(Option<String>, String)>>,
    /// Each element's namespace nodes, sorted by prefix, and whether the set
    /// holds them.
    namespaces: BTreeMap<u64, Vec<(Option<String>, bool)>>,
}

/// The tree node `node` is, as the core names it.
fn external_of(node: *mut XmlNode) -> Option<u64> {
    nodes::tree_node(node).map(|(_, node)| ExternalNode::from(node).0)
}

/// A namespace prefix, the default namespace as `None`.
fn prefix_key(prefix: Option<&str>) -> Option<&str> {
    prefix.filter(|prefix| !prefix.is_empty())
}

/// Visits every tree node of `document` in document order, with the name
/// the core gives it, keeping no queue.
///
/// # Safety
/// `document` is a live readable document node.
unsafe fn walk(
    document: *mut XmlNode,
    mut visit: impl FnMut(*mut XmlNode, u64) -> Result<(), CallerLimit>,
) -> Result<(), CallerLimit> {
    let mut node = document;
    loop {
        if let Some(owner) = external_of(node) {
            visit(node, owner)?;
        }
        // The next node in document order: the first child, else the next
        // sibling of the nearest node that has one.
        let child = nodes::first_child(node);
        if !child.is_null() {
            node = child;
            continue;
        }
        loop {
            if node == document {
                return Ok(());
            }
            let next = nodes::next(node);
            if !next.is_null() {
                node = next;
                break;
            }
            node = nodes::parent(node);
        }
    }
}

impl Membership {
    /// What `set` holds of its document, each membership test spent from
    /// `tests`. It fails with the part of the allowance it ran out of once
    /// reading it takes more tests than remain, or it holds more than `nodes`
    /// members, each refused before it is tested or stored; the walk keeps
    /// no queue, so it stops there whatever the document's width. A null set
    /// holds every node of `document`, each counted against `nodes` with no
    /// test, as libxmlsec1 tests none.
    ///
    /// # Safety
    /// `set` is null or a live node set of a readable tree; `document` is the
    /// live document a null set stands for.
    unsafe fn of(
        set: *mut XmlSecNodeSet,
        document: *mut XmlDoc,
        tests: &mut usize,
        nodes: usize,
    ) -> Result<Self, CallerLimit> {
        let mut held = nodes;
        if set.is_null() {
            // Each node, attribute and namespace node is counted as held and
            // none is recorded: `all` answers for every one, so no snapshot
            // is built only to be dropped.
            let mut count = || {
                held.checked_sub(1)
                    .map(|left| held = left)
                    .ok_or(CallerLimit::Nodes)
            };
            // SAFETY: the live document, by the caller's contract.
            unsafe {
                walk(document.cast(), |node, _| {
                    count()?;
                    if nodes::is_element(node) {
                        for _ in nodes::attributes(node) {
                            count()?;
                        }
                        for _ in nodes::namespace_nodes(node) {
                            count()?;
                        }
                    }
                    Ok(())
                })
            }?;
            return Ok(Self {
                all: true,
                ..Self::default()
            });
        }
        // libxmlsec1's visibility test: a failing check (-1) counts as
        // visible, as the C truth test does; every test and every member
        // held spends the allowance first.
        let mut contains = |node: *mut XmlNode, parent: *mut XmlNode| {
            *tests = tests.checked_sub(1).ok_or(CallerLimit::NodeTests)?;
            // SAFETY: a live set and nodes of its document.
            let contained = unsafe { xmlSecNodeSetContains(set, node, parent) } != 0;
            if contained {
                held = held.checked_sub(1).ok_or(CallerLimit::Nodes)?;
            }
            Ok(contained)
        };
        let mut membership = Self::default();
        // SAFETY: a live node set names its readable document.
        unsafe {
            walk((*set).doc.cast(), |node, owner| {
                membership.read(node, owner, &mut contains)
            })
        }?;
        Ok(membership)
    }

    /// Records what `contains` answers for `node`, named `owner`, and for
    /// an element its attributes and namespace nodes.
    fn read(
        &mut self,
        node: *mut XmlNode,
        owner: u64,
        contains: &mut impl FnMut(*mut XmlNode, *mut XmlNode) -> Result<bool, CallerLimit>,
    ) -> Result<(), CallerLimit> {
        if contains(node, nodes::parent(node))? {
            self.nodes.insert(owner);
        }
        if !nodes::is_element(node) {
            return Ok(());
        }
        for attribute in nodes::attributes(node) {
            if contains(attribute.cast(), node)?
                && let Some(name) = nodes::name(attribute)
            {
                self.attributes
                    .entry(owner)
                    .or_default()
                    .push((nodes::namespace(attribute), name));
            }
        }
        for namespace in nodes::namespace_nodes(node) {
            let prefix = nodes::binding(namespace).and_then(|(prefix, _)| prefix);
            let prefix = prefix_key(prefix.as_deref()).map(str::to_owned);
            let held = contains(namespace, node)?;
            self.namespaces
                .entry(owner)
                .or_default()
                .push((prefix, held));
        }
        // An element's attribute names and in-scope prefixes are unique, so
        // the sorted lists answer each name by a binary search.
        if let Some(held) = self.attributes.get_mut(&owner) {
            held.sort_unstable();
        }
        if let Some(bindings) = self.namespaces.get_mut(&owner) {
            bindings.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        }
        Ok(())
    }
}

impl CallerNodeSet for Membership {
    fn contains_node(&self, node: ExternalNode) -> bool {
        self.all || self.nodes.contains(&node.0)
    }

    fn contains_attribute(
        &self,
        owner: ExternalNode,
        namespace: Option<&str>,
        local_name: &str,
    ) -> bool {
        self.all
            || self.attributes.get(&owner.0).is_some_and(|held| {
                held.binary_search_by(|(held_namespace, held_name)| {
                    (held_namespace.as_deref(), held_name.as_str()).cmp(&(namespace, local_name))
                })
                .is_ok()
            })
    }

    fn contains_namespace(&self, owner: ExternalNode, prefix: Option<&str>, _uri: &str) -> bool {
        if self.all {
            return true;
        }
        let prefix = prefix_key(prefix);
        // An undeclared default namespace has no namespace node in the tree,
        // and goes with its element.
        match self.namespaces.get(&owner.0).and_then(|bindings| {
            bindings
                .binary_search_by(|(bound, _)| bound.as_deref().cmp(&prefix))
                .ok()
                .map(|index| bindings[index].1)
        }) {
            Some(held) => held,
            None => self.nodes.contains(&owner.0),
        }
    }
}

#[cfg(test)]
mod tests;
