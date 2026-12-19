use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::rc::Rc;
use std::sync::{Arc, OnceLock};

#[cfg(feature = "embedded")]
use crate::{
    sxd_document as sxd_document_no_unsafe, sxd_xpath as sxd_xpath_no_unsafe,
    xml_input_shared as xml_sec_xml_input,
};
use sxd_document_no_unsafe::dom::{Document as SxdDocument, Element as SxdElement};
use sxd_document_no_unsafe::{Package, QName, StorageRequirements};
#[cfg(test)]
use sxd_xpath_no_unsafe::Context;
use sxd_xpath_no_unsafe::{Factory, Value as SxdValue, XPath, function, nodeset};

use super::budget::{
    Meter, ParseBudget, XINCLUDE_RECURSION_DEPTH_CEILING, reconcile_replacement_growth,
    reserve_retained_hash_map_slot, reserve_retained_hash_set_slot, reserve_retained_vec_slot,
    reserve_temporary_vec_slot, retained_hash_storage,
};
use super::compiler::{
    DecimalFormat, Expression, KeyDeclaration, ModuleDocument, NameTest, NamespaceBindings,
    Pattern, StylesheetDocumentId, normalize_xpath_for_sxd, normalized_xpath_len,
};
use super::expression::innermost_namespaced_call;
use super::lexical::{
    ValidatedXPointerFragment, is_ncname, is_ncname_char, is_xml_whitespace, trim_xml_whitespace,
};
use super::model::{Namespace, parser_workspace_bytes};
use super::resolver::decode_resource;
use super::runtime::{apply_source_whitespace_rules, expanded_name_owned_bytes};
use super::{
    Attribute, BudgetKind, Clock, Document, Error, ErrorKind, ExpandedName, Node, NodeId, NodeKind,
    NodeReference, ResolvePurpose, ResolveRequest, ResolvedResource, Resolver, ResourceIdentity,
    Result, Value,
};

pub(crate) type SourceNode = NodeReference;

fn projected_node_storage(count: usize, meter: &Meter) -> Result<Vec<SourceNode>> {
    let requested = count.saturating_mul(std::mem::size_of::<SourceNode>());
    meter.check_additional(BudgetKind::OwnedBytes, requested)?;
    let mut nodes = Vec::new();
    nodes.try_reserve_exact(count).map_err(|error| {
        Error::Dynamic(format!("failed to reserve XPath node projection: {error}"))
    })?;
    meter.check_additional(
        BudgetKind::OwnedBytes,
        nodes
            .capacity()
            .saturating_mul(std::mem::size_of::<SourceNode>()),
    )?;
    Ok(nodes)
}

pub(crate) trait VariableBindings {
    fn get(&self, name: &ExpandedName) -> Option<&Value>;

    fn result_tree_fragment(&self, identity: u64) -> Option<Arc<Document>>;
}

fn result_tree_fragment_handle(document: &Arc<Document>) -> u64 {
    Arc::as_ptr(document) as usize as u64
}

impl VariableBindings for HashMap<ExpandedName, Value> {
    fn get(&self, name: &ExpandedName) -> Option<&Value> {
        HashMap::get(self, name)
    }

    fn result_tree_fragment(&self, identity: u64) -> Option<Arc<Document>> {
        self.values().find_map(|value| match value {
            Value::ResultTreeFragment(document)
                if result_tree_fragment_handle(document) == identity =>
            {
                Some(Arc::clone(document))
            }
            _ => None,
        })
    }
}

struct VariableOverlay<'a> {
    base: &'a dyn VariableBindings,
    additions: HashMap<ExpandedName, Value>,
}

impl<'a> VariableOverlay<'a> {
    fn new(base: &'a dyn VariableBindings) -> Self {
        Self {
            base,
            additions: HashMap::new(),
        }
    }

    fn insert(&mut self, name: ExpandedName, value: Value) {
        self.additions.insert(name, value);
    }

    /// Moves the values `kept` names out into `cache`, at their call index,
    /// each with its own storage charged to `meter` while the cache holds it:
    /// the evaluation released what it reserved for them, and the cache may
    /// outlive it across a stylesheet function call. A value the meter has no
    /// room for is not kept; a later attempt prepares it again.
    fn keep(
        &mut self,
        kept: Vec<KeptCall>,
        cache: &mut [Option<KeptExtensionValue>],
        meter: &mut Meter,
    ) {
        for KeptCall {
            index,
            name,
            custom_calls,
        } in kept
        {
            if let (Some(value), Some(slot)) = (self.additions.remove(&name), cache.get_mut(index))
            {
                let payload_bytes = super::runtime::value_owned_bytes(&value);
                if meter.charge(BudgetKind::OwnedBytes, payload_bytes).is_ok() {
                    *slot = Some(KeptExtensionValue {
                        value,
                        custom_calls,
                        payload_bytes,
                    });
                }
            }
        }
    }
}

/// The value kept for call `index`, taken out of `cache` for an attempt to
/// reuse: its storage stays charged, now as the attempt's own reservation
/// in `reserved_owned_bytes`, which the attempt releases when it ends. A
/// value whose stylesheet function calls cannot be passed over is dropped
/// with its charge, and the call is prepared again.
fn reuse_kept(
    cache: &mut [Option<KeptExtensionValue>],
    index: usize,
    custom_calls: Option<&CustomCallSession>,
    (meter, reserved_owned_bytes): (&mut Meter, &mut usize),
) -> Result<Option<KeptExtensionValue>> {
    let Some(reused) = cache.get_mut(index).and_then(Option::take) else {
        return Ok(None);
    };
    *reserved_owned_bytes += reused.payload_bytes;
    if passes_over(custom_calls, &reused, meter)? {
        return Ok(Some(reused));
    }
    meter.release_owned_bytes(reused.payload_bytes);
    *reserved_owned_bytes -= reused.payload_bytes;
    Ok(None)
}

/// An extension call's value whose preparation completed, kept across the
/// attempts one evaluation makes after `document()` reads: its imported nodes
/// keep their identity, and nothing is created or charged again for it.
struct KeptExtensionValue {
    value: Value,
    /// The stylesheet function calls its preparation replayed, as a range of
    /// the session's kept replays.
    custom_calls: Range<usize>,
    /// The value's own storage, charged while the cache holds it.
    payload_bytes: usize,
}

/// A prepared value an attempt may keep, under the variable it is bound to.
struct KeptCall {
    index: usize,
    name: ExpandedName,
    custom_calls: Range<usize>,
}

impl KeptCall {
    /// Adds the call to the attempt's `kept` list. The list and the name the
    /// call copies are held until the attempt ends, so their storage is
    /// charged to the attempt's reservation, which it releases however it
    /// ends.
    fn record(
        self,
        kept: &mut Vec<Self>,
        (meter, reserved_owned_bytes): (&mut Meter, &mut usize),
    ) -> Result<()> {
        reserve_temporary_vec_slot(kept, meter, reserved_owned_bytes)?;
        let name_bytes = expanded_name_owned_bytes(&self.name);
        meter.charge(BudgetKind::OwnedBytes, name_bytes)?;
        *reserved_owned_bytes += name_bytes;
        kept.push(self);
        Ok(())
    }
}

impl VariableBindings for VariableOverlay<'_> {
    fn get(&self, name: &ExpandedName) -> Option<&Value> {
        self.additions.get(name).or_else(|| self.base.get(name))
    }

    fn result_tree_fragment(&self, identity: u64) -> Option<Arc<Document>> {
        self.additions
            .values()
            .find_map(|value| match value {
                Value::ResultTreeFragment(document)
                    if result_tree_fragment_handle(document) == identity =>
                {
                    Some(Arc::clone(document))
                }
                _ => None,
            })
            .or_else(|| self.base.result_tree_fragment(identity))
    }
}

enum PreparedExtensionCalls<'a> {
    Borrowed {
        expression: &'a Expression,
        variables: &'a dyn VariableBindings,
    },
    Rewritten {
        expression: Expression,
        variables: VariableOverlay<'a>,
        reserved_owned_bytes: usize,
        /// The values a later attempt of the evaluation reuses.
        kept: Vec<KeptCall>,
    },
}

impl<'a> PreparedExtensionCalls<'a> {
    /// Ends the attempt: the storage it reserved for itself is released, then
    /// the values it keeps move into `cache`, charged to `meter`.
    fn finish(self, cache: &mut [Option<KeptExtensionValue>], meter: &mut Meter) {
        if let Self::Rewritten {
            mut variables,
            reserved_owned_bytes,
            kept,
            ..
        } = self
        {
            meter.release_owned_bytes(reserved_owned_bytes);
            variables.keep(kept, cache, meter);
        }
    }

    fn parts(&'a self) -> (&'a Expression, &'a dyn VariableBindings) {
        match self {
            Self::Borrowed {
                expression,
                variables,
            } => (expression, *variables),
            Self::Rewritten {
                expression,
                variables,
                ..
            } => (expression, variables),
        }
    }
}
const CONTEXT_NS: &str = "urn:structured-world:xml-sec:xslt:context";
const DOCUMENTS_ELEMENT: &str = "__xml_sec_documents";
const DOCUMENT_ELEMENT: &str = "__xml_sec_document";
const EXTENSION_CONTEXT_NS: &str = "urn:structured-world:xml-sec:xslt:extensions";
/// Local name of the call a deferred extension call is rewritten to, in the
/// generated extension namespace.
const DEFERRED_EXTENSION_CALL: &str = "deferred";
pub(crate) const EXSLT_COMMON_NS: &str = "http://exslt.org/common";
const EXSLT_STRINGS_NS: &str = "http://exslt.org/strings";
const EXSLT_MATH_NS: &str = "http://exslt.org/math";
const EXSLT_SETS_NS: &str = "http://exslt.org/sets";
const EXSLT_DYNAMIC_NS: &str = "http://exslt.org/dynamic";
const EXSLT_CRYPTO_NS: &str = "http://exslt.org/crypto";
const LIBXSLT_TEST_NS: &str = "http://xmlsoft.org/XSLT/";
const LIBXSLT_TEST_PLUGIN_NS: &str = "http://xmlsoft.org/xslt/testplugin";
const SAXON_NS: &str = "http://icl.com/saxon";
const LIBXSLT_NS: &str = "http://xmlsoft.org/XSLT/namespace";
const XT_NS: &str = "http://www.jclark.com/xt";
const XALAN_REDIRECT_NS: &str = "org.apache.xalan.xslt.extensions.Redirect";

fn is_prepared_extension_call(namespace: &str, local: &str) -> bool {
    matches!(
        (namespace, local),
        (EXSLT_COMMON_NS | LIBXSLT_NS | SAXON_NS | XT_NS, "node-set")
            | (EXSLT_COMMON_NS, "object-type")
            | (EXSLT_STRINGS_NS, "split" | "tokenize" | "replace")
            | (EXSLT_DYNAMIC_NS, "evaluate" | "map")
            | (SAXON_NS, "expression" | "eval" | "evaluate" | "line-number")
    )
}

pub(crate) struct EvaluatorSourceOptions {
    pub(crate) process_xinclude: bool,
    pub(crate) whitespace: Arc<[(NameTest, bool, usize, usize)]>,
    pub(crate) clock: Option<Arc<dyn Clock>>,
}

struct OperationClock {
    source: Arc<dyn Clock>,
    value: OnceLock<time::OffsetDateTime>,
}

impl OperationClock {
    fn new(source: Arc<dyn Clock>) -> Self {
        Self {
            source,
            value: OnceLock::new(),
        }
    }
}

impl Clock for OperationClock {
    fn now_local(&self) -> Result<time::OffsetDateTime> {
        if let Some(value) = self.value.get().copied() {
            return Ok(value);
        }
        let current = self.source.now_local()?;
        Ok(*self.value.get_or_init(|| current))
    }
}

pub(crate) struct PreparedEvaluatorSource {
    pub(crate) document: Document,
    pub(crate) remap: Option<HashMap<NodeId, NodeId>>,
    pub(crate) remap_owned_bytes: usize,
    resource_identities: HashMap<ResourceIdentity, ResolvedResource>,
}

pub(crate) fn prepare_evaluator_source(
    source: &Document,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    options: &EvaluatorSourceOptions,
) -> Result<PreparedEvaluatorSource> {
    let mut resource_identities = HashMap::new();
    let (document, include_remap) = if options.process_xinclude {
        let expanded = expand_xinclude_document(
            source,
            &XIncludeDocumentIdentity::InMemory(std::ptr::from_ref(source) as usize),
            resolver,
            meter,
            &mut resource_identities,
            0,
            None,
        )?;
        (
            expanded.document,
            expanded
                .principal_mapping
                .map(|mapping| (mapping, expanded.principal_mapping_owned_bytes)),
        )
    } else {
        meter.charge(BudgetKind::OwnedBytes, source.estimated_clone_bytes())?;
        (source.clone(), None)
    };
    finish_evaluator_source(document, include_remap, resource_identities, meter, options)
}

/// [`prepare_evaluator_source`] for a document the caller gives up: only `XInclude`
/// expansion still needs a separate tree, and the caller's account already holds this one.
pub(crate) fn prepare_owned_evaluator_source(
    source: Document,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    options: &EvaluatorSourceOptions,
) -> Result<PreparedEvaluatorSource> {
    if options.process_xinclude {
        return prepare_evaluator_source(&source, resolver, meter, options);
    }
    finish_evaluator_source(source, None, HashMap::new(), meter, options)
}

fn finish_evaluator_source(
    mut document: Document,
    include_remap: Option<(HashMap<NodeId, NodeId>, usize)>,
    resource_identities: HashMap<ResourceIdentity, ResolvedResource>,
    meter: &mut Meter,
    options: &EvaluatorSourceOptions,
) -> Result<PreparedEvaluatorSource> {
    let (whitespace_remap, whitespace_remap_owned_bytes) =
        apply_source_whitespace_rules(&mut document, &options.whitespace, meter)?
            .map_or((None, 0), |(remap, bytes)| (Some(remap), bytes));
    let (include_remap, include_remap_owned_bytes) =
        include_remap.map_or((None, 0), |(remap, bytes)| (Some(remap), bytes));
    let (remap, remap_owned_bytes) = compose_node_remaps(
        include_remap,
        include_remap_owned_bytes,
        whitespace_remap,
        whitespace_remap_owned_bytes,
        meter,
    );
    Ok(PreparedEvaluatorSource {
        document,
        remap,
        remap_owned_bytes,
        resource_identities,
    })
}

fn compose_node_remaps(
    first: Option<HashMap<NodeId, NodeId>>,
    first_owned_bytes: usize,
    second: Option<HashMap<NodeId, NodeId>>,
    second_owned_bytes: usize,
    meter: &mut Meter,
) -> (Option<HashMap<NodeId, NodeId>>, usize) {
    match (first, second) {
        (None, None) => (None, 0),
        (Some(remap), None) => (Some(remap), first_owned_bytes),
        (None, Some(remap)) => (Some(remap), second_owned_bytes),
        (Some(mut first), Some(second)) => {
            // Compose in place: both maps are already retained, so allocating a third map would
            // add avoidable peak memory before either input reservation can be released.
            first.retain(|_, intermediate| {
                let Some(final_id) = second.get(intermediate).copied() else {
                    return false;
                };
                *intermediate = final_id;
                true
            });
            drop(second);
            meter.release_owned_bytes(second_owned_bytes);
            (Some(first), first_owned_bytes)
        }
    }
}

fn source_node_owner(node: &SourceNode) -> NodeId {
    match node {
        SourceNode::Node(node) => *node,
        SourceNode::Attribute { owner, .. } | SourceNode::Namespace { owner, .. } => *owner,
    }
}

fn source_base_uri(source: &Document, node: &SourceNode) -> Option<String> {
    source
        .node(source_node_owner(node))
        .and_then(|node| node.base_uri.clone())
}

/// A pattern branch's expression, namespaces and logical root, and the
/// static base and stylesheet document a `document()` in it reads relative
/// to: the same text in another module selects other nodes.
type PatternCacheKey = (
    String,
    Vec<(String, String)>,
    NodeId,
    Option<Arc<str>>,
    super::compiler::StylesheetDocumentId,
);

fn pattern_cache_key_owned_bytes(key: &PatternCacheKey) -> usize {
    let namespace_bytes = key.1.iter().fold(0usize, |total, (prefix, uri)| {
        total
            .saturating_add(prefix.capacity())
            .saturating_add(uri.capacity())
    });
    key.0
        .capacity()
        .saturating_add(
            key.1
                .capacity()
                .saturating_mul(std::mem::size_of::<(String, String)>()),
        )
        .saturating_add(namespace_bytes)
}

fn clone_pattern_cache_key(
    expression: &str,
    pattern: &Pattern,
    logical_root: NodeId,
    meter: &mut Meter,
) -> Result<(PatternCacheKey, usize)> {
    let namespaces = pattern.namespaces.as_slice();
    let requested = expression.len().saturating_add(
        namespaces
            .len()
            .saturating_mul(std::mem::size_of::<(String, String)>())
            .saturating_add(namespaces.iter().fold(0usize, |total, (prefix, uri)| {
                total.saturating_add(prefix.len()).saturating_add(uri.len())
            })),
    );
    meter.charge(BudgetKind::OwnedBytes, requested)?;
    // The base is shared with the pattern, so the key adds no copy of it.
    let key = (
        expression.to_owned(),
        namespaces.to_vec(),
        logical_root,
        pattern.static_base_uri.clone(),
        pattern.stylesheet_document,
    );
    let actual = pattern_cache_key_owned_bytes(&key);
    if actual > requested {
        if let Err(error) = meter.charge(BudgetKind::OwnedBytes, actual - requested) {
            meter.release_owned_bytes(requested);
            return Err(error);
        }
    } else {
        meter.release_owned_bytes(requested - actual);
    }
    Ok((key, actual))
}

fn pattern_cache_retained_owned_bytes(
    cache: &HashMap<PatternCacheKey, HashSet<SourceNode>>,
) -> usize {
    cache.iter().fold(
        retained_hash_storage::<(PatternCacheKey, HashSet<SourceNode>)>(cache.capacity()),
        |total, (key, nodes)| {
            total
                .saturating_add(pattern_cache_key_owned_bytes(key))
                .saturating_add(retained_hash_storage::<SourceNode>(nodes.capacity()))
        },
    )
}

fn clear_pattern_cache(
    cache: &mut HashMap<PatternCacheKey, HashSet<SourceNode>>,
    index_owned_bytes: &mut usize,
    meter: &mut Meter,
) {
    let retired = std::mem::take(cache);
    let released = pattern_cache_retained_owned_bytes(&retired);
    drop(retired);
    *index_owned_bytes = 0;
    meter.release_owned_bytes(released);
}

fn insert_pattern_cache_entry(
    cache: &mut HashMap<PatternCacheKey, HashSet<SourceNode>>,
    index_owned_bytes: &mut usize,
    key: PatternCacheKey,
    key_owned_bytes: usize,
    nodes: impl IntoIterator<Item = SourceNode>,
    meter: &mut Meter,
) -> Result<()> {
    if let Err(error) = reserve_retained_hash_map_slot(cache, meter, index_owned_bytes) {
        meter.release_owned_bytes(key_owned_bytes);
        return Err(error);
    }

    let mut retained_nodes = HashSet::new();
    let mut node_index_owned_bytes = 0usize;
    for node in nodes {
        if retained_nodes.contains(&node) {
            continue;
        }
        if let Err(error) =
            reserve_retained_hash_set_slot(&mut retained_nodes, meter, &mut node_index_owned_bytes)
        {
            meter.release_owned_bytes(key_owned_bytes.saturating_add(node_index_owned_bytes));
            return Err(error);
        }
        retained_nodes.insert(node);
    }
    cache.insert(key, retained_nodes);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DocumentRequest {
    href: String,
    base_uri: Option<String>,
    empty_document: Option<EmptyDocumentId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EmptyDocumentId {
    Logical(usize),
    Stylesheet(StylesheetDocumentId),
}

impl DocumentRequest {
    fn relative_to(
        href: String,
        base_uri: Option<String>,
        empty_document: Option<EmptyDocumentId>,
    ) -> Self {
        let empty_resource = href
            .find('#')
            .map_or(href.is_empty(), |fragment| fragment == 0);
        let empty_document = empty_resource.then_some(empty_document).flatten();
        Self {
            href,
            // XSLT 1.0 section 12.1 identifies an empty reference by the logical document that
            // contains the supplying node. Its effective xml:base cannot distinguish cache keys.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#document
            base_uri: if empty_document.is_some() {
                None
            } else {
                base_uri
            },
            empty_document,
        }
    }

    fn payload_owned_bytes(&self) -> usize {
        self.href
            .capacity()
            .saturating_add(self.base_uri.as_ref().map_or(0, String::capacity))
    }
}

#[derive(Default)]
struct PendingDocumentRequests {
    /// Each request queued, once, with its place in the order the evaluation
    /// reached them: the reads are authorized and made in that order, so the
    /// first refusal the evaluation met is the one reported.
    items: HashMap<DocumentRequest, usize>,
    payload_bytes: usize,
    /// A `document()` call stopped at the requests to have them read. Without
    /// that stop they were queued by an evaluation another error ended, and
    /// are not read.
    stopped: bool,
}

impl PendingDocumentRequests {
    fn retained_owned_bytes(&self) -> usize {
        retained_hash_storage::<(DocumentRequest, usize)>(self.items.capacity())
            .saturating_add(self.payload_bytes)
    }
}

fn document_cache_key_owned_bytes(request: &DocumentRequest) -> usize {
    request.href.capacity().saturating_mul(2).saturating_add(
        request
            .base_uri
            .as_ref()
            .map_or(0, |base_uri| base_uri.capacity().saturating_mul(2)),
    )
}

fn charge_document_cache_keys(request: &DocumentRequest, meter: &mut Meter) -> Result<()> {
    meter.charge(
        BudgetKind::OwnedBytes,
        document_cache_key_owned_bytes(request),
    )
}

#[derive(Default)]
struct DocumentCacheIndexBytes {
    documents: usize,
    roots: usize,
}

struct AcquiredDocument {
    root: Option<SourceNode>,
    identity: Option<Arc<ResourceIdentity>>,
}

struct CachedDocumentRoots {
    paths: Vec<NodePath>,
    identity: Option<Arc<ResourceIdentity>>,
}

fn seed_document_cache(
    request: DocumentRequest,
    root: NodeId,
    root_path: Option<NodePath>,
    documents: &mut HashMap<DocumentRequest, Vec<SourceNode>>,
    document_roots: &mut HashMap<DocumentRequest, CachedDocumentRoots>,
    index_bytes: &mut DocumentCacheIndexBytes,
    meter: &mut Meter,
) -> Result<()> {
    charge_document_cache_keys(&request, meter)?;
    let root = SourceNode::Node(root);
    reserve_retained_hash_map_slot(documents, meter, &mut index_bytes.documents)?;
    reserve_retained_hash_map_slot(document_roots, meter, &mut index_bytes.roots)?;
    let mut roots = Vec::new();
    let mut roots_bytes = 0;
    if let Some(path) = root_path {
        reserve_temporary_vec_slot(&mut roots, meter, &mut roots_bytes)?;
        meter.charge(BudgetKind::OwnedBytes, path.owned_bytes())?;
        roots.push(path);
    }
    let nodes = vec![root];
    meter.charge(
        BudgetKind::OwnedBytes,
        nodes
            .capacity()
            .saturating_mul(std::mem::size_of::<SourceNode>()),
    )?;
    document_roots.insert(
        request.clone(),
        CachedDocumentRoots {
            paths: roots,
            identity: None,
        },
    );
    documents.insert(request, nodes);
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct CustomFunctionCall {
    pub(crate) name: ExpandedName,
    pub(crate) node: SourceNode,
    pub(crate) position: usize,
    pub(crate) size: usize,
    pub(crate) arguments: Vec<Value>,
}

#[derive(Default)]
pub(crate) struct CustomCallSession {
    state: Rc<RefCell<CustomCallState>>,
}

#[derive(Default)]
struct CustomCallState {
    /// The completed call tried first: the one after the last replayed, as
    /// an attempt usually makes its calls in the order they completed.
    cursor: usize,
    /// The calls this attempt replayed so far.
    replays: usize,
    /// The completed calls this attempt replayed, in the order it replayed
    /// them, so taking back a suffix visits that suffix alone. Its room for
    /// every completed call is charged as each is recorded.
    replay_order: Vec<usize>,
    pending: Option<Rc<DeferredCustomCall>>,
    last_requested: Option<Rc<DeferredCustomCall>>,
    completed: Vec<CompletedCustomCall>,
    /// The completed calls kept extension values replayed, by the ranges
    /// their [`KeptExtensionValue::custom_calls`] name.
    kept_replays: Vec<usize>,
    retained_bytes: usize,
    /// An extension call the evaluation may never reach is being prepared:
    /// its calls are not replayed but suspend it, so it is deferred before
    /// its value is built and leaves each completed record to the reached
    /// occurrence that makes the call.
    replays_withheld: bool,
    /// The stylesheet function calls that stopped an evaluation so far, so
    /// a preparation tells its own stop from a call an earlier dynamic
    /// evaluation left waiting.
    stops: usize,
    /// The expression's deferred extension calls it reached and the values
    /// it kept, carried across the evaluations a stylesheet function call
    /// suspends: the evaluation run after the call completes neither defers
    /// a reached call again nor builds a kept value twice.
    progress: EvaluationProgress,
    /// The same, for each dynamic evaluation nested in the expression, by the
    /// path of extension calls it is the value of (each call numbered in
    /// preparation order, which every attempt repeats): a run after the call
    /// re-enters each with the values it built, the nodes an extension made
    /// included, and replays its calls on them.
    nested_progress: Vec<(Vec<usize>, EvaluationProgress)>,
}

/// What an evaluation learned about its extension calls: which deferred ones
/// it reached, and the prepared values a later attempt reuses.
#[derive(Default)]
struct EvaluationProgress {
    reached: ReachedCalls,
    kept: Vec<Option<KeptExtensionValue>>,
}

impl EvaluationProgress {
    /// The storage the two lists hold, charged as they grew, and the kept
    /// values' own storage, charged as each was kept.
    fn owned_bytes(&self) -> usize {
        let payloads: usize = self
            .kept
            .iter()
            .flatten()
            .map(|kept| kept.payload_bytes)
            .sum();
        self.reached.owned_bytes()
            + self.kept.capacity() * std::mem::size_of::<Option<KeptExtensionValue>>()
            + payloads
    }
}

/// The deferred extension calls an evaluation reached, one bit per call
/// index: the indices are dense, numbered in preparation order, and every
/// attempt asks for each call it prepares, so membership is a bit test
/// rather than a scan of the calls reached so far.
#[derive(Default)]
struct ReachedCalls {
    words: Vec<u64>,
}

impl ReachedCalls {
    const BITS: usize = u64::BITS as usize;

    fn contains(&self, index: usize) -> bool {
        self.words
            .get(index / Self::BITS)
            .is_some_and(|word| word & (1 << (index % Self::BITS)) != 0)
    }

    /// Marks call `index` reached, the words it needs charged to `meter` as
    /// they grow.
    fn insert(&mut self, index: usize, meter: &mut Meter) -> Result<()> {
        let word = index / Self::BITS;
        while self.words.len() <= word {
            reserve_retained_vec_slot(&mut self.words, meter)?;
            self.words.push(0);
        }
        self.words[word] |= 1 << (index % Self::BITS);
        Ok(())
    }

    /// The storage the words hold, charged as they grew.
    fn owned_bytes(&self) -> usize {
        self.words.capacity() * std::mem::size_of::<u64>()
    }
}

impl CustomCallState {
    /// Replays the completed `call` not replayed yet in this attempt: every
    /// call runs once, whichever order the attempts make their calls in (a
    /// call an extension deferred is made after those that completed while
    /// it waited). Equal calls give equal results, as stylesheet functions
    /// see one clock and one input per operation; the occurrences of a call
    /// replay one record each, so a repeated call still runs each time.
    /// The call at the cursor, which an attempt repeating the order of the
    /// last one finds, is checked first. Each completed call compared, that
    /// one included, is charged to `charge` before it is compared, as work
    /// of the evaluation: a unit for the checks of its name, position and
    /// size, and its payload's bytes when those agree and its node path and
    /// arguments are compared too.
    fn replay(
        &mut self,
        call: &DeferredCustomCall,
        mut charge: impl FnMut(usize) -> std::result::Result<(), function::Error>,
    ) -> std::result::Result<Option<usize>, function::Error> {
        // Computed once: the bytes a payload comparison reads at most.
        let payload = call.compared_bytes();
        let mut matches = |completed: &CompletedCustomCall| {
            if completed.replayed.is_some() {
                return Ok(false);
            }
            let candidate = &*completed.call;
            if candidate.name != call.name
                || candidate.position != call.position
                || candidate.size != call.size
            {
                charge(1)?;
                return Ok(false);
            }
            // A unit for the checks above, and the payload's bytes.
            charge(payload.saturating_add(1))?;
            Ok(candidate.node == call.node && candidate.arguments == call.arguments)
        };
        if let Some(completed) = self.completed.get(self.cursor)
            && matches(completed)?
        {
            let index = self.cursor;
            self.mark_replayed(index);
            return Ok(Some(index));
        }
        // Every completed call was replayed in this attempt: none is left to
        // find, so the call is made without a search.
        if self.replay_order.len() == self.completed.len() {
            return Ok(None);
        }
        for index in 0..self.completed.len() {
            if index == self.cursor {
                continue;
            }
            if matches(&self.completed[index])? {
                self.mark_replayed(index);
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    fn mark_replayed(&mut self, index: usize) {
        self.completed[index].replayed = Some(self.replays);
        // Each completed call is replayed at most once per attempt, and the
        // order has room for all of them: this push never reallocates.
        debug_assert!(self.replay_order.len() < self.replay_order.capacity());
        self.replay_order.push(index);
        // Within the completed calls recorded, a count far below the space.
        self.replays += 1;
        self.cursor = index + 1;
    }

    /// Takes back the replays from the `from`th on: their calls are made
    /// again by the attempt starting there. Only those replays are visited.
    fn release_replays(&mut self, from: usize) {
        // The order is ascending, so the replays taken back are its tail.
        while let Some(&index) = self.replay_order.last() {
            if self.completed[index]
                .replayed
                .is_none_or(|order| order < from)
            {
                break;
            }
            self.completed[index].replayed = None;
            self.replay_order.pop();
        }
        self.replays = from;
        // The call after the one replayed just before `from`, if any was.
        self.cursor = match self.replay_order.last() {
            Some(&index) if self.completed[index].replayed == from.checked_sub(1) => index + 1,
            _ => 0,
        };
    }

    fn reserve_completed_slot(&mut self, meter: &mut Meter) -> Result<()> {
        let old_capacity = self.completed.capacity();
        reserve_retained_vec_slot(&mut self.completed, meter)?;
        let capacity_growth = self
            .completed
            .capacity()
            .saturating_sub(old_capacity)
            .saturating_mul(std::mem::size_of::<CompletedCustomCall>());
        self.retained_bytes = self.retained_bytes.saturating_add(capacity_growth);
        // The replay order holds room for every completed call, the one this
        // slot is for included.
        let wanted = self.completed.len() + 1;
        if self.replay_order.capacity() < wanted {
            let old_capacity = self.replay_order.capacity();
            let growth = (self.completed.capacity() - old_capacity)
                .saturating_mul(std::mem::size_of::<usize>());
            meter.charge(BudgetKind::OwnedBytes, growth)?;
            self.replay_order
                .reserve_exact(self.completed.capacity() - self.replay_order.len());
            let actual = (self.replay_order.capacity() - old_capacity)
                .saturating_mul(std::mem::size_of::<usize>());
            // An allocator may round the room up: the excess is charged too.
            if let Some(excess) = actual.checked_sub(growth) {
                meter.charge(BudgetKind::OwnedBytes, excess)?;
            }
            self.retained_bytes = self.retained_bytes.saturating_add(actual);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeferredCustomCall {
    name: ExpandedName,
    node: NodePath,
    position: usize,
    size: usize,
    arguments: Vec<DeferredXPathValue>,
}

struct CompletedCustomCall {
    call: Rc<DeferredCustomCall>,
    result: DeferredXPathValue,
    fragment: Option<Arc<Document>>,
    /// The place among the current attempt's replays this call was replayed
    /// at, if it was.
    replayed: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeferredXPathValue {
    Boolean(bool),
    Number(u64),
    String(String),
    ResultTreeFragment { identity: u64, value: Arc<String> },
    NodeSet(Vec<NodePath>),
}

impl DeferredCustomCall {
    /// The bytes comparing this call's node path and arguments with another
    /// call's reads at most: their payloads, without the structures holding
    /// them.
    fn compared_bytes(&self) -> usize {
        // Each owned size counts its structure and then its payload, so
        // taking the structure off leaves the payload.
        let node = self.node.owned_bytes() - std::mem::size_of::<NodePath>();
        self.arguments.iter().fold(node, |total, argument| {
            total.saturating_add(argument.owned_bytes() - std::mem::size_of::<DeferredXPathValue>())
        })
    }

    fn owned_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.name.local.len())
            .saturating_add(self.name.namespace.as_deref().map_or(0, str::len))
            .saturating_add(self.node.owned_bytes())
            .saturating_add(
                self.arguments
                    .iter()
                    .map(DeferredXPathValue::owned_bytes)
                    .sum::<usize>(),
            )
    }
}

impl DeferredXPathValue {
    fn owned_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::Boolean(_) | Self::Number(_) => 0,
            Self::String(value) => value.len(),
            Self::ResultTreeFragment { value, .. } => value
                .len()
                .saturating_add(std::mem::size_of::<String>() + 2 * std::mem::size_of::<usize>()),
            Self::NodeSet(paths) => paths.iter().map(NodePath::owned_bytes).sum(),
        })
    }
}

impl CustomCallSession {
    /// Starts an attempt replaying the completed calls from `from`: the start
    /// for an expression, the position a nested evaluation was entered at
    /// for one evaluated inside it. The call waiting goes back to `waiting`:
    /// none for an expression, and for a nested evaluation the one the
    /// enclosing attempt waited for when it entered, which an earlier
    /// dynamic evaluation of that attempt (an earlier dyn:map row) left and
    /// which must still run.
    fn begin_attempt(&self, from: usize, waiting: Option<Rc<DeferredCustomCall>>) {
        let mut state = self.state.borrow_mut();
        state.release_replays(from);
        state.pending = waiting;
    }

    /// The call this attempt waits for, if any.
    fn waiting(&self) -> Option<Rc<DeferredCustomCall>> {
        self.state.borrow().pending.clone()
    }

    /// Whether a call of this attempt waits for its result.
    fn suspended(&self) -> bool {
        self.state.borrow().pending.is_some()
    }

    /// Withholds replays while an unreached extension call is prepared;
    /// whether they were withheld already, for [`Self::restore_replays`].
    fn withhold_replays(&self) -> bool {
        std::mem::replace(&mut self.state.borrow_mut().replays_withheld, true)
    }

    /// Ends what [`Self::withhold_replays`] began, back to `withheld`.
    fn restore_replays(&self, withheld: bool) {
        self.state.borrow_mut().replays_withheld = withheld;
    }

    /// The stylesheet function calls this attempt replayed so far.
    fn replayed(&self) -> usize {
        self.state.borrow().replays
    }

    /// The stylesheet function calls that stopped an evaluation so far.
    fn stops(&self) -> usize {
        self.state.borrow().stops
    }

    /// Takes back what an extension call deferred after replaying `from`
    /// calls did: its replays, and the call it waits for, which runs when
    /// the evaluation reaches it. The call the attempt waited for before
    /// (`waiting`, one an earlier dyn:map row left) still waits.
    fn defer_from(&self, from: usize, waiting: Option<Rc<DeferredCustomCall>>) {
        let mut state = self.state.borrow_mut();
        state.release_replays(from);
        state.pending = waiting;
    }

    /// Records the calls replayed from the `from`th on for a kept value,
    /// which a later attempt passes over instead of preparing it again.
    fn keep_replays(&self, from: usize, meter: &mut Meter) -> Result<Range<usize>> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let start = state.kept_replays.len();
        // A preparation that replayed no call keeps none.
        if from >= state.replays {
            return Ok(start..start);
        }
        // The calls replayed from the `from`th on are the replay order's tail
        // from there: only they are visited, not every completed call.
        for position in from..state.replay_order.len() {
            let old_capacity = state.kept_replays.capacity();
            reserve_retained_vec_slot(&mut state.kept_replays, meter)?;
            let growth =
                (state.kept_replays.capacity() - old_capacity) * std::mem::size_of::<usize>();
            state.retained_bytes += growth;
            state.kept_replays.push(state.replay_order[position]);
        }
        // Passed over in the order the calls completed, as a later attempt
        // usually makes them.
        state.kept_replays[start..].sort_unstable();
        Ok(start..state.kept_replays.len())
    }

    /// Passes over the calls a kept value's preparation replayed, as the
    /// attempt does not prepare it again; a call another one replayed first
    /// takes an equal one in its place. Without an equal one left, an
    /// occurrence of the call has no run of its own: nothing is passed over,
    /// and `false` tells the attempt to prepare the value again.
    fn pass_over(&self, calls: Range<usize>, meter: &mut Meter) -> Result<bool> {
        let mut state = self.state.borrow_mut();
        // Inside an unreached preparation nothing is replayed: the kept value
        // is prepared again, and its calls suspend that preparation.
        if state.replays_withheld {
            return Ok(false);
        }
        let from = state.replays;
        for kept in calls {
            let index = state.kept_replays[kept];
            if state.completed[index].replayed.is_none() {
                state.mark_replayed(index);
                continue;
            }
            let call = Rc::clone(&state.completed[index].call);
            // Each completed call compared is work of the evaluation.
            let mut refused = None;
            let replayed = state.replay(&call, |units| {
                meter
                    .charge(BudgetKind::XPathOperations, units)
                    .map_err(|error| {
                        refused = Some(error);
                        function::Error::Other {
                            what: "work limit".into(),
                        }
                    })
            });
            match (replayed, refused) {
                (Ok(Some(_)), _) => {}
                (_, Some(error)) => {
                    state.release_replays(from);
                    return Err(error);
                }
                (Ok(None) | Err(_), None) => {
                    state.release_replays(from);
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn fragment(&self, identity: u64) -> Option<Arc<Document>> {
        let state = self.state.borrow();
        state
            .completed
            .iter()
            .filter_map(|completed| completed.fragment.as_ref())
            .find(|document| result_tree_fragment_handle(document) == identity)
            .cloned()
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.state.borrow().retained_bytes
    }

    /// Takes the progress an evaluation of the expression suspended with;
    /// its storage is the taker's to release.
    fn take_progress(&self) -> EvaluationProgress {
        let mut state = self.state.borrow_mut();
        let progress = std::mem::take(&mut state.progress);
        state.retained_bytes -= progress.owned_bytes();
        progress
    }

    /// Keeps an evaluation's progress while a stylesheet function call it
    /// suspended at runs; the session retains its storage.
    fn keep_progress(&self, progress: EvaluationProgress) {
        let mut state = self.state.borrow_mut();
        state.retained_bytes += progress.owned_bytes();
        state.progress = progress;
    }

    /// Enters the dynamic evaluation that is the value of the extension
    /// calls `path`: the progress it kept in an earlier attempt, whose
    /// storage is the taker's to release; its key's storage goes back to
    /// `meter`.
    fn enter_nested(&self, path: &[usize], meter: &mut Meter) -> EvaluationProgress {
        let mut state = self.state.borrow_mut();
        let Some(at) = state
            .nested_progress
            .iter()
            .position(|(key, _)| key == path)
        else {
            return EvaluationProgress::default();
        };
        let (key, progress) = state.nested_progress.swap_remove(at);
        let key_bytes = key.capacity() * std::mem::size_of::<usize>();
        state.retained_bytes -= progress.owned_bytes() + key_bytes;
        meter.release_owned_bytes(key_bytes);
        progress
    }

    /// Keeps the progress of the dynamic evaluation at `path` for a later
    /// attempt of the expression; the session retains its storage, the key
    /// and the list's slot charged to `meter`.
    fn keep_nested(
        &self,
        path: &[usize],
        progress: EvaluationProgress,
        meter: &mut Meter,
    ) -> Result<()> {
        let key_bytes = std::mem::size_of_val(path);
        meter.charge(BudgetKind::OwnedBytes, key_bytes)?;
        let mut state = self.state.borrow_mut();
        let capacity = state.nested_progress.capacity();
        if let Err(error) = reserve_retained_vec_slot(&mut state.nested_progress, meter) {
            meter.release_owned_bytes(key_bytes);
            return Err(error);
        }
        let growth = (state.nested_progress.capacity() - capacity)
            .saturating_mul(std::mem::size_of::<(Vec<usize>, EvaluationProgress)>());
        state.retained_bytes = state
            .retained_bytes
            .saturating_add(growth)
            .saturating_add(key_bytes)
            .saturating_add(progress.owned_bytes());
        // The key holds exactly the path's length, as charged.
        let mut key = Vec::with_capacity(path.len());
        key.extend_from_slice(path);
        state.nested_progress.push((key, progress));
        Ok(())
    }

    /// Releases to `meter` the progress the dynamic evaluations kept, once
    /// the expression completed and no attempt re-enters them.
    fn discard_nested(&self, meter: &mut Meter) {
        let mut state = self.state.borrow_mut();
        let kept: usize = state
            .nested_progress
            .drain(..)
            .map(|(key, progress)| {
                key.capacity() * std::mem::size_of::<usize>() + progress.owned_bytes()
            })
            .sum();
        state.retained_bytes -= kept;
        meter.release_owned_bytes(kept);
    }
}

/// A deferred extension call the evaluation reached: it stops the evaluation,
/// which prepares the call and runs again.
struct DeferredExtensionCall<'a> {
    reached: &'a Cell<Option<usize>>,
    /// The `document()` reads the attempt queued so far.
    reads: &'a RefCell<PendingDocumentRequests>,
}

impl function::Function for DeferredExtensionCall<'_> {
    fn evaluate<'d>(
        &self,
        _context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        arguments: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        // A read an earlier candidate of the same predicate waits for comes
        // first, as for a stylesheet function: the call is not marked reached,
        // so its preparation, which may read too, waits until the evaluation
        // reaches it again after the read.
        if !self.reads.borrow().items.is_empty() {
            return Err(document_read_pending());
        }
        // The index, a call's position in its own expression, is written as
        // a string literal so it is read back exactly.
        let Some(index) = (match arguments.as_slice() {
            [SxdValue::String(index)] => index.parse::<usize>().ok(),
            _ => None,
        }) else {
            return Err(function::Error::Other {
                what: "deferred extension call takes its index".into(),
            });
        };
        self.reached.set(Some(index));
        Err(function::Error::Other {
            what: "deferred extension call reached".into(),
        })
    }
}

/// Whether the attempt passes over the calls the kept value `reused`'s
/// preparation replayed ([`CustomCallSession::pass_over`]); without a session
/// there are none.
fn passes_over(
    custom_calls: Option<&CustomCallSession>,
    reused: &KeptExtensionValue,
    meter: &mut Meter,
) -> Result<bool> {
    custom_calls.map_or(Ok(true), |calls| {
        calls.pass_over(reused.custom_calls.clone(), meter)
    })
}

struct DeferredStylesheetFunction<'a> {
    paths: ProjectedPaths<'a>,
    name: &'a ExpandedName,
    session: &'a RefCell<CustomCallState>,
    /// The `document()` reads the attempt queued so far.
    reads: &'a RefCell<PendingDocumentRequests>,
}

impl function::Function for DeferredStylesheetFunction<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        arguments: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        // A read an earlier candidate of the same predicate waits for comes
        // first: the call waits with it rather than run before it, and is
        // made when the evaluation reaches it again after the read.
        if !self.reads.borrow().items.is_empty() {
            return Err(document_read_pending());
        }
        context.reserve_string_allocation(deferred_call_size(self.name, &arguments))?;
        let call = DeferredCustomCall {
            name: self.name.clone(),
            node: self.paths.path(&context.node, context)?,
            position: context.position,
            size: context.size,
            arguments: arguments
                .into_iter()
                .map(|value| defer_sxd_value(value, self.paths, context))
                .collect::<std::result::Result<Vec<_>, _>>()?,
        };
        let mut state = self.session.borrow_mut();
        // Each completed call compared is work of the evaluation.
        if !state.replays_withheld
            && let Some(index) = state.replay(&call, |units| context.charge_work(units))?
        {
            return restore_sxd_value(&state.completed[index].result, context);
        }
        state.stops += 1;
        if state.pending.is_some() {
            return Err(function::Error::Other {
                what: "multiple pending stylesheet function calls".into(),
            });
        }
        state.pending = Some(Rc::new(call));
        Err(function::Error::Other {
            what: "stylesheet function evaluation suspended".into(),
        })
    }
}

fn deferred_call_size(name: &ExpandedName, arguments: &[SxdValue<'_>]) -> usize {
    std::mem::size_of::<DeferredCustomCall>()
        .saturating_add(name.local.len())
        .saturating_add(name.namespace.as_deref().map_or(0, str::len))
        .saturating_add(arguments.iter().map(deferred_sxd_value_size).sum::<usize>())
}

fn deferred_sxd_value_size(value: &SxdValue<'_>) -> usize {
    std::mem::size_of::<DeferredXPathValue>().saturating_add(match value {
        SxdValue::Boolean(_) | SxdValue::Number(_) => 0,
        // Scalar payloads move out of the argument values; only their enum slots are new here.
        SxdValue::String(_) | SxdValue::ResultTreeFragment(_, _) => 0,
        // Work-accounted text is copied into an ordinary owned string.
        #[cfg(feature = "embedded")]
        SxdValue::AccountedString(text) => text.len(),
        SxdValue::Nodeset(nodes) => nodes.size().saturating_mul(std::mem::size_of::<NodePath>()),
    })
}

fn defer_sxd_value(
    value: SxdValue<'_>,
    paths: ProjectedPaths<'_>,
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
) -> std::result::Result<DeferredXPathValue, function::Error> {
    Ok(match value {
        SxdValue::Boolean(value) => DeferredXPathValue::Boolean(value),
        SxdValue::Number(value) => DeferredXPathValue::Number(value.to_bits()),
        SxdValue::String(value) => DeferredXPathValue::String(value),
        #[cfg(feature = "embedded")]
        SxdValue::AccountedString(text) => DeferredXPathValue::String(text.as_str().to_owned()),
        SxdValue::ResultTreeFragment(identity, value) => {
            DeferredXPathValue::ResultTreeFragment { identity, value }
        }
        SxdValue::Nodeset(nodes) => DeferredXPathValue::NodeSet(
            nodes
                .document_order_with_context(context)?
                .iter()
                .map(|node| paths.path(node, context))
                .collect::<std::result::Result<Vec<_>, _>>()?,
        ),
    })
}

fn restore_sxd_value<'d>(
    value: &DeferredXPathValue,
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
) -> std::result::Result<SxdValue<'d>, function::Error> {
    Ok(match value {
        DeferredXPathValue::Boolean(value) => SxdValue::Boolean(*value),
        DeferredXPathValue::Number(bits) => SxdValue::Number(f64::from_bits(*bits)),
        DeferredXPathValue::String(value) => {
            context.reserve_string_allocation(value.len())?;
            SxdValue::String(value.clone())
        }
        DeferredXPathValue::ResultTreeFragment { identity, value } => {
            SxdValue::ResultTreeFragment(*identity, value.clone())
        }
        DeferredXPathValue::NodeSet(paths) => {
            let mut nodes = nodeset::Nodeset::new();
            for path in paths {
                let node =
                    resolve_node_path(context, path)?.ok_or_else(|| function::Error::Other {
                        what: "stylesheet function continuation node is stale".into(),
                    })?;
                nodes.add_metered(context, node)?;
            }
            SxdValue::Nodeset(nodes)
        }
    })
}

struct SeededDocumentCache {
    documents: HashMap<DocumentRequest, Vec<SourceNode>>,
    roots: HashMap<DocumentRequest, CachedDocumentRoots>,
    index_bytes: DocumentCacheIndexBytes,
}

fn seed_evaluator_documents(
    source: &Document,
    maps: &NodeMaps,
    stylesheet_root: NodeId,
    module_roots: &[NodeId],
    module_documents: &[ModuleDocument],
    meter: &mut Meter,
) -> Result<SeededDocumentCache> {
    let principal_request = DocumentRequest {
        href: String::new(),
        base_uri: None,
        empty_document: Some(EmptyDocumentId::Stylesheet(StylesheetDocumentId::PRINCIPAL)),
    };
    let mut document_root_entries = HashMap::new();
    let mut documents = HashMap::new();
    let mut document_cache_index_bytes = DocumentCacheIndexBytes::default();
    seed_document_cache(
        principal_request,
        stylesheet_root,
        maps.path(source, &SourceNode::Node(stylesheet_root)),
        &mut documents,
        &mut document_root_entries,
        &mut document_cache_index_bytes,
        meter,
    )?;
    let source_root = source.root();
    let source_request = DocumentRequest::relative_to(
        String::new(),
        source_base_uri(source, &SourceNode::Node(source_root)),
        source
            .logical_roots()
            .binary_search(&source_root)
            .ok()
            .map(EmptyDocumentId::Logical),
    );
    seed_document_cache(
        source_request,
        source_root,
        maps.path(source, &SourceNode::Node(source_root)),
        &mut documents,
        &mut document_root_entries,
        &mut document_cache_index_bytes,
        meter,
    )?;
    // Each import appends one logical root in module order; reuse that metered
    // document storage instead of allocating a second per-module scratch vector.
    for (module, &root) in module_documents.iter().zip(module_roots) {
        let request = DocumentRequest {
            href: String::new(),
            base_uri: None,
            empty_document: Some(EmptyDocumentId::Stylesheet(module.id)),
        };
        seed_document_cache(
            request,
            root,
            maps.path(source, &SourceNode::Node(root)),
            &mut documents,
            &mut document_root_entries,
            &mut document_cache_index_bytes,
            meter,
        )?;
    }
    Ok(SeededDocumentCache {
        documents,
        roots: document_root_entries,
        index_bytes: document_cache_index_bytes,
    })
}

/// Engine forms of the expressions one execution evaluated. Equal engine texts
/// share one form; a compiled expression's slot leads to its form without
/// hashing the text again.
#[derive(Default)]
struct XPathCache {
    forms: Vec<XPath>,
    by_text: HashMap<String, usize>,
    /// The form of each compiled expression's slot, once it was evaluated.
    by_slot: Vec<Option<usize>>,
}

pub(crate) struct Evaluator {
    pub(crate) source: Document,
    package: Package,
    maps: NodeMaps,
    node_base_uris: Rc<RefCell<HashMap<Vec<usize>, Option<String>>>>,
    expressions: RefCell<XPathCache>,
    pattern_matches: HashMap<PatternCacheKey, HashSet<SourceNode>>,
    pattern_match_index_bytes: usize,
    generated_ids: Rc<RefCell<GeneratedIdCache>>,
    id_index: Rc<RefCell<IdIndex>>,
    key_index: Rc<RefCell<KeyIndex>>,
    key_index_bytes: usize,
    key_declarations: Arc<[KeyDeclaration]>,
    key_name_indices: Arc<[usize]>,
    ready_key_indexes: Rc<RefCell<HashSet<(usize, usize)>>>,
    ready_key_index_bytes: usize,
    pending_dynamic_key_request: Rc<RefCell<Option<(usize, usize)>>>,
    unparsed_entity_index: Rc<RefCell<Vec<HashMap<String, String>>>>,
    decimal_formats: Arc<[DecimalFormat]>,
    /// The names of the stylesheet's global variables and parameters: a
    /// dynamic evaluation naming one not initialized yet waits for it, while
    /// a name bound nowhere is an error of that evaluation.
    global_names: Arc<HashSet<ExpandedName>>,
    stylesheet_functions: Arc<HashSet<ExpandedName>>,
    resolver: Arc<dyn Resolver>,
    documents: HashMap<DocumentRequest, Vec<SourceNode>>,
    document_cache_index_bytes: DocumentCacheIndexBytes,
    document_roots: Rc<RefCell<HashMap<DocumentRequest, CachedDocumentRoots>>>,
    pending_document_requests: Rc<RefCell<PendingDocumentRequests>>,
    /// The `document()` results authorized so far; a value prepared while it
    /// grew derives from a resource, and is authorized again by preparing it
    /// again.
    document_uses: Cell<usize>,
    pending_dynamic_variables: HashSet<ExpandedName>,
    pending_dynamic_variable_index_bytes: usize,
    pending_dynamic_variable_payload_bytes: usize,
    resource_identities: HashMap<ResourceIdentity, ResolvedResource>,
    resource_documents: HashMap<ResourceIdentity, (SourceNode, Arc<ResourceIdentity>)>,
    result_tree_fragments: HashMap<u64, (SourceNode, Arc<Document>)>,
    result_tree_fragment_index_bytes: usize,
    node_base_uri_index_bytes: usize,
    dynamic_evaluation_depth: usize,
    /// The extension calls being prepared, each by its number in its
    /// expression's preparation order, followed by the number of the dynamic
    /// evaluation it runs (a `dyn:map` runs one per row), outermost first:
    /// the path naming a dynamic evaluation. Its length is bounded by the
    /// dynamic evaluations' recursion limit.
    extension_path: Vec<usize>,
    /// For each extension call being prepared, the dynamic evaluations it
    /// has run so far in this attempt, which every attempt runs in the same
    /// order.
    dynamic_evaluations_run: Vec<usize>,
    extension_deferral: ExtensionDeferral,
    process_xinclude: bool,
    whitespace: Arc<[(NameTest, bool, usize, usize)]>,
    clock: Option<Arc<dyn Clock>>,
}

/// Extension calls are prepared before their expression runs. One whose
/// preparation stops at a `document()` read is deferred instead: the read is
/// asked for only once the evaluation reaches the call.
#[derive(Default)]
struct ExtensionDeferral {
    /// How many extension calls are being prepared that the evaluation is not
    /// yet known to reach; their reads are not asked for.
    unreached: Cell<usize>,
    /// The deferred call the evaluation reached.
    reached: Cell<Option<usize>>,
    /// A preparation the evaluation is not known to reach stopped at a read.
    stopped: Cell<bool>,
}

impl ExtensionDeferral {
    /// Whether an unreached preparation stopped at a read or a deferred call;
    /// what it stopped at is forgotten, as the call is deferred.
    fn take_stop(&self, pending: &RefCell<PendingDocumentRequests>) -> bool {
        let (pending_reads, queued) = {
            let pending = pending.borrow();
            (
                pending.stopped,
                pending.stopped || !pending.items.is_empty(),
            )
        };
        let stopped = self.stopped.replace(false) | self.reached.take().is_some() | pending_reads;
        if queued {
            *pending.borrow_mut() = PendingDocumentRequests::default();
        }
        stopped
    }
}

struct TemporaryStrings {
    values: Vec<String>,
    reserved_owned_bytes: usize,
}

pub(crate) struct DynamicVariableRequests {
    pub(crate) names: HashSet<ExpandedName>,
    index_bytes: usize,
    payload_bytes: usize,
}

impl DynamicVariableRequests {
    pub(crate) fn release(self, meter: &mut Meter) {
        meter.release_owned_bytes(self.index_bytes.saturating_add(self.payload_bytes));
    }
}

impl TemporaryStrings {
    fn release(self, meter: &mut Meter) {
        meter.release_owned_bytes(self.reserved_owned_bytes);
    }
}

impl Evaluator {
    pub(crate) fn take_dynamic_variable_requests(&mut self) -> DynamicVariableRequests {
        DynamicVariableRequests {
            names: std::mem::take(&mut self.pending_dynamic_variables),
            index_bytes: std::mem::take(&mut self.pending_dynamic_variable_index_bytes),
            payload_bytes: std::mem::take(&mut self.pending_dynamic_variable_payload_bytes),
        }
    }

    pub(crate) fn take_dynamic_key_request(&mut self) -> Option<(usize, NodeId)> {
        let (key_slot, document_index) = self.pending_dynamic_key_request.borrow_mut().take()?;
        self.source
            .logical_roots()
            .get(document_index)
            .copied()
            .map(|root| (key_slot, root))
    }

    pub(crate) fn new<R: Resolver + 'static>(
        prepared_source: PreparedEvaluatorSource,
        principal_stylesheet: &Document,
        _principal_base_uri: Option<&str>,
        module_documents: &[ModuleDocument],
        resolver: Arc<R>,
        meter: &mut Meter,
        source_options: EvaluatorSourceOptions,
    ) -> Result<Self> {
        // SXD receives the normalized semantic tree, not the caller's parser-specific
        // lexical node layout. Typed paths then make every cross-model identity explicit.
        let PreparedEvaluatorSource {
            document,
            remap: _,
            remap_owned_bytes: _,
            resource_identities,
        } = prepared_source;
        let mut source = document;
        reserve_stylesheet_imports(principal_stylesheet, module_documents, meter)?;
        let stylesheet_root = import_stylesheet_document(
            &mut source,
            principal_stylesheet,
            &source_options.whitespace,
            meter,
        )?;
        let module_roots_start = source.logical_roots().len();
        for module in module_documents {
            import_stylesheet_document(
                &mut source,
                &module.document,
                &source_options.whitespace,
                meter,
            )?;
        }
        let mut slots = ProjectedSlots::default();
        let package = project_semantic_document(&source, &mut slots, meter)?;
        let maps = NodeMaps::new(&source, slots, meter)?;
        let mut id_index = Vec::new();
        extend_id_index(&source, &maps, 0, &mut id_index, meter)?;
        let unparsed_entity_index = build_unparsed_entity_index(&source, meter)?;
        let mut node_base_uris = HashMap::new();
        let mut node_base_uri_index_bytes = 0;
        extend_node_base_uri_entries(
            &source,
            &maps,
            0,
            &mut node_base_uris,
            &mut node_base_uri_index_bytes,
            meter,
        )?;
        let node_base_uris = Rc::new(RefCell::new(node_base_uris));
        let SeededDocumentCache {
            documents,
            roots: document_root_entries,
            index_bytes: document_cache_index_bytes,
        } = seed_evaluator_documents(
            &source,
            &maps,
            stylesheet_root,
            &source.logical_roots()[module_roots_start..],
            module_documents,
            meter,
        )?;
        let document_roots = Rc::new(RefCell::new(document_root_entries));
        let pending_document_requests = Rc::new(RefCell::new(PendingDocumentRequests::default()));
        Ok(Self {
            source,
            package,
            maps,
            node_base_uris,
            expressions: RefCell::new(XPathCache::default()),
            pattern_matches: HashMap::new(),
            pattern_match_index_bytes: 0,
            generated_ids: Rc::new(RefCell::new(GeneratedIdCache::default())),
            id_index: Rc::new(RefCell::new(id_index)),
            key_index: Rc::new(RefCell::new(HashMap::new())),
            key_index_bytes: 0,
            key_declarations: Arc::from([]),
            key_name_indices: Arc::from([]),
            ready_key_indexes: Rc::new(RefCell::new(HashSet::new())),
            ready_key_index_bytes: 0,
            pending_dynamic_key_request: Rc::new(RefCell::new(None)),
            unparsed_entity_index: Rc::new(RefCell::new(unparsed_entity_index)),
            decimal_formats: Arc::from([]),
            global_names: Arc::new(HashSet::new()),
            stylesheet_functions: Arc::new(HashSet::new()),
            resolver,
            documents,
            document_cache_index_bytes,
            document_roots,
            pending_document_requests,
            document_uses: Cell::new(0),
            pending_dynamic_variables: HashSet::new(),
            pending_dynamic_variable_index_bytes: 0,
            pending_dynamic_variable_payload_bytes: 0,
            resource_identities,
            resource_documents: HashMap::new(),
            result_tree_fragments: HashMap::new(),
            result_tree_fragment_index_bytes: 0,
            node_base_uri_index_bytes,
            dynamic_evaluation_depth: 0,
            extension_path: Vec::new(),
            dynamic_evaluations_run: Vec::new(),
            extension_deferral: ExtensionDeferral::default(),
            process_xinclude: source_options.process_xinclude,
            whitespace: source_options.whitespace,
            clock: source_options
                .clock
                .map(|clock| Arc::new(OperationClock::new(clock)) as Arc<dyn Clock>),
        })
    }

    /// Shares the declarations of `stylesheet` the evaluation consults.
    pub(crate) fn initialize_xslt(&mut self, stylesheet: &super::compiler::Stylesheet) {
        self.decimal_formats = Arc::clone(&stylesheet.decimal_formats);
        self.global_names = Arc::clone(&stylesheet.global_names);
        self.stylesheet_functions = Arc::clone(&stylesheet.function_names);
        self.key_declarations = Arc::clone(&stylesheet.keys);
        self.key_name_indices = Arc::clone(&stylesheet.key_name_indices);
    }

    pub(crate) fn key_index_ready(&self, key_slot: usize, logical_root: NodeId) -> bool {
        let Some(document_index) = self
            .source
            .logical_roots()
            .iter()
            .position(|candidate| *candidate == logical_root)
        else {
            return false;
        };
        self.ready_key_indexes
            .borrow()
            .contains(&(key_slot, document_index))
    }

    pub(crate) fn finish_key_index(
        &mut self,
        key_slot: usize,
        logical_root: NodeId,
        meter: &mut Meter,
    ) -> Result<()> {
        let document_index = self
            .source
            .logical_roots()
            .iter()
            .position(|candidate| *candidate == logical_root)
            .ok_or_else(|| Error::Dynamic("key index has no logical document".into()))?;
        let mut ready = self.ready_key_indexes.borrow_mut();
        reserve_retained_hash_set_slot(&mut ready, meter, &mut self.ready_key_index_bytes)?;
        ready.insert((key_slot, document_index));
        drop(ready);
        clear_pattern_cache(
            &mut self.pattern_matches,
            &mut self.pattern_match_index_bytes,
            meter,
        );
        Ok(())
    }

    pub(crate) fn append_key_entry(
        &mut self,
        key_slot: usize,
        value: String,
        value_reservation: usize,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<()> {
        debug_assert_eq!(value_reservation, value.capacity());
        // A node the evaluator cannot see is never a key result.
        if self
            .maps
            .to_sxd(&self.source, self.package.as_document(), node)
            .is_none()
        {
            meter.release_owned_bytes(value_reservation);
            return Ok(());
        }
        let document_index = self
            .source
            .logical_root_for(node)
            .and_then(|root| {
                self.source
                    .logical_roots()
                    .iter()
                    .position(|candidate| *candidate == root)
            })
            .ok_or_else(|| Error::Dynamic("key node has no logical document".into()));
        let document_index = match document_index {
            Ok(document_index) => document_index,
            Err(error) => {
                meter.release_owned_bytes(value_reservation);
                return Err(error);
            }
        };
        let (path, path_reservation) = match self.key_entry_path(node, meter) {
            Ok(path) => path,
            Err(error) => {
                meter.release_owned_bytes(value_reservation);
                return Err(error);
            }
        };
        let result = (|| {
            meter.charge(BudgetKind::KeyEntries, 1)?;
            let mut index = self.key_index.borrow_mut();
            let group = (key_slot, document_index);
            if !index.contains_key(&group) {
                reserve_retained_hash_map_slot(&mut index, meter, &mut self.key_index_bytes)?;
            }
            let values = index.entry(group).or_default();
            if let Some(paths) = values.get_mut(value.as_str()) {
                reserve_retained_vec_slot(paths, meter)?;
                paths.push(path);
                // Duplicate values borrow the existing map key; only the new path survives.
                meter.release_owned_bytes(value_reservation);
            } else {
                reserve_retained_hash_map_slot(values, meter, &mut self.key_index_bytes)?;
                let mut paths = Vec::new();
                reserve_retained_vec_slot(&mut paths, meter)?;
                paths.push(path);
                values.insert(value, paths);
            }
            Ok(())
        })();
        if result.is_err() {
            meter.release_owned_bytes(value_reservation.saturating_add(path_reservation));
        }
        result
    }

    /// The retained path of a key entry, its bytes charged before it exists.
    fn key_entry_path(&self, node: &SourceNode, meter: &mut Meter) -> Result<(NodePath, usize)> {
        let stale = || Error::Dynamic("key node has no document path".into());
        let len = self
            .maps
            .path_len(&self.source, source_node_owner(node))
            .ok_or_else(stale)?;
        let bytes = NodeMaps::path_bytes_of(&self.source, node, len).ok_or_else(stale)?;
        meter.charge(BudgetKind::XPathOperations, len)?;
        meter.charge(BudgetKind::OwnedBytes, bytes)?;
        if let Some(path) = self.maps.path_of(&self.source, node, len) {
            Ok((path, bytes))
        } else {
            meter.release_owned_bytes(bytes);
            Err(stale())
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "XPath dynamic context and its budget/continuation state are independent inputs"
    )]
    pub(crate) fn evaluate(
        &mut self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<XPathValue> {
        // The session belongs to the expression evaluated at the top: a
        // dynamic evaluation nested in it has calls of its own expression,
        // and progress of its own, kept by the path of extension calls it
        // is the value of.
        let session = custom_calls.filter(|_| self.dynamic_evaluation_depth == 0);
        let nested = custom_calls.filter(|_| self.dynamic_evaluation_depth > 0);
        let mut progress = match (session, nested) {
            (Some(session), _) => session.take_progress(),
            (None, Some(nested)) => nested.enter_nested(&self.extension_path, meter),
            (None, None) => EvaluationProgress::default(),
        };
        let result = self.evaluate_reaching(
            expression,
            node,
            position,
            size,
            variables,
            meter,
            custom_calls,
            (&mut progress.reached, &mut progress.kept),
        );
        // A call the evaluation waits for is made and the expression run
        // again, whether it failed at the call or succeeded around it (a
        // dynamic evaluation gives an empty value for a call it waits for):
        // the values it built are kept for that run.
        match (session, nested) {
            (Some(session), _) if session.suspended() => {
                session.keep_progress(progress);
            }
            (Some(session), _) => {
                meter.release_owned_bytes(progress.owned_bytes());
                session.discard_nested(meter);
            }
            // A dynamic evaluation's progress outlives it: the expression it
            // is nested in may still run again for a later call, and then
            // re-enters it with the values it built.
            // The preparations it ran pushed and popped their calls, so the
            // path is the one it was entered at.
            (None, Some(nested)) => {
                let bytes = progress.owned_bytes();
                if let Err(error) = nested.keep_nested(&self.extension_path, progress, meter) {
                    meter.release_owned_bytes(bytes);
                    return Err(error);
                }
            }
            _ => meter.release_owned_bytes(progress.owned_bytes()),
        }
        result
    }

    /// Evaluates `expression` until it completes, preparing the deferred
    /// extension calls in `reached` (those the evaluation reached) eagerly.
    #[expect(
        clippy::too_many_arguments,
        reason = "XPath dynamic context and its budget/continuation state are independent inputs"
    )]
    fn evaluate_reaching(
        &mut self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
        (reached, kept): (&mut ReachedCalls, &mut Vec<Option<KeptExtensionValue>>),
    ) -> Result<XPathValue> {
        // A dynamic evaluation runs inside an attempt of the expression that
        // called it, so its attempts replay from where it was entered.
        let (entry, waiting) = match custom_calls {
            Some(custom_calls) if self.dynamic_evaluation_depth > 0 => {
                (custom_calls.replayed(), custom_calls.waiting())
            }
            _ => (0, None),
        };
        loop {
            if let Some(custom_calls) = custom_calls {
                custom_calls.begin_attempt(entry, waiting.clone());
            }
            let prepared = match self.prepare_extension_calls(
                expression,
                node,
                position,
                size,
                variables,
                meter,
                custom_calls,
                (reached, kept),
            ) {
                Ok(prepared) => prepared,
                // An extension argument stopped at a document() read not loaded
                // yet, or at a deferred call: it is loaded or marked reached,
                // and the arguments prepared again.
                Err(error) => {
                    if !self.resume_stopped_evaluation(reached, variables, meter, custom_calls)? {
                        return Err(error);
                    }
                    continue;
                }
            };
            let outcome = (|| {
                let (prepared_expression, augmented) = prepared.parts();
                let value = if let Some(name) = variable_reference_name(
                    trim_xml_whitespace(&prepared_expression.source),
                    &prepared_expression.namespaces,
                ) && let Some(Value::StoredExpression(source)) = augmented.get(&name)
                {
                    XPathValue::StoredExpression(source.clone())
                } else {
                    match self.evaluate_core(
                        prepared_expression,
                        node,
                        position,
                        size,
                        augmented,
                        meter,
                        custom_calls,
                    ) {
                        Ok(value) => value,
                        // A document() read not loaded yet, or a deferred
                        // extension call, stopped the evaluation; it is
                        // resumed below and evaluated again. Requests an
                        // evaluation queued before another error ended it are
                        // not a stop: that error is the outcome, and
                        // `execute_cached_xpath` already dropped them with the
                        // stop, so it is not resumed here.
                        Err(_)
                            if self.pending_document_requests.borrow().stopped
                                || self.extension_deferral.reached.get().is_some() =>
                        {
                            XPathValue::NodeSet(Vec::new())
                        }
                        Err(error) => return Err(error),
                    }
                };
                if self.resume_stopped_evaluation(reached, augmented, meter, custom_calls)? {
                    Ok(None)
                } else {
                    Ok(Some(value))
                }
            })();
            prepared.finish(kept, meter);
            if outcome.is_err() {
                *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
            }
            if let Some(value) = outcome? {
                return Ok(value);
            }
        }
    }

    /// Resumes an evaluation stopped at `document()` reads or at a deferred
    /// extension call: the reads are loaded and the call marked reached, and
    /// whether either happened, so the evaluation runs again. Inside an
    /// extension call the evaluation is not known to reach, nothing is read:
    /// the stop is passed to that call, which is deferred.
    fn resume_stopped_evaluation(
        &mut self,
        reached: &mut ReachedCalls,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<bool> {
        let call = self.extension_deferral.reached.take();
        if !self.pending_document_requests.borrow().stopped {
            // Queued by an evaluation another error ended, or that recovered
            // from its stop: nothing asks for these reads.
            *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
        }
        let reads = !self.pending_document_requests.borrow().items.is_empty();
        if call.is_none() && !reads {
            return Ok(false);
        }
        // A key() whose index is not built yet, or a variable a dynamic
        // evaluation named before it is initialized, gave an empty result in
        // its place, so what this attempt reached after it is provisional:
        // nothing it asked for is read. The runtime builds the index or
        // initializes the variable and evaluates the expression again, which
        // asks for what it actually reaches.
        // A stylesheet function call a dynamic evaluation suspended at gave
        // an empty result in its place in the same way.
        if self.pending_dynamic_key_request.borrow().is_some()
            || !self.pending_dynamic_variables.is_empty()
            || custom_calls.is_some_and(CustomCallSession::suspended)
        {
            *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
            return Ok(false);
        }
        if self.extension_deferral.unreached.get() > 0 {
            *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
            self.extension_deferral.stopped.set(true);
            return Err(document_read_stopped());
        }
        if let Some(call) = call {
            if reached.contains(call) {
                return Err(Error::Dynamic(
                    "a reached extension call was deferred again".into(),
                ));
            }
            reached.insert(call, meter)?;
        }
        let loaded = self.load_pending_documents(variables, meter);
        if loaded.is_err() {
            *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
        }
        loaded?;
        Ok(true)
    }

    /// Whether a dynamic expression's error yields its empty result. A stop
    /// at a read inside an unreached extension call is not an error of the
    /// expression: it defers the call.
    fn recovers_from(&self, error: &Error) -> bool {
        !self.extension_deferral.stopped.get() && dynamic_expression_error_is_recoverable(error)
    }

    /// Loads the `document()` reads an evaluation stopped at; whether any was
    /// pending, so the evaluation runs again with them.
    fn load_pending_documents(
        &mut self,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
    ) -> Result<bool> {
        let requested = std::mem::take(&mut *self.pending_document_requests.borrow_mut());
        if requested.items.is_empty() {
            return Ok(false);
        }
        let requested_owned_bytes = requested.retained_owned_bytes();
        meter.charge(BudgetKind::OwnedBytes, requested_owned_bytes)?;
        // The requests in the order the evaluation reached them, listed
        // beside the queue's table while they are taken out of it.
        let ordered_owned_bytes = requested
            .items
            .len()
            .saturating_mul(std::mem::size_of::<(DocumentRequest, usize)>());
        if let Err(error) = meter.charge(BudgetKind::OwnedBytes, ordered_owned_bytes) {
            meter.release_owned_bytes(requested_owned_bytes);
            return Err(error);
        }
        let table_owned_bytes =
            retained_hash_storage::<(DocumentRequest, usize)>(requested.items.capacity());
        let mut ordered: Vec<(DocumentRequest, usize)> = requested.items.into_iter().collect();
        // The queue's table is gone once its requests are listed: its room
        // goes back before the resolver is offered what the workspace has.
        meter.release_owned_bytes(table_owned_bytes);
        ordered.sort_unstable_by_key(|&(_, place)| place);
        let prepared_count = self.documents.len();
        let prepared = self.prepare_document_requests(
            ordered.into_iter().map(|(request, _)| request),
            variables,
            meter,
        );
        meter.release_owned_bytes(ordered_owned_bytes);
        meter.release_owned_bytes(requested_owned_bytes - table_owned_bytes);
        prepared?;
        if self.documents.len() == prepared_count {
            return Err(Error::Dynamic(
                "document() resolution made no progress".into(),
            ));
        }
        Ok(true)
    }

    pub(crate) fn document_order(&self, mut nodes: Vec<SourceNode>) -> Vec<SourceNode> {
        nodes.sort_by_key(|node| self.maps.order(&self.source, node));
        nodes.dedup();
        nodes
    }

    pub(crate) fn take_custom_function_call(
        &self,
        session: &CustomCallSession,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
    ) -> Result<Option<CustomFunctionCall>> {
        let pending = {
            let mut state = session.state.borrow_mut();
            let pending = state.pending.take();
            if let Some(pending) = pending.as_ref() {
                let retained = pending.owned_bytes();
                meter.charge(BudgetKind::OwnedBytes, retained)?;
                state.retained_bytes = state.retained_bytes.saturating_add(retained);
            }
            state.last_requested.clone_from(&pending);
            pending
        };
        pending
            .map(|pending| {
                let node = NodeMaps::source_of_path(&self.source, &pending.node, meter)?
                    .ok_or_else(|| Error::Dynamic("stylesheet function context is stale".into()))?;
                let arguments = pending
                    .arguments
                    .iter()
                    .map(|argument| {
                        self.project_deferred_value(argument, session, variables, meter)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(CustomFunctionCall {
                    name: pending.name.clone(),
                    node,
                    position: pending.position,
                    size: pending.size,
                    arguments,
                })
            })
            .transpose()
    }

    pub(crate) fn complete_custom_function_call(
        &self,
        session: &CustomCallSession,
        value: Value,
        meter: &mut Meter,
    ) -> Result<()> {
        let retained = self.deferred_public_value_size(&value)?;
        meter.charge(BudgetKind::OwnedBytes, retained)?;
        let (result, fragment) = match self.defer_public_value(value) {
            Ok(value) => value,
            Err(error) => {
                meter.release_owned_bytes(retained);
                return Err(error);
            }
        };
        let mut state = session.state.borrow_mut();
        let Some(call) = state.last_requested.take() else {
            meter.release_owned_bytes(retained);
            return Err(Error::Dynamic(
                "stylesheet function continuation is missing".into(),
            ));
        };
        if let Err(error) = state.reserve_completed_slot(meter) {
            meter.release_owned_bytes(retained);
            return Err(error);
        }
        state.retained_bytes = state.retained_bytes.saturating_add(retained);
        state.completed.push(CompletedCustomCall {
            call,
            result,
            fragment,
            replayed: None,
        });
        Ok(())
    }

    fn deferred_public_value_size(&self, value: &Value) -> Result<usize> {
        let payload = match value {
            Value::Boolean(_) | Value::Number(_) => 0,
            Value::String(value) | Value::StoredExpression(value) => value.capacity(),
            Value::NodeSet(nodes) => nodes.iter().try_fold(0usize, |total, node| {
                let path = self.maps.path(&self.source, node).ok_or_else(|| {
                    Error::Dynamic("stylesheet function result node is stale".into())
                })?;
                Ok::<_, Error>(total.saturating_add(path.owned_bytes()))
            })?,
            Value::ResultTreeFragment(document) => {
                let mut string_bytes = 0usize;
                document.visit_string_value(document.root(), |value| {
                    string_bytes = string_bytes.saturating_add(value.len());
                });
                std::mem::size_of::<Arc<Document>>().saturating_add(string_bytes)
            }
        };
        Ok(std::mem::size_of::<DeferredXPathValue>().saturating_add(payload))
    }

    fn project_deferred_value(
        &self,
        value: &DeferredXPathValue,
        session: &CustomCallSession,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
    ) -> Result<Value> {
        Ok(match value {
            DeferredXPathValue::Boolean(value) => Value::Boolean(*value),
            DeferredXPathValue::Number(bits) => Value::Number(f64::from_bits(*bits)),
            DeferredXPathValue::String(value) => Value::String(value.clone()),
            DeferredXPathValue::NodeSet(paths) => Value::NodeSet(
                paths
                    .iter()
                    .map(|path| {
                        NodeMaps::source_of_path(&self.source, path, meter)?.ok_or_else(|| {
                            Error::Dynamic("stylesheet function argument node is stale".into())
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            DeferredXPathValue::ResultTreeFragment { identity, .. } => variables
                .result_tree_fragment(*identity)
                .or_else(|| session.fragment(*identity))
                .map(Value::ResultTreeFragment)
                .ok_or_else(|| Error::Dynamic("stale result-tree-fragment identity".into()))?,
        })
    }

    fn defer_public_value(
        &self,
        value: Value,
    ) -> Result<(DeferredXPathValue, Option<Arc<Document>>)> {
        Ok(match value {
            Value::Boolean(value) => (DeferredXPathValue::Boolean(value), None),
            Value::Number(value) => (DeferredXPathValue::Number(value.to_bits()), None),
            Value::String(value) | Value::StoredExpression(value) => {
                (DeferredXPathValue::String(value), None)
            }
            Value::NodeSet(nodes) => (
                DeferredXPathValue::NodeSet(
                    nodes
                        .iter()
                        .map(|node| {
                            self.maps.path(&self.source, node).ok_or_else(|| {
                                Error::Dynamic("stylesheet function result node is stale".into())
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                ),
                None,
            ),
            Value::ResultTreeFragment(document) => {
                let deferred = DeferredXPathValue::ResultTreeFragment {
                    identity: result_tree_fragment_handle(&document),
                    value: Arc::new(document.string_value(document.root())),
                };
                (deferred, Some(document))
            }
        })
    }

    fn import_result_tree_fragment(
        &mut self,
        fragment: &Arc<Document>,
        meter: &mut Meter,
    ) -> Result<SourceNode> {
        let identity = result_tree_fragment_handle(fragment);
        if let Some((root, _owner)) = self.result_tree_fragments.get(&identity) {
            return Ok(root.clone());
        }
        let root = self.import_document(fragment, meter)?;
        reserve_retained_hash_map_slot(
            &mut self.result_tree_fragments,
            meter,
            &mut self.result_tree_fragment_index_bytes,
        )?;
        // The adapter handle is the Arc allocation address. Keep that allocation alive for as
        // long as its imported projection is cached so the allocator cannot recycle the handle
        // for a different fragment during this execution.
        self.result_tree_fragments
            .insert(identity, (root.clone(), Arc::clone(fragment)));
        Ok(root)
    }

    fn import_document(&mut self, document: &Document, meter: &mut Meter) -> Result<SourceNode> {
        meter.charge(BudgetKind::OwnedBytes, semantic_projection_size(document))?;
        let first_new_node = self.source.nodes().len();
        let logical_root = self.source.import(document);
        let sxd_document = self.package.as_document();
        let documents = sxd_document
            .root()
            .children()
            .into_iter()
            .find_map(sxd_document_no_unsafe::dom::ChildOfRoot::element)
            .ok_or_else(|| Error::Dynamic("semantic projection root is missing".into()))?;
        project_logical_root(
            &self.source,
            logical_root,
            sxd_document,
            documents,
            &mut self.maps.slots,
            meter,
        )?;
        self.maps.extend(&self.source, first_new_node, meter)?;
        extend_id_index(
            &self.source,
            &self.maps,
            first_new_node,
            &mut self.id_index.borrow_mut(),
            meter,
        )?;
        append_unparsed_entity_document(
            &self.source,
            logical_root,
            &mut self.unparsed_entity_index.borrow_mut(),
            meter,
        )?;
        extend_node_base_uri_entries(
            &self.source,
            &self.maps,
            first_new_node,
            &mut self.node_base_uris.borrow_mut(),
            &mut self.node_base_uri_index_bytes,
            meter,
        )?;
        // Pattern results are keyed by logical root. Importing a separate document adds a
        // new root but cannot change the nodes selected in roots that were already projected.
        // Retaining those entries avoids re-running every complex template pattern whenever
        // document() lazily imports another resource.
        let root = SourceNode::Node(logical_root);
        let logical_document = self.source.logical_roots().len() - 1;
        let empty_uri = DocumentRequest::relative_to(
            String::new(),
            source_base_uri(&self.source, &root),
            Some(EmptyDocumentId::Logical(logical_document)),
        );
        self.cache_document(empty_uri, vec![root.clone()], None, meter)?;
        Ok(root)
    }

    fn cache_document(
        &mut self,
        request: DocumentRequest,
        nodes: Vec<SourceNode>,
        identity: Option<&Arc<ResourceIdentity>>,
        meter: &mut Meter,
    ) -> Result<()> {
        if self.documents.contains_key(&request) {
            return Ok(());
        }
        charge_document_cache_keys(&request, meter)?;
        reserve_retained_hash_map_slot(
            &mut self.documents,
            meter,
            &mut self.document_cache_index_bytes.documents,
        )?;
        reserve_retained_hash_map_slot(
            &mut self.document_roots.borrow_mut(),
            meter,
            &mut self.document_cache_index_bytes.roots,
        )?;
        meter.charge(
            BudgetKind::OwnedBytes,
            nodes
                .capacity()
                .saturating_mul(std::mem::size_of::<SourceNode>()),
        )?;
        let mut roots = Vec::new();
        let mut roots_index_bytes = 0;
        for node in &nodes {
            let Some(path) = self.maps.path(&self.source, node) else {
                continue;
            };
            reserve_temporary_vec_slot(&mut roots, meter, &mut roots_index_bytes)?;
            meter.charge(BudgetKind::OwnedBytes, path.owned_bytes())?;
            roots.push(path);
        }
        self.document_roots.borrow_mut().insert(
            request.clone(),
            CachedDocumentRoots {
                paths: roots,
                identity: identity.map(Arc::clone),
            },
        );
        self.documents.insert(request, nodes);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "extension preparation preserves the complete XPath dynamic context"
    )]
    fn prepare_extension_calls<'a>(
        &mut self,
        expression: &'a Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &'a dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
        (reached, kept): (&ReachedCalls, &mut Vec<Option<KeptExtensionValue>>),
    ) -> Result<PreparedExtensionCalls<'a>> {
        let mut reserved_owned_bytes = 0usize;
        let prepared = self.prepare_extension_calls_inner(
            expression,
            node,
            position,
            size,
            variables,
            meter,
            custom_calls,
            (reached, kept),
            &mut reserved_owned_bytes,
        );
        if prepared.is_err() {
            meter.release_owned_bytes(reserved_owned_bytes);
        }
        prepared
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "extension preparation also tracks temporary storage for fail-closed cleanup"
    )]
    #[expect(
        clippy::expect_used,
        reason = "the generated extension namespace is appended before calls are rewritten into it"
    )]
    fn prepare_extension_calls_inner<'a>(
        &mut self,
        expression: &'a Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &'a dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
        (reached, kept): (&ReachedCalls, &mut Vec<Option<KeptExtensionValue>>),
        reserved_owned_bytes: &mut usize,
    ) -> Result<PreparedExtensionCalls<'a>> {
        if innermost_namespaced_call(
            &expression.source,
            &expression.namespaces,
            is_prepared_extension_call,
        )
        .is_none()
        {
            return Ok(PreparedExtensionCalls::Borrowed {
                expression,
                variables,
            });
        }
        let (prepared_expression, mut source) =
            prepare_extension_expression(expression, meter, reserved_owned_bytes)?;
        let expression = &prepared_expression;
        let (extension_prefix, extension_namespace) = expression
            .namespaces
            .last()
            .map(|(prefix, namespace)| (prefix.as_str(), namespace.as_str()))
            .expect("generated extension namespace was appended");
        let mut augmented = VariableOverlay::new(variables);
        let mut stored_expressions = HashSet::new();
        let mut attempt_kept = Vec::new();
        let mut variable_index = 0usize;
        while let Some(call) =
            innermost_namespaced_call(&source, &expression.namespaces, is_prepared_extension_call)
        {
            let kind = prepared_extension_kind(&call);
            let is_stored_expression = matches!(kind, ExtensionCallKind::SaxonExpression);
            let index = variable_index;
            variable_index += 1;
            let local = format!("value{index}");
            let name = ExpandedName::new(Some(extension_namespace), local.clone());
            // Calls are numbered in preparation order, which every attempt
            // over the same expression repeats, so an earlier attempt's
            // completed value is this call's.
            // A kept value whose stylesheet function calls another occurrence
            // already replayed is prepared again, so each occurrence runs.
            let reused = reuse_kept(kept, index, custom_calls, (meter, reserved_owned_bytes))?;
            let (value, custom_replayed, keepable) = if let Some(reused) = reused {
                (reused.value, reused.custom_calls, true)
            } else {
                let evaluation = ExtensionEvaluation {
                    expression,
                    node,
                    position,
                    size,
                    variables: &augmented,
                    custom_calls,
                };
                let start = custom_calls.map(|calls| (calls.replayed(), calls.waiting()));
                match self.prepare_extension_call_at(
                    index,
                    (kind, &call),
                    &evaluation,
                    &stored_expressions,
                    (meter, reserved_owned_bytes),
                    !reached.contains(index),
                ) {
                    Ok(Some(prepared)) => prepared,
                    // Deferred until the evaluation reaches it, which
                    // makes its calls then.
                    Ok(None) => {
                        if let (Some(custom_calls), Some((start, waiting))) = (custom_calls, start)
                        {
                            custom_calls.defer_from(start, waiting);
                        }
                        source.replace_range(
                            call.start..call.end,
                            &format!("{extension_prefix}:{DEFERRED_EXTENSION_CALL}('{index}')"),
                        );
                        continue;
                    }
                    // The values completed before the stop are kept for
                    // the attempt after the read.
                    Err(error) => {
                        augmented.keep(attempt_kept, kept, meter);
                        return Err(error);
                    }
                }
            };
            if keepable {
                while kept.len() <= index {
                    reserve_retained_vec_slot(kept, meter)?;
                    kept.push(None);
                }
                KeptCall {
                    index,
                    name: name.clone(),
                    custom_calls: custom_replayed,
                }
                .record(&mut attempt_kept, (meter, reserved_owned_bytes))?;
            }
            augmented.insert(name.clone(), value);
            if is_stored_expression {
                stored_expressions.insert(name);
            }
            source.replace_range(
                call.start..call.end,
                &format!("${extension_prefix}:{local}"),
            );
        }
        let rewritten = expression.derived(source);
        Ok(PreparedExtensionCalls::Rewritten {
            expression: rewritten,
            variables: augmented,
            reserved_owned_bytes: *reserved_owned_bytes,
            kept: attempt_kept,
        })
    }

    /// [`Self::prepare_extension_call`] for the call numbered `index` in its
    /// expression's preparation order, which names a dynamic evaluation it
    /// runs ([`Self::extension_path`]) the same in every attempt.
    fn prepare_extension_call_at(
        &mut self,
        index: usize,
        call: (ExtensionCallKind, &super::expression::FunctionCall),
        evaluation: &ExtensionEvaluation<'_>,
        stored_expressions: &HashSet<ExpandedName>,
        budget: (&mut Meter, &mut usize),
        unreached: bool,
    ) -> Result<Option<(Value, Range<usize>, bool)>> {
        self.extension_path.push(index);
        self.dynamic_evaluations_run.push(0);
        let prepared =
            self.prepare_extension_call(call, evaluation, stored_expressions, budget, unreached);
        self.dynamic_evaluations_run.pop();
        self.extension_path.pop();
        prepared
    }

    /// Prepares an extension call `unreached` or not by the evaluation yet:
    /// its value, the stylesheet function calls the preparation replayed, and
    /// whether a later attempt may reuse the value; `None` when the call
    /// stopped at a read the evaluation may never need and is deferred.
    fn prepare_extension_call(
        &mut self,
        (kind, call): (ExtensionCallKind, &super::expression::FunctionCall),
        evaluation: &ExtensionEvaluation<'_>,
        stored_expressions: &HashSet<ExpandedName>,
        (meter, reserved_owned_bytes): (&mut Meter, &mut usize),
        unreached: bool,
    ) -> Result<Option<(Value, Range<usize>, bool)>> {
        if unreached {
            self.extension_deferral
                .unreached
                .set(self.extension_deferral.unreached.get() + 1);
        }
        let custom_calls = evaluation.custom_calls;
        let replayed = custom_calls.map_or(0, CustomCallSession::replayed);
        let reserved = *reserved_owned_bytes;
        let document_uses = self.document_uses.get();
        // A call an earlier dyn:map row left waiting is not this
        // preparation's stop: only a call stopping during it defers it.
        let stops = custom_calls.map_or(0, CustomCallSession::stops);
        let stopped = || custom_calls.is_some_and(|calls| calls.stops() != stops);
        // An unreached call replaying a completed stylesheet function call
        // would take a record a reached occurrence may need, and build a
        // value that is dropped when the call is deferred: its calls suspend
        // it instead, before the value is built.
        let withheld = custom_calls
            .filter(|_| unreached)
            .map(CustomCallSession::withhold_replays);
        let value = self.prepare_extension_value(
            kind,
            call,
            evaluation,
            stored_expressions,
            meter,
            reserved_owned_bytes,
        );
        if let (Some(custom_calls), Some(withheld)) = (custom_calls, withheld) {
            custom_calls.restore_replays(withheld);
        }
        if unreached {
            self.extension_deferral
                .unreached
                .set(self.extension_deferral.unreached.get() - 1);
        }
        let value = match value {
            // A suspended call whose stop the value recovered from (a
            // dyn:evaluate() giving its empty result) leaves the value
            // provisional: deferred like the stop itself.
            Ok(_) if unreached && stopped() => {
                return Ok(None);
            }
            Ok(value) => value,
            // A stop at a read, or at a stylesheet function call, the
            // evaluation may never need defers the call: it reads and calls
            // nothing until the evaluation reaches it.
            Err(_)
                if unreached
                    && (self
                        .extension_deferral
                        .take_stop(&self.pending_document_requests)
                        || stopped()) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // A value holding storage reserved for this attempt, computed over a
        // key() index, variable or stylesheet function still pending, or
        // derived from a document() resource, is prepared again: a reused
        // value would skip the resource's authorization for that use.
        let keepable = !matches!(kind, ExtensionCallKind::SaxonExpression)
            && *reserved_owned_bytes == reserved
            && self.document_uses.get() == document_uses
            && self.pending_dynamic_key_request.borrow().is_none()
            && self.pending_dynamic_variables.is_empty()
            && !custom_calls.is_some_and(CustomCallSession::suspended);
        let replays = match custom_calls {
            Some(custom_calls) if keepable => custom_calls.keep_replays(replayed, meter)?,
            _ => 0..0,
        };
        Ok(Some((value, replays, keepable)))
    }

    fn prepare_extension_value(
        &mut self,
        kind: ExtensionCallKind,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        stored_expressions: &HashSet<ExpandedName>,
        meter: &mut Meter,
        reserved_owned_bytes: &mut usize,
    ) -> Result<Value> {
        match kind {
            ExtensionCallKind::NodeSet => self.prepare_extension_node_set(call, evaluation, meter),
            ExtensionCallKind::ObjectType => {
                self.prepare_extension_object_type(call, evaluation, stored_expressions, meter)
            }
            ExtensionCallKind::Split | ExtensionCallKind::Tokenize => {
                self.prepare_extension_tokens(call, evaluation, kind, meter)
            }
            ExtensionCallKind::Replace => self.prepare_extension_replace(call, evaluation, meter),
            ExtensionCallKind::DynamicEvaluate | ExtensionCallKind::SaxonEvaluate => {
                self.prepare_extension_dynamic(call, evaluation, kind, meter)
            }
            ExtensionCallKind::SaxonExpression => self.prepare_extension_stored_expression(
                call,
                evaluation,
                meter,
                reserved_owned_bytes,
            ),
            ExtensionCallKind::SaxonEval => {
                self.prepare_extension_stored_evaluation(call, evaluation, meter)
            }
            ExtensionCallKind::SaxonLineNumber => {
                self.prepare_extension_line_number(call, evaluation, meter)
            }
            ExtensionCallKind::DynamicMap => {
                self.prepare_extension_dynamic_map(call, evaluation, meter, reserved_owned_bytes)
            }
        }
    }

    fn prepare_extension_node_set(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation {
            expression,
            variables: augmented,
            ..
        } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic(
                    "exsl:node-set() requires one argument".into(),
                ));
            }
            let argument = trim_xml_whitespace(&call.arguments[0]);
            if let Some(name) = variable_reference_name(argument, &expression.namespaces)
                && let Some(Value::ResultTreeFragment(fragment)) = augmented.get(&name)
            {
                let fragment = fragment.clone();
                let root = self.import_result_tree_fragment(&fragment, meter)?;
                Value::NodeSet(Self::singleton(&root, true, meter)?)
            } else {
                let value = evaluation.evaluate(self, &expression.derived(argument), meter)?;
                match value {
                    XPathValue::NodeSet(nodes) => Value::NodeSet(nodes),
                    value => {
                        let (text, text_bytes) = value.into_temporary_string(self, meter)?;
                        let fragment = text_document(&text, meter);
                        drop(text);
                        meter.release_owned_bytes(text_bytes);
                        let fragment = fragment?;
                        let root = self.import_document(&fragment, meter)?;
                        let nodes = self.children(&root, meter)?;
                        Value::NodeSet(nodes)
                    }
                }
            }
        })
    }

    fn prepare_extension_object_type(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        stored_expressions: &HashSet<ExpandedName>,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation {
            expression,
            variables: augmented,
            ..
        } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic(
                    "exsl:object-type() requires one argument".into(),
                ));
            }
            let argument = trim_xml_whitespace(&call.arguments[0]);
            let declared_name = variable_reference_name(argument, &expression.namespaces);
            let declared = declared_name.as_ref().and_then(|name| augmented.get(name));
            let object_type = if declared_name.as_ref().is_some_and(|name| {
                stored_expressions.contains(name)
                    || matches!(augmented.get(name), Some(Value::StoredExpression(_)))
            }) {
                "external"
            } else {
                match declared {
                    Some(Value::ResultTreeFragment(_)) => "RTF",
                    Some(Value::NodeSet(_)) => "node-set",
                    Some(Value::Boolean(_)) => "boolean",
                    Some(Value::Number(_)) => "number",
                    Some(Value::String(_)) => "string",
                    Some(Value::StoredExpression(_)) => "external",
                    None => {
                        match evaluation.evaluate(self, &expression.derived(argument), meter)? {
                            XPathValue::NodeSet(_) => "node-set",
                            XPathValue::ResultTreeFragment(_) => "RTF",
                            XPathValue::Boolean(_) => "boolean",
                            XPathValue::Number(_) => "number",
                            XPathValue::String(_) => "string",
                            XPathValue::StoredExpression(_) => "external",
                        }
                    }
                }
            };
            Value::String(object_type.into())
        })
    }

    fn prepare_extension_tokens(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        kind: ExtensionCallKind,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation { expression, .. } = *evaluation;
        Ok({
            if !(1..=2).contains(&call.arguments.len()) {
                return Err(Error::Dynamic(format!(
                    "{}() requires one or two arguments",
                    call.display_name
                )));
            }
            let input = evaluation
                .evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?
                .into_temporary_string(self, meter)?;
            let delimiter = if let Some(argument) = call.arguments.get(1) {
                // The delimiter's evaluation may stop at a read and resume:
                // either way the input's storage is given back on failure.
                match evaluation
                    .evaluate(self, &expression.derived(argument.clone()), meter)
                    .and_then(|value| value.into_temporary_string(self, meter))
                {
                    Ok((value, reserved)) => (Cow::Owned(value), reserved),
                    Err(error) => {
                        meter.release_owned_bytes(input.1);
                        return Err(error);
                    }
                }
            } else {
                // EXSLT gives tokenize() all four XML whitespace delimiters by default,
                // while split() defaults to one space character:
                // https://exslt.github.io/str/functions/tokenize/index.html
                (
                    Cow::Borrowed(match kind {
                        ExtensionCallKind::Tokenize => " \t\r\n",
                        ExtensionCallKind::Split => " ",
                        _ => unreachable!(),
                    }),
                    0,
                )
            };
            let nodes = (|| {
                let fragment = token_document(&input.0, &delimiter.0, kind, meter)?;
                let root = self.import_document(&fragment, meter)?;
                self.children(&root, meter)
            })();
            debug_assert!(input.1.checked_add(delimiter.1).is_some());
            meter.release_owned_bytes(input.1 + delimiter.1);
            let nodes = nodes?;
            Value::NodeSet(nodes)
        })
    }

    fn prepare_extension_replace(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation { expression, .. } = *evaluation;
        Ok({
            if call.arguments.len() != 3 {
                return Err(Error::Dynamic(
                    "str:replace() requires three arguments".into(),
                ));
            }
            let (input, input_owned_bytes) = evaluation
                .evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?
                .into_temporary_string(self, meter)?;
            let searches = match evaluation.evaluate_strings(
                self,
                &expression.derived(call.arguments[1].clone()),
                meter,
            ) {
                Ok(searches) => searches,
                Err(error) => {
                    meter.release_owned_bytes(input_owned_bytes);
                    return Err(error);
                }
            };
            let replacements = match evaluation.evaluate_strings(
                self,
                &expression.derived(call.arguments[2].clone()),
                meter,
            ) {
                Ok(replacements) => replacements,
                Err(error) => {
                    meter.release_owned_bytes(input_owned_bytes);
                    searches.release(meter);
                    return Err(error);
                }
            };
            // libxslt implements the earlier str:replace contract by converting each
            // replacement node to its XPath string-value. The current EXSLT text instead
            // specifies node copies; preserving libxslt behavior is required for drop-in
            // compatibility. https://exslt.github.io/str/functions/replace/index.html
            let replaced =
                replace_exslt_string(&input, &searches.values, &replacements.values, meter);
            meter.release_owned_bytes(input_owned_bytes);
            searches.release(meter);
            replacements.release(meter);
            let replaced = replaced?;
            let fragment = text_document(&replaced, meter);
            meter.release_owned_bytes(replaced.len());
            let fragment = fragment?;
            let root = self.import_document(&fragment, meter)?;
            let nodes = self.children(&root, meter)?;
            Value::NodeSet(nodes)
        })
    }

    fn prepare_extension_dynamic(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        kind: ExtensionCallKind,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation {
            expression,
            variables: augmented,
            ..
        } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic(format!(
                    "{}() requires one argument",
                    call.display_name
                )));
            }
            let (dynamic_source, dynamic_source_bytes) = evaluation
                .evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?
                .into_fully_metered_temporary_string(self, meter)?;
            let result = if dynamic_source.is_empty() {
                Ok(Value::NodeSet(Vec::new()))
            } else {
                let dynamic_expression = expression.derived(dynamic_source);
                for name in dynamic_expression.variable_references.iter() {
                    // A name bound nowhere is no variable the runtime can
                    // initialize: the evaluation fails on it, and nothing
                    // waits for it.
                    if augmented.get(name).is_some()
                        || self.pending_dynamic_variables.contains(name)
                        || !self.global_names.contains(name)
                    {
                        continue;
                    }
                    let payload_bytes = expanded_name_owned_bytes(name);
                    meter.charge(BudgetKind::OwnedBytes, payload_bytes)?;
                    if let Err(error) = reserve_retained_hash_set_slot(
                        &mut self.pending_dynamic_variables,
                        meter,
                        &mut self.pending_dynamic_variable_index_bytes,
                    ) {
                        meter.release_owned_bytes(payload_bytes);
                        return Err(error);
                    }
                    self.pending_dynamic_variables.insert(name.clone());
                    self.pending_dynamic_variable_payload_bytes = self
                        .pending_dynamic_variable_payload_bytes
                        .saturating_add(payload_bytes);
                }
                match evaluation.evaluate_dynamic(self, &dynamic_expression, meter) {
                    Ok(value) => Ok(xpath_value_to_public(value)),
                    Err(error)
                        if kind == ExtensionCallKind::DynamicEvaluate
                            && self.recovers_from(&error) =>
                    {
                        Ok(Value::NodeSet(Vec::new()))
                    }
                    Err(error) => Err(error),
                }
            };
            meter.release_owned_bytes(dynamic_source_bytes);
            result?
        })
    }

    fn prepare_extension_stored_expression(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
        reserved_owned_bytes: &mut usize,
    ) -> Result<Value> {
        let ExtensionEvaluation { expression, .. } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic(
                    "saxon:expression() requires one argument".into(),
                ));
            }
            let (stored, stored_bytes) = evaluation
                .evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?
                .into_fully_metered_temporary_string(self, meter)?;
            *reserved_owned_bytes = reserved_owned_bytes.saturating_add(stored_bytes);
            validate_dynamic_expression(&stored, &expression.namespaces)?;
            Value::StoredExpression(stored)
        })
    }

    fn prepare_extension_stored_evaluation(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation {
            expression,
            variables: augmented,
            ..
        } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic("saxon:eval() requires one argument".into()));
            }
            let argument = trim_xml_whitespace(&call.arguments[0]);
            let Some(name) = variable_reference_name(argument, &expression.namespaces) else {
                // A stored expression whose preparation stopped at a read was
                // deferred; saxon:eval needs it, so the evaluation reaches it
                // here and prepares it before this call runs again.
                if let Some(index) = deferred_call_index(argument, &expression.namespaces) {
                    self.extension_deferral.reached.set(Some(index));
                    return Err(Error::Dynamic("deferred extension call reached".into()));
                }
                return Err(Error::Dynamic(
                    "saxon:eval() requires a stored expression".into(),
                ));
            };
            let Some(Value::StoredExpression(dynamic_source)) = augmented.get(&name) else {
                return Err(Error::Dynamic("stored XPath expression is missing".into()));
            };
            xpath_value_to_public(evaluation.evaluate_dynamic(
                self,
                &expression.derived(dynamic_source.clone()),
                meter,
            )?)
        })
    }

    fn prepare_extension_line_number(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
    ) -> Result<Value> {
        let ExtensionEvaluation { expression, .. } = *evaluation;
        Ok({
            if call.arguments.len() != 1 {
                return Err(Error::Dynamic(
                    "saxon:line-number() requires one argument".into(),
                ));
            }
            let value =
                evaluation.evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?;
            let line = match value {
                XPathValue::NodeSet(nodes) => nodes
                    .first()
                    .and_then(|node| self.source.source_line(node))
                    .unwrap_or(0),
                _ => 0,
            };
            Value::Number(super::number::size(line))
        })
    }

    fn prepare_extension_dynamic_map(
        &mut self,
        call: &super::expression::FunctionCall,
        evaluation: &ExtensionEvaluation<'_>,
        meter: &mut Meter,
        reserved_owned_bytes: &mut usize,
    ) -> Result<Value> {
        let ExtensionEvaluation {
            expression,
            variables: augmented,
            custom_calls,
            ..
        } = *evaluation;
        Ok({
            if call.arguments.len() != 2 {
                return Err(Error::Dynamic("dyn:map() requires two arguments".into()));
            }
            let XPathValue::NodeSet(nodes) =
                evaluation.evaluate(self, &expression.derived(call.arguments[0].clone()), meter)?
            else {
                return Err(Error::Dynamic("dyn:map() requires a node-set".into()));
            };
            let (dynamic_source, dynamic_source_bytes) = evaluation
                .evaluate(self, &expression.derived(call.arguments[1].clone()), meter)?
                .into_fully_metered_temporary_string(self, meter)?;
            *reserved_owned_bytes = reserved_owned_bytes.saturating_add(dynamic_source_bytes);
            let dynamic_expression = expression.derived(dynamic_source);
            let nodes = self.document_order(nodes);
            let mut result_nodes = Vec::new();
            let mut scalars = Vec::new();
            let total = nodes.len();
            for (index, mapped_node) in nodes.iter().enumerate() {
                let value = match self.evaluate_dynamic(
                    &dynamic_expression,
                    mapped_node,
                    index + 1,
                    total,
                    augmented,
                    meter,
                    custom_calls,
                ) {
                    Ok(value) => value,
                    Err(error) if self.recovers_from(&error) => {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match value {
                    XPathValue::NodeSet(nodes) => {
                        for node in nodes {
                            reserve_temporary_vec_slot(
                                &mut result_nodes,
                                meter,
                                reserved_owned_bytes,
                            )?;
                            result_nodes.push(node);
                        }
                    }
                    value => {
                        let kind = match value {
                            XPathValue::Boolean(_) => "boolean",
                            XPathValue::Number(_) => "number",
                            XPathValue::String(_)
                            | XPathValue::StoredExpression(_)
                            | XPathValue::ResultTreeFragment(_) => "string",
                            XPathValue::NodeSet(_) => unreachable!(),
                        };
                        reserve_temporary_vec_slot(&mut scalars, meter, reserved_owned_bytes)?;
                        let (value, value_bytes) =
                            value.into_fully_metered_temporary_string(self, meter)?;
                        *reserved_owned_bytes = reserved_owned_bytes.saturating_add(value_bytes);
                        scalars.push((kind, value));
                    }
                }
            }
            if !scalars.is_empty() {
                let (fragment, fragment_owned_bytes) = dynamic_map_document(&scalars, meter)?;
                let imported = self.import_document(&fragment, meter);
                meter.release_owned_bytes(fragment_owned_bytes);
                let root = imported?;
                if let SourceNode::Node(root) = root
                    && let Some(root) = self.source.node(root)
                {
                    for child in root.children.iter().copied() {
                        reserve_temporary_vec_slot(&mut result_nodes, meter, reserved_owned_bytes)?;
                        result_nodes.push(SourceNode::Node(child));
                    }
                }
            }
            Value::NodeSet(self.document_order(result_nodes))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "extension arguments preserve the complete XPath dynamic context"
    )]
    fn evaluate_extension_strings(
        &self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<TemporaryStrings> {
        let value = self.evaluate_core(
            expression,
            node,
            position,
            size,
            variables,
            meter,
            custom_calls,
        )?;
        let mut values = Vec::new();
        let mut reserved_owned_bytes = 0usize;
        let materialized = (|| {
            match value {
                XPathValue::NodeSet(nodes) => {
                    for node in self.document_order(nodes) {
                        reserve_temporary_vec_slot(&mut values, meter, &mut reserved_owned_bytes)?;
                        let (value, value_bytes) =
                            self.materialize_temporary_string_value(&node, meter)?;
                        reserved_owned_bytes = reserved_owned_bytes.saturating_add(value_bytes);
                        values.push(value);
                    }
                }
                value => {
                    reserve_temporary_vec_slot(&mut values, meter, &mut reserved_owned_bytes)?;
                    let (value, temporary_bytes) = value.into_temporary_string(self, meter)?;
                    reserved_owned_bytes = reserved_owned_bytes.saturating_add(temporary_bytes);
                    values.push(value);
                }
            }
            Ok(())
        })();
        if let Err(error) = materialized {
            meter.release_owned_bytes(reserved_owned_bytes);
            return Err(error);
        }
        Ok(TemporaryStrings {
            values,
            reserved_owned_bytes,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "dynamic XPath preserves the caller's complete evaluation context"
    )]
    fn evaluate_dynamic(
        &mut self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<XPathValue> {
        validate_dynamic_expression(&expression.source, &expression.namespaces)?;
        // Numbered among the dynamic evaluations the extension call being
        // prepared runs, so each row of a dyn:map keeps progress of its own.
        let number = self.dynamic_evaluations_run.last_mut().map_or(0, |run| {
            let number = *run;
            // At most one per row of a node-set held in memory.
            *run += 1;
            number
        });
        self.extension_path.push(number);
        self.dynamic_evaluation_depth = self.dynamic_evaluation_depth.saturating_add(1);
        let depth = self.dynamic_evaluation_depth;
        let result = meter.recursion(depth.saturating_mul(32)).and_then(|()| {
            self.evaluate(
                expression,
                node,
                position,
                size,
                variables,
                meter,
                custom_calls,
            )
        });
        self.dynamic_evaluation_depth -= 1;
        self.extension_path.pop();
        result
    }

    /// Evaluate with the context node's path paid for in owned memory: the path
    /// is held for the whole evaluation and released with it.
    #[expect(
        clippy::too_many_arguments,
        reason = "the XPath engine requires every component of its dynamic context"
    )]
    fn evaluate_core(
        &self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<XPathValue> {
        // Only `current()` reads the context node's path; other expressions
        // reach the context node through its projected slot.
        let path_bytes = if xpath_uses_current(expression) {
            self.maps
                .path_bytes(&self.source, node)
                .ok_or_else(|| Error::Dynamic("XPath context node is stale".into()))?
        } else {
            0
        };
        meter.charge(BudgetKind::OwnedBytes, path_bytes)?;
        let result = self.evaluate_with_context_path(
            expression,
            node,
            position,
            size,
            variables,
            meter,
            custom_calls,
        );
        meter.release_owned_bytes(path_bytes);
        result
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the XPath engine requires every component of its dynamic context"
    )]
    #[expect(
        clippy::expect_used,
        reason = "a failed XPath allocation records the total it attempted"
    )]
    fn evaluate_with_context_path(
        &self,
        expression: &Expression,
        node: &SourceNode,
        position: usize,
        size: usize,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        custom_calls: Option<&CustomCallSession>,
    ) -> Result<XPathValue> {
        let uses_current = xpath_uses_current(expression);
        let (context_node, context_path) = self.xpath_context_node(node, uses_current, meter)?;
        // XPath 1.0 section 3.2 requires '(' in every FunctionCall. Synthesized axis
        // predicates use only the core functions already supplied by ScopedContext::new().
        // https://www.w3.org/TR/1999/REC-xpath-19991116/#section-Function-Calls
        let bind_functions = expression.source.contains('(');
        let (context_workspace, adapter_workspace) = admit_xpath_workspace(
            expression,
            custom_calls
                .is_some()
                .then_some(self.stylesheet_functions.as_ref()),
            bind_functions,
            meter,
        )?;
        let rewrite = evaluation_rewrite(expression, uses_current);
        let rewritten = rewrite
            .as_deref()
            .map_or(expression.source.as_str(), |rewrite| {
                rewrite.text(&expression.source)
            });
        let context_namespace = rewrite.as_deref().and_then(XPathRewrite::context_namespace);
        let form = self.cache_xpath(expression, rewritten, adapter_workspace, meter)?;
        // Context construction owns QName indexes, registered function objects, namespace
        // strings, and variable slots. Their complete representation bound is included in the
        // adapter preflight above, before any of these allocations can occur. Runtime QName
        // lookup is borrowed and allocation-free in the vendored XPath engine.
        let document_access_error = RefCell::new(None);
        // The evaluator admits each unit of its work before doing it. Its per-kind limits
        // are set below; this also holds all of it within the execution's work ceiling.
        let admission = XPathAdmission::new(meter.work_remaining());
        let admit_work = |units| admission.admit(units);
        let namespaces = EvaluationNamespaces {
            bindings: &expression.namespaces,
            context: context_namespace,
        };
        let mut context = sxd_xpath_no_unsafe::context::ScopedContext::new();
        context.set_work_admission(&admit_work);
        context.set_namespace_lookup(&namespaces);
        // XPath 1.0 section 2.2 confines `following` and `preceding` to the same document as the
        // context node. Each projected logical document therefore supplies its wrapper as the
        // evaluator root instead of exposing sibling source/module projections.
        // https://www.w3.org/TR/1999/REC-xpath-19991116#axes
        context.set_document_root_resolver(projected_document_root);
        let limits = configure_xpath_limits(&mut context, meter, adapter_workspace)?;
        let (owned_bytes, owned_bytes_limit) = limits.owned_bytes;
        let (xpath_operations, xpath_operations_limit) = limits.operations;
        let (extension_operations, extension_operations_limit) = limits.extensions;
        bind_xpath_namespaces(
            &mut context,
            context_namespace,
            position,
            size,
            context_path,
        );
        if bind_functions {
            self.bind_xpath_functions(&mut context, expression);
            self.bind_document_functions(
                &mut context,
                expression,
                &document_access_error,
                custom_calls,
            );
        }
        let variable_projection_error = self.bind_xpath_variables(
            &mut context,
            expression,
            variables,
            meter,
            |meter, context| {
                xpath_work_refusal(
                    meter,
                    context,
                    &admission,
                    (xpath_operations, xpath_operations_limit),
                )
            },
        )?;
        if variable_projection_error {
            meter.charge(BudgetKind::XPathOperations, context.evaluation_work_used())?;
            let attempted = context
                .string_allocation_exceeded()
                .expect("failed XPath allocation records its attempted total");
            return Err(xpath_allocation_error(
                (owned_bytes, owned_bytes_limit),
                adapter_workspace,
                attempted,
            ));
        }
        self.execute_cached_xpath(
            &context,
            CompiledXPathInput {
                form,
                context_node,
                operations: (xpath_operations, xpath_operations_limit),
                extensions: (extension_operations, extension_operations_limit),
            },
            &XPathProjection {
                expression,
                variables,
                custom_calls,
                owned_bytes,
                owned_bytes_limit,
                adapter_workspace,
                context_workspace,
            },
            &admission,
            &document_access_error,
            meter,
        )
    }

    fn execute_cached_xpath<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::ScopedContext<'_, 'd>,
        input: CompiledXPathInput<'d>,
        projection: &XPathProjection<'_>,
        admission: &XPathAdmission,
        document_access_error: &RefCell<Option<Error>>,
        meter: &mut Meter,
    ) -> Result<XPathValue> {
        let expressions = self.expressions.borrow();
        let xpath = &expressions.forms[input.form];
        let generated_id_bytes_before = self.generated_ids.borrow().owned_bytes;
        let evaluation = xpath.evaluate(context, input.context_node);
        // A failure ends the evaluation even where a predicate's other
        // candidate queued reads before it: they are not loaded for a retry
        // that would replace the failure.
        if evaluation.as_ref().is_err_and(|error| !error.is_pending()) {
            *self.pending_document_requests.borrow_mut() = PendingDocumentRequests::default();
        }
        settle_xpath_work(
            context,
            meter,
            document_access_error,
            admission,
            input.operations,
            input.extensions,
        )?;
        let generated_id_bytes = self
            .generated_ids
            .borrow()
            .owned_bytes
            .saturating_sub(generated_id_bytes_before);
        meter.charge(BudgetKind::OwnedBytes, generated_id_bytes)?;
        self.project_xpath_result(context, evaluation, projection, meter)
    }

    /// The evaluator node of `node`, and its path when `current()` needs one.
    fn xpath_context_node(
        &self,
        node: &SourceNode,
        uses_current: bool,
        meter: &mut Meter,
    ) -> Result<(nodeset::Node<'_>, Option<NodePath>)> {
        let document = self.package.as_document();
        let context_path = if uses_current {
            let path = self
                .maps
                .path(&self.source, node)
                .ok_or_else(|| Error::Dynamic("XPath context node is stale".into()))?;
            meter.charge(BudgetKind::XPathOperations, path.ordinary().len())?;
            Some(path)
        } else {
            None
        };
        let context_node = self
            .maps
            .to_sxd(&self.source, document, node)
            .ok_or_else(|| Error::Dynamic("XPath context node is stale".into()))?;
        Ok((context_node, context_path))
    }

    /// The index of `expression`'s engine form, built on first use. A
    /// compiled expression finds it through its slot; only its first
    /// evaluation, and evaluations of text made during execution, hash the
    /// engine text.
    fn cache_xpath(
        &self,
        expression: &Expression,
        rewritten: &str,
        adapter_workspace: usize,
        meter: &mut Meter,
    ) -> Result<usize> {
        let slot = expression.prepared.as_ref().map(PreparedXPath::slot);
        if let Some(slot) = slot
            && let Some(&Some(form)) = self.expressions.borrow().by_slot.get(slot)
        {
            return Ok(form);
        }
        let known = self.expressions.borrow().by_text.get(rewritten).copied();
        let form = if let Some(form) = known {
            form
        } else {
            // One input byte can produce at most one parser token. This conservative
            // node-sized allowance bounds the retained AST and cache key before insertion.
            let retained_bytes = rewritten
                .len()
                .saturating_mul(128)
                .saturating_add(std::mem::size_of::<XPath>());
            meter.check_additional(
                BudgetKind::OwnedBytes,
                adapter_workspace.saturating_add(retained_bytes),
            )?;
            meter.charge(BudgetKind::OwnedBytes, retained_bytes)?;
            let xpath = Factory::new().build(rewritten).map_err(|error| {
                Error::Static(format!(
                    "invalid XPath expression `{}`: {error}",
                    expression.source
                ))
            })?;
            let mut cache = self.expressions.borrow_mut();
            let form = cache.forms.len();
            cache.forms.push(xpath);
            cache.by_text.insert(rewritten.to_owned(), form);
            form
        };
        if let Some(slot) = slot {
            let mut cache = self.expressions.borrow_mut();
            while cache.by_slot.len() <= slot {
                reserve_retained_vec_slot(&mut cache.by_slot, meter)?;
                cache.by_slot.push(None);
            }
            cache.by_slot[slot] = Some(form);
        }
        Ok(form)
    }

    /// The projection this evaluation's functions read node paths from.
    fn projected_paths(&self) -> ProjectedPaths<'_> {
        ProjectedPaths {
            source: &self.source,
            maps: &self.maps,
        }
    }

    fn bind_xpath_functions<'function>(
        &'function self,
        context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'function, '_>,
        expression: &'function Expression,
    ) {
        // Every function borrows the evaluator's state and the expression's
        // bindings for this one evaluation: nothing is copied or counted.
        let paths = self.projected_paths();
        let namespaces: &NamespaceBindings = &expression.namespaces;
        context.set_function(
            "key",
            KeyFunction {
                paths,
                index: &self.key_index,
                namespaces,
                declarations: &self.key_declarations,
                name_indices: &self.key_name_indices,
                ready: &self.ready_key_indexes,
                pending: &self.pending_dynamic_key_request,
            },
        );
        context.set_function(
            "format-number",
            FormatNumberFunction {
                formats: &self.decimal_formats,
                namespaces,
            },
        );
        context.set_function(
            "generate-id",
            GenerateId {
                paths,
                assigned: &self.generated_ids,
            },
        );
        context.set_function(
            "id",
            IdFunction {
                paths,
                nodes_by_document: &self.id_index,
            },
        );
        context.set_function("name", NodeNameFunction::Qualified);
        context.set_function("local-name", NodeNameFunction::Local);
        context.set_function("namespace-uri", NodeNameFunction::NamespaceUri);
        context.set_function("system-property", SystemProperty { namespaces });
        context.set_function("element-available", ElementAvailable { namespaces });
        context.set_function(
            "unparsed-entity-uri",
            UnparsedEntityUriFunction {
                paths,
                documents: &self.unparsed_entity_index,
            },
        );
        context.set_function("lang", LangFunction);
        register_exslt_functions(context, self.clock.as_ref());
        context.set_function(
            "function-available",
            FunctionAvailable {
                namespaces,
                stylesheet_functions: &self.stylesheet_functions,
            },
        );
    }

    fn bind_document_functions<'function>(
        &'function self,
        context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'function, '_>,
        expression: &'function Expression,
        document_access_error: &'function RefCell<Option<Error>>,
        custom_calls: Option<&'function CustomCallSession>,
    ) {
        if expression.reads_documents {
            context.set_function(
                "document",
                DocumentFunction {
                    paths: self.projected_paths(),
                    resolver: self.resolver.as_ref(),
                    access_error: document_access_error,
                    static_base_uri: expression.static_base_uri.as_deref(),
                    static_document: expression.stylesheet_document,
                    roots: &self.document_roots,
                    pending: &self.pending_document_requests,
                    uses: &self.document_uses,
                    node_base_uris: &self.node_base_uris,
                    unreached: &self.extension_deferral.unreached,
                    provisional: Provisional {
                        variables: !self.pending_dynamic_variables.is_empty(),
                        key: Some(&self.pending_dynamic_key_request),
                        custom_calls,
                    },
                },
            );
        }
        if let Some(custom_calls) = custom_calls {
            for name in self.stylesheet_functions.iter() {
                let qname: sxd_xpath_no_unsafe::OwnedQName = name.namespace.as_deref().map_or_else(
                    || name.local.as_str().into(),
                    |namespace| (namespace, name.local.as_str()).into(),
                );
                context.set_function(
                    qname,
                    DeferredStylesheetFunction {
                        paths: self.projected_paths(),
                        name,
                        session: &custom_calls.state,
                        reads: &self.pending_document_requests,
                    },
                );
            }
        }
        // A prepared expression's generated namespace is its last binding.
        // It is registered after the stylesheet functions: one declared under
        // that namespace with a prefix local to its declaration is no
        // function the expression can name, and must not take the deferred
        // call's place. Only an expression the engine prepared has that
        // binding: a stylesheet's own last binding, under whatever
        // namespace, keeps its functions.
        if expression.generated_extension_binding
            && let Some((_, namespace)) = expression.namespaces.last()
        {
            context.set_function(
                (namespace.as_str(), DEFERRED_EXTENSION_CALL),
                DeferredExtensionCall {
                    reached: &self.extension_deferral.reached,
                    reads: &self.pending_document_requests,
                },
            );
        }
        debug_assert!(
            context.function_count()
                <= 96usize.saturating_add(if custom_calls.is_some() {
                    self.stylesheet_functions.len()
                } else {
                    0
                }),
            "fixed XPath function registrations exceeded their preflighted representation bound"
        );
    }

    fn bind_xpath_variables<'document>(
        &'document self,
        context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'_, 'document>,
        expression: &Expression,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
        work_refusal: impl Fn(
            &Meter,
            &sxd_xpath_no_unsafe::context::ScopedContext<'_, 'document>,
        ) -> Error,
    ) -> Result<bool> {
        let document = self.package.as_document();
        let mut variable_projection_error = false;
        for name in expression.variable_references.iter() {
            if variable_projection_error {
                break;
            }
            let Some(value) = variables.get(name) else {
                continue;
            };
            let qname: sxd_xpath_no_unsafe::OwnedQName = name.namespace.as_deref().map_or_else(
                || name.local.as_str().into(),
                |namespace| (namespace, name.local.as_str()).into(),
            );
            match value {
                Value::Boolean(value) => context.set_variable(qname, *value),
                Value::Number(value) => context.set_variable(qname, *value),
                Value::String(value) | Value::StoredExpression(value) => {
                    let reservation = context.reserve_temporary_allocation(value.len());
                    if reservation.is_err() {
                        variable_projection_error = true;
                        continue;
                    }
                    context.set_variable(qname, value.clone());
                }
                Value::ResultTreeFragment(document) => {
                    let nodes = document.node_count();
                    for _ in 0..2 {
                        if context.charge_work(nodes).is_err() {
                            return Err(work_refusal(meter, context));
                        }
                    }
                    let length = document.string_value_len(document.root());
                    let reservation = context.reserve_temporary_allocation(length.saturating_add(
                        std::mem::size_of::<String>() + 2 * std::mem::size_of::<usize>(),
                    ));
                    if reservation.is_err() {
                        variable_projection_error = true;
                        continue;
                    }
                    context.set_variable(
                        qname,
                        SxdValue::ResultTreeFragment(
                            result_tree_fragment_handle(document),
                            Arc::new(document.string_value_with_capacity(document.root(), length)),
                        ),
                    );
                }
                Value::NodeSet(nodes) => {
                    let mut set = nodeset::Nodeset::new();
                    for reference in nodes {
                        if let Some(node) = self.maps.to_sxd(&self.source, document, reference) {
                            if !set.contains(node.clone()) {
                                let reservation = context
                                    .reserve_temporary_allocation(std::mem::size_of_val(&node));
                                if reservation.is_err() {
                                    variable_projection_error = true;
                                    break;
                                }
                            }
                            set.add(node);
                        }
                    }
                    context.set_variable(qname, set);
                }
            }
        }
        Ok(variable_projection_error)
    }

    fn project_xpath_result<'d, E: std::fmt::Display>(
        &self,
        context: &sxd_xpath_no_unsafe::context::ScopedContext<'_, 'd>,
        evaluation: std::result::Result<SxdValue<'d>, E>,
        projection: &XPathProjection<'_>,
        meter: &mut Meter,
    ) -> Result<XPathValue> {
        let XPathProjection {
            expression,
            variables,
            custom_calls,
            owned_bytes,
            owned_bytes_limit,
            adapter_workspace,
            context_workspace,
        } = *projection;
        let value = match evaluation {
            Ok(value) => value,
            Err(error) => {
                if let Some(attempted) = context.string_allocation_exceeded() {
                    return Err(Error::Budget {
                        kind: BudgetKind::OwnedBytes,
                        limit: owned_bytes_limit,
                        actual: owned_bytes
                            .saturating_add(adapter_workspace)
                            .saturating_add(attempted),
                    });
                }
                let message = error.to_string();
                // sxd-xpath keeps its execution error enum private. A namespaced
                // unknown function is nevertheless unambiguous: XPath 1.0 has no
                // namespaced core functions, so this is an unavailable extension
                // capability rather than a dynamic failure of the stylesheet.
                return Err(
                    if message.starts_with("unknown function") && message.contains("prefix: Some(")
                    {
                        Error::Unsupported(format!(
                            "XPath extension function in `{}`: {message}",
                            expression.source
                        ))
                    } else {
                        Error::Dynamic(format!("XPath `{}` failed: {message}", expression.source))
                    },
                );
            }
        };
        if let SxdValue::ResultTreeFragment(identity, _) = value {
            return variables
                .result_tree_fragment(identity)
                .map(XPathValue::ResultTreeFragment)
                .or_else(|| {
                    custom_calls
                        .and_then(|session| session.fragment(identity))
                        .map(XPathValue::ResultTreeFragment)
                })
                .ok_or_else(|| Error::Dynamic("stale result-tree-fragment identity".into()));
        }
        // The XPath value and its projected XSLT value coexist during conversion. Transfer the
        // context-owned side into the operation meter for that interval so a caller cannot fund
        // the two live representations from independent copies of the same remaining budget.
        let live_context_bytes = context_workspace.saturating_add(context.string_allocation_used());
        meter.charge(BudgetKind::OwnedBytes, live_context_bytes)?;
        let projected = self.maps.project_value(&self.source, value, meter);
        meter.release_owned_bytes(live_context_bytes);
        projected
    }

    fn prepare_document_requests(
        &mut self,
        requested: impl IntoIterator<Item = DocumentRequest>,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
    ) -> Result<()> {
        let mut fragments = Vec::new();
        let mut fragments_owned_bytes = 0usize;
        let result = (|| {
            for request in requested {
                if self.documents.contains_key(&request) {
                    continue;
                }
                let fragment_offset = request.href.find('#').map(|index| index + 1);
                let resource_uri = fragment_offset
                    .map_or(request.href.as_str(), |offset| &request.href[..offset - 1]);
                let resource_request = DocumentRequest::relative_to(
                    resource_uri.to_owned(),
                    request.base_uri.clone(),
                    request.empty_document,
                );
                if !self.documents.contains_key(&resource_request) {
                    // Even authorization is caller work: exhausted acquisition budgets must
                    // stop before crossing that boundary, not merely before fetching bytes.
                    meter.check_additional(BudgetKind::ExternalDocuments, 1)?;
                }
                let cached_identity = self
                    .document_roots
                    .borrow()
                    .get(&resource_request)
                    .and_then(|cached| cached.identity.as_ref().map(Arc::clone));
                authorize_document_request(
                    self.resolver.as_ref(),
                    &request,
                    cached_identity.as_deref(),
                )?;
                let Some(AcquiredDocument { root, identity }) = self.fetch_document_root(
                    &request,
                    &resource_request,
                    resource_uri,
                    cached_identity,
                    meter,
                )?
                else {
                    self.cache_document(request, Vec::new(), None, meter)?;
                    continue;
                };
                let Some(root) = root else {
                    self.cache_document(request, Vec::new(), identity.as_ref(), meter)?;
                    continue;
                };
                if let Some(fragment_offset) = fragment_offset {
                    reserve_temporary_vec_slot(&mut fragments, meter, &mut fragments_owned_bytes)?;
                    fragments.push((request, root, fragment_offset, identity));
                } else if request != resource_request {
                    self.cache_document(request, vec![root], identity.as_ref(), meter)?;
                }
            }
            for (request, root, fragment_offset, identity) in fragments.drain(..) {
                self.prepare_document_fragment(
                    request,
                    &root,
                    fragment_offset,
                    identity.as_ref(),
                    variables,
                    meter,
                )?;
            }
            Ok(())
        })();
        drop(fragments);
        meter.release_owned_bytes(fragments_owned_bytes);
        result
    }
    fn fetch_document_root(
        &mut self,
        request: &DocumentRequest,
        resource_request: &DocumentRequest,
        resource_uri: &str,
        cached_identity: Option<Arc<ResourceIdentity>>,
        meter: &mut Meter,
    ) -> Result<Option<AcquiredDocument>> {
        let acquired = if let Some(nodes) = self.documents.get(resource_request) {
            AcquiredDocument {
                root: nodes.first().cloned(),
                identity: cached_identity,
            }
        } else {
            meter.charge(BudgetKind::ExternalDocuments, 1)?;
            // The resource's octets are held in the workspace before they
            // are decoded, so no more than what is left of it is asked for.
            let most_bytes = meter.remaining_owned_bytes();
            let resource = match self.resolver.resolve(
                ResolveRequest::new(
                    resource_uri,
                    request.base_uri.as_deref(),
                    ResolvePurpose::Document,
                )
                .holding_at_most(most_bytes),
            ) {
                Ok(resource) => resource,
                Err(Error::ResourceNotFound { .. }) => {
                    self.cache_document(resource_request.clone(), Vec::new(), None, meter)?;
                    return Ok(None);
                }
                Err(error) => return Err(workspace_refusal(error, meter)),
            };
            // A response past the offer is refused whatever its identity, one
            // read already under another URI included: past what is left of
            // the workspace, the charge refuses it and takes nothing.
            if resource.bytes.len() > most_bytes {
                meter.charge(BudgetKind::OwnedBytes, resource.bytes.len())?;
                meter.release_owned_bytes(resource.bytes.len());
            }
            authorize_document_request(self.resolver.as_ref(), request, Some(&resource.identity))?;
            let identity_is_new = match self.resource_identities.get(&resource.identity) {
                Some(previous) if previous != &resource => {
                    return Err(Error::StaleResource {
                        identity: resource.identity,
                    });
                }
                Some(_) => false,
                None => true,
            };
            if let Some((root, identity)) = self.resource_documents.get(&resource.identity).cloned()
            {
                self.cache_document(
                    resource_request.clone(),
                    vec![root.clone()],
                    Some(&identity),
                    meter,
                )?;
                AcquiredDocument {
                    root: Some(root),
                    identity: Some(identity),
                }
            } else {
                self.import_resolved_document(resource, identity_is_new, resource_request, meter)?
            }
        };
        Ok(Some(acquired))
    }

    /// Admits, parses and imports a decoded resource; what parsing reserved is
    /// returned to the meter whether or not the import succeeds.
    fn import_decoded_document(
        &mut self,
        resource: &ResolvedResource,
        xml: &str,
        meter: &mut Meter,
    ) -> Result<SourceNode> {
        // The resolver's XML input rules run within what the execution still
        // has, and their passes are its parser work.
        let admitted = self.resolver.admit_xml(
            xml,
            super::XmlAdmissionLimits {
                parse_work_bytes: meter.parse_work_remaining(),
                owned_bytes: meter.remaining_owned_bytes(),
            },
        );
        meter
            .charge_reported_parse_work(admitted)
            .map_err(|error| workspace_refusal(error, meter))?;
        let (document, parsed_reservation) =
            parse_external_document_metered(xml, Some(&resource.canonical_uri), meter)?;
        let imported = (|| {
            let (mut document, expanded_reservation) = if self.process_xinclude {
                let expanded = expand_xinclude_document(
                    &document,
                    &XIncludeDocumentIdentity::External(resource.identity.clone()),
                    self.resolver.as_ref(),
                    meter,
                    &mut self.resource_identities,
                    1,
                    None,
                )?;
                (expanded.document, expanded.retained_owned_bytes)
            } else {
                (document, 0)
            };
            let imported = (|| {
                if let Some((remap, remap_owned_bytes)) =
                    apply_source_whitespace_rules(&mut document, &self.whitespace, meter)?
                {
                    drop(remap);
                    meter.release_owned_bytes(remap_owned_bytes);
                }
                self.import_document(&document, meter)
            })();
            drop(document);
            meter.release_owned_bytes(expanded_reservation);
            imported
        })();
        meter.release_owned_bytes(parsed_reservation);
        imported
    }

    fn import_resolved_document(
        &mut self,
        resource: ResolvedResource,
        identity_is_new: bool,
        resource_request: &DocumentRequest,
        meter: &mut Meter,
    ) -> Result<AcquiredDocument> {
        let xml = decode_resource_for_xml_parse(&resource, meter)?;
        let imported = self.import_decoded_document(&resource, &xml.value, meter);
        drop(xml.value);
        meter.release_owned_bytes(xml.temporary_bytes);
        let root = match imported {
            Ok(root) => root,
            Err(error) => {
                // A rejected or malformed resource can be recovered from (as
                // dyn:evaluate does), so the bytes it held go back.
                meter.release_owned_bytes(resource.bytes.capacity());
                return Err(error);
            }
        };
        let resource_identity = if identity_is_new {
            cache_new_resource_identity(&mut self.resource_identities, resource, meter)?
        } else {
            let resource_identity = resource.identity.clone();
            meter.release_owned_bytes(resource.bytes.capacity());
            resource_identity
        };
        meter.charge(
            BudgetKind::OwnedBytes,
            resource_document_cache_entry_owned_bytes(&resource_identity),
        )?;
        meter.charge(
            BudgetKind::OwnedBytes,
            resource_identity.0.len().saturating_add(
                std::mem::size_of::<ResourceIdentity>() + 2 * std::mem::size_of::<usize>(),
            ),
        )?;
        let identity = Arc::new(resource_identity.clone());
        self.resource_documents
            .insert(resource_identity, (root.clone(), Arc::clone(&identity)));
        self.cache_document(
            resource_request.clone(),
            vec![root.clone()],
            Some(&identity),
            meter,
        )?;
        Ok(AcquiredDocument {
            root: Some(root),
            identity: Some(identity),
        })
    }

    fn prepare_document_fragment(
        &mut self,
        request: DocumentRequest,
        root: &SourceNode,
        fragment_offset: usize,
        identity: Option<&Arc<ResourceIdentity>>,
        variables: &dyn VariableBindings,
        meter: &mut Meter,
    ) -> Result<()> {
        let raw_fragment = &request.href[fragment_offset..];
        let (fragment, reserved_bytes) = decode_document_fragment(raw_fragment, meter)?;
        let Some(expression) = fragment
            .strip_prefix("xpointer(")
            .and_then(|fragment| fragment.strip_suffix(')'))
        else {
            if !is_ncname(&fragment) {
                meter.release_owned_bytes(reserved_bytes);
                return Err(Error::Unsupported(format!(
                    "document fragment `{fragment}`"
                )));
            }
            let SourceNode::Node(logical_root) = root else {
                meter.release_owned_bytes(reserved_bytes);
                return Err(Error::Dynamic(
                    "document fragment root is not a document node".into(),
                ));
            };
            let selected = self
                .source
                .ids()
                .find_map(|(value, root, owner)| {
                    (root == *logical_root && value == fragment).then_some(SourceNode::Node(owner))
                })
                .into_iter()
                .collect();
            meter.release_owned_bytes(reserved_bytes);
            self.cache_document(request, selected, identity, meter)?;
            return Ok(());
        };
        let selected = self.evaluate_core(
            &Expression::fragment_pointer(expression),
            root,
            1,
            1,
            variables,
            meter,
            None,
        );
        meter.release_owned_bytes(reserved_bytes);
        let selected = selected?;
        let XPathValue::NodeSet(nodes) = selected else {
            return Err(Error::Dynamic(format!(
                "document fragment `{fragment}` did not select nodes"
            )));
        };
        self.cache_document(request, nodes, identity, meter)?;
        Ok(())
    }

    pub(crate) fn matches(
        &mut self,
        pattern: &Pattern,
        node: &SourceNode,
        variables: &HashMap<ExpandedName, Value>,
        meter: &mut Meter,
    ) -> Result<bool> {
        let source = trim_xml_whitespace(&pattern.source);
        if source == "/" {
            return Ok(self
                .source
                .logical_root_for(node)
                .is_some_and(|root| matches!(node, SourceNode::Node(id) if *id == root)));
        }
        let logical_root = self
            .source
            .logical_root_for(node)
            .ok_or_else(|| Error::Dynamic("template candidate has no logical document".into()))?;
        for branch in split_pattern_branches(source) {
            let branch = trim_xml_whitespace(branch);
            if let Some(matches) =
                self.matches_simple_node_pattern(branch, &pattern.namespaces, node)?
            {
                if matches {
                    return Ok(true);
                }
                continue;
            }
            if let Some(matches) =
                self.matches_simple_attribute_pattern(branch, &pattern.namespaces, node)?
            {
                if matches {
                    return Ok(true);
                }
                continue;
            }
            if self.matches_evaluated_branch(
                branch,
                pattern,
                node,
                logical_root,
                variables,
                meter,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn matches_evaluated_branch(
        &mut self,
        branch: &str,
        pattern: &Pattern,
        node: &SourceNode,
        logical_root: NodeId,
        variables: &HashMap<ExpandedName, Value>,
        meter: &mut Meter,
    ) -> Result<bool> {
        let expression =
            if branch.starts_with('/') || branch.starts_with("id(") || branch.starts_with("key(") {
                branch.to_owned()
            } else {
                format!("//{branch}")
            };
        let uses_current = super::expression::has_unprefixed_function_call(branch, "current");
        let cache_key = if !branch.contains('$') && !uses_current {
            Some(clone_pattern_cache_key(
                &expression,
                pattern,
                logical_root,
                meter,
            )?)
        } else {
            None
        };
        if let Some((_, key_owned_bytes, cached)) =
            cache_key.as_ref().and_then(|(key, key_owned_bytes)| {
                self.pattern_matches
                    .get(key)
                    .map(|cached| (key, *key_owned_bytes, cached))
            })
        {
            let matches = cached.contains(node);
            meter.release_owned_bytes(key_owned_bytes);
            return Ok(matches);
        }
        let root_node = SourceNode::Node(logical_root);
        let evaluation_node = if uses_current { node } else { &root_node };
        let document_uses = self.document_uses.get();
        if let Err(error) = meter.charge(BudgetKind::XPathEvaluations, 1) {
            if let Some((_, key_owned_bytes)) = cache_key {
                meter.release_owned_bytes(key_owned_bytes);
            }
            return Err(error);
        }
        let value = match self.evaluate(
            &pattern.branch_expression(expression),
            evaluation_node,
            1,
            1,
            variables,
            meter,
            None,
        ) {
            Ok(value) => value,
            Err(error) => {
                if let Some((_, key_owned_bytes)) = cache_key {
                    meter.release_owned_bytes(key_owned_bytes);
                }
                return Err(error);
            }
        };
        // A key() whose index is not built yet, or a global a dynamic
        // evaluation could not see, gave an empty result in its place: the
        // selection is provisional, neither an answer nor cached. The runtime
        // builds the index or binds the global and matches the pattern again.
        if self.pending_dynamic_key_request.borrow().is_some()
            || !self.pending_dynamic_variables.is_empty()
        {
            if let Some((_, key_owned_bytes)) = cache_key {
                meter.release_owned_bytes(key_owned_bytes);
            }
            return Ok(false);
        }
        // A selection that used a resolver's resource is authorized again on
        // its next use, as a cached document() hit is: it is not kept.
        let cache_key = match cache_key {
            Some((_, key_owned_bytes)) if self.document_uses.get() != document_uses => {
                meter.release_owned_bytes(key_owned_bytes);
                None
            }
            cache_key => cache_key,
        };
        if let XPathValue::NodeSet(nodes) = value {
            let matches = nodes.contains(node);
            if let Some((cache_key, key_owned_bytes)) = cache_key {
                insert_pattern_cache_entry(
                    &mut self.pattern_matches,
                    &mut self.pattern_match_index_bytes,
                    cache_key,
                    key_owned_bytes,
                    nodes,
                    meter,
                )?;
            }
            if matches {
                return Ok(true);
            }
        } else {
            if let Some((_, key_owned_bytes)) = cache_key {
                meter.release_owned_bytes(key_owned_bytes);
            }
            return Err(Error::Dynamic(format!(
                "template pattern `{branch}` did not select a node-set"
            )));
        }
        Ok(false)
    }

    pub(crate) fn pattern_terminal_rejects(
        &self,
        pattern: &Pattern,
        node: &SourceNode,
    ) -> Result<bool> {
        let mut saw_definitive_branch = false;
        for branch in split_pattern_branches(trim_xml_whitespace(&pattern.source)) {
            let terminal = terminal_pattern_node_test(branch);
            if terminal.is_empty() {
                return Ok(false);
            }
            let candidate = if terminal.starts_with('@') {
                self.matches_simple_attribute_pattern(terminal, &pattern.namespaces, node)?
            } else {
                self.matches_simple_node_pattern(terminal, &pattern.namespaces, node)?
            };
            match candidate {
                Some(true) | None => return Ok(false),
                Some(false) => saw_definitive_branch = true,
            }
        }
        Ok(saw_definitive_branch)
    }

    fn matches_simple_node_pattern(
        &self,
        pattern: &str,
        namespaces: &[(String, String)],
        node: &SourceNode,
    ) -> Result<Option<bool>> {
        let SourceNode::Node(id) = node else {
            return Ok(None);
        };
        let kind = &self
            .source
            .node(*id)
            .ok_or_else(|| Error::Dynamic("template node candidate is stale".into()))?
            .kind;
        if let Some(path) = simple_absolute_element_pattern_path(pattern) {
            let mut current = Some(*id);
            for segment in path.rsplit('/') {
                let segment = segment.trim_matches(super::lexical::is_xml_whitespace);
                let Some(current_id) = current else {
                    return Ok(Some(false));
                };
                let Some(current_node) = self.source.node(current_id) else {
                    return Err(Error::Dynamic("template node candidate is stale".into()));
                };
                let NodeKind::Element { name, .. } = &current_node.kind else {
                    return Ok(Some(false));
                };
                if !element_pattern_name_matches(segment, name, namespaces)? {
                    return Ok(Some(false));
                }
                current = current_node.parent;
            }
            let matches_root = current
                .and_then(|parent| self.source.node(parent))
                .is_some_and(|node| matches!(node.kind, NodeKind::Root));
            return Ok(Some(matches_root));
        }
        if let Some((lexical, predicate)) = pattern.strip_suffix(']').and_then(|value| {
            let (lexical, predicate) = value.split_once("[@")?;
            (!predicate.contains(['[', ']'])).then_some((lexical, predicate))
        }) && let Some((attribute_name, expected)) = predicate.split_once('=')
            && let attribute_name = trim_xml_whitespace(attribute_name)
            && is_ncname(attribute_name)
            && let Some(expected) = quoted_pattern_literal(trim_xml_whitespace(expected))
        {
            let NodeKind::Element {
                name, attributes, ..
            } = kind
            else {
                return Ok(Some(false));
            };
            let lexical = lexical.trim_matches(super::lexical::is_xml_whitespace);
            return Ok(Some(
                (lexical == "*" || element_pattern_name_matches(lexical, name, namespaces)?)
                    && attributes.iter().any(|attribute| {
                        attribute.name.namespace.is_none()
                            && attribute.name.local == attribute_name
                            && attribute.value == expected
                    }),
            ));
        }
        let result = match pattern {
            // A bare NodeTest pattern is a child/attribute-axis pattern; document
            // roots are selected only by the dedicated `/` pattern.
            "node()" => Some(!matches!(kind, NodeKind::Root)),
            "text()" => Some(matches!(kind, NodeKind::Text { .. })),
            "comment()" => Some(matches!(kind, NodeKind::Comment(_))),
            "processing-instruction()" => {
                Some(matches!(kind, NodeKind::ProcessingInstruction { .. }))
            }
            "*" => Some(matches!(kind, NodeKind::Element { .. })),
            lexical
                if !lexical.contains(['/', '[', '(', ')', '|', '@']) && !lexical.contains("::") =>
            {
                let NodeKind::Element { name, .. } = kind else {
                    return Ok(Some(false));
                };
                Some(element_pattern_name_matches(lexical, name, namespaces)?)
            }
            _ => None,
        };
        Ok(result)
    }

    fn matches_simple_attribute_pattern(
        &self,
        pattern: &str,
        namespaces: &[(String, String)],
        node: &SourceNode,
    ) -> Result<Option<bool>> {
        let Some(lexical) = super::lexical::strip_xpath_attribute_axis(pattern) else {
            return Ok(None);
        };
        if lexical.contains(['/', '[', '(', ')']) {
            return Ok(None);
        }
        let SourceNode::Attribute { owner, index } = node else {
            return Ok(Some(false));
        };
        let attribute = self
            .source
            .node(*owner)
            .and_then(|node| match &node.kind {
                NodeKind::Element { attributes, .. } => attributes.get(*index),
                _ => None,
            })
            .ok_or_else(|| Error::Dynamic("template attribute candidate is stale".into()))?;
        if lexical == "*" {
            return Ok(Some(true));
        }
        if let Some((prefix, local)) = lexical.split_once(':') {
            let namespace = namespaces
                .iter()
                .find(|(candidate, _)| candidate == prefix)
                .map(|(_, namespace)| namespace.as_str())
                .ok_or_else(|| Error::Static(format!("unbound pattern prefix {prefix}")))?;
            return Ok(Some(
                attribute.name.namespace.as_deref() == Some(namespace)
                    && (local == "*" || attribute.name.local == local),
            ));
        }
        Ok(Some(
            attribute.name.namespace.is_none() && attribute.name.local == lexical,
        ))
    }

    pub(crate) fn children(&self, node: &SourceNode, meter: &mut Meter) -> Result<Vec<SourceNode>> {
        let children = match node {
            SourceNode::Node(id) => self
                .source
                .node(*id)
                .map(|node| node.children.as_slice())
                .unwrap_or_default(),
            SourceNode::Attribute { .. } | SourceNode::Namespace { .. } => &[],
        };
        meter.charge(BudgetKind::XPathOperations, children.len())?;
        let mut projected = projected_node_storage(children.len(), meter)?;
        projected.extend(children.iter().copied().map(SourceNode::Node));
        Ok(projected)
    }

    pub(crate) fn attributes(
        &self,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<Vec<SourceNode>> {
        let SourceNode::Node(owner) = node else {
            return Ok(Vec::new());
        };
        let count = self
            .source
            .node(*owner)
            .and_then(|node| match &node.kind {
                NodeKind::Element { attributes, .. } => Some(attributes.len()),
                _ => None,
            })
            .unwrap_or_default();
        meter.charge(BudgetKind::XPathOperations, count)?;
        let mut projected = projected_node_storage(count, meter)?;
        projected.extend((0..count).map(|index| SourceNode::Attribute {
            owner: *owner,
            index,
        }));
        Ok(projected)
    }

    pub(crate) fn attributes_and_children(
        &self,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<Vec<SourceNode>> {
        let SourceNode::Node(owner) = node else {
            return Ok(Vec::new());
        };
        let Some(source) = self.source.node(*owner) else {
            return Ok(Vec::new());
        };
        let attribute_count = match &source.kind {
            NodeKind::Element { attributes, .. } => attributes.len(),
            _ => 0,
        };
        let count = attribute_count.saturating_add(source.children.len());
        meter.charge(BudgetKind::XPathOperations, count)?;
        let mut projected = projected_node_storage(count, meter)?;
        projected.extend((0..attribute_count).map(|index| SourceNode::Attribute {
            owner: *owner,
            index,
        }));
        projected.extend(source.children.iter().copied().map(SourceNode::Node));
        Ok(projected)
    }

    pub(crate) fn singleton(
        node: &SourceNode,
        include: bool,
        meter: &mut Meter,
    ) -> Result<Vec<SourceNode>> {
        meter.charge(BudgetKind::XPathOperations, usize::from(include))?;
        let mut projected = projected_node_storage(usize::from(include), meter)?;
        if include {
            projected.push(node.clone());
        }
        Ok(projected)
    }

    pub(crate) fn preceding_nonempty_comment(
        &self,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<Vec<SourceNode>> {
        let SourceNode::Node(id) = node else {
            return Ok(Vec::new());
        };
        let Some(parent) = self.source.node(*id).and_then(|node| node.parent) else {
            return Ok(Vec::new());
        };
        let Some(parent) = self.source.node(parent) else {
            return Ok(Vec::new());
        };
        meter.charge(BudgetKind::XPathOperations, parent.children.len())?;
        let Some(position) = parent.children.iter().position(|child| child == id) else {
            return Ok(Vec::new());
        };
        let mut candidate = None;
        for id in parent.children[..position].iter().rev().copied() {
            meter.charge(BudgetKind::XPathOperations, 1)?;
            let mut nonempty = false;
            self.visit_string_value_metered(&SourceNode::Node(id), meter, |text| {
                if !nonempty {
                    nonempty = text
                        .bytes()
                        .any(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
                }
            })?;
            if nonempty {
                if self
                    .source
                    .node(id)
                    .is_some_and(|node| matches!(node.kind, NodeKind::Comment(_)))
                {
                    candidate = Some(id);
                }
                break;
            }
        }
        let mut projected = projected_node_storage(usize::from(candidate.is_some()), meter)?;
        projected.extend(candidate.map(SourceNode::Node));
        Ok(projected)
    }

    pub(crate) fn select_child_axis(
        &self,
        expression: &Expression,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<Option<(Vec<SourceNode>, usize)>> {
        let source = trim_xml_whitespace(&expression.source);
        if source.contains('|') && source != "*|text()" {
            return Ok(None);
        }
        let steps = source.split('/');
        if source.is_empty()
            || steps.clone().any(|step| {
                step.is_empty()
                    || (step.contains(['[', ']', '(', ')', '@'])
                        && !matches!(step, "text()" | "*|text()"))
                    || step.contains("::")
            })
        {
            return Ok(None);
        }
        if steps
            .clone()
            .any(|step| !matches!(step, "*" | "text()" | "*|text()") && !is_lexical_qname(step))
        {
            return Ok(None);
        }
        // XPath 1.0 section 2.3 resolves node-test QNames from the expression context before
        // matching; an empty intermediate axis cannot suppress an undeclared-prefix error.
        // https://www.w3.org/TR/1999/REC-xpath-19991116/#node-tests
        for step in steps
            .clone()
            .filter(|step| !matches!(*step, "*" | "text()" | "*|text()"))
        {
            pattern_name_namespace(step, &expression.namespaces)?;
        }

        let mut selected = Vec::new();
        let mut selected_bytes = 0;
        reserve_temporary_vec_slot(&mut selected, meter, &mut selected_bytes)?;
        selected.push(node.clone());
        for step in steps {
            let mut next = Vec::new();
            let mut next_bytes = 0;
            for parent in &selected {
                let SourceNode::Node(parent) = parent else {
                    continue;
                };
                let Some(children) = self
                    .source
                    .node(*parent)
                    .map(|node| node.children.as_slice())
                else {
                    continue;
                };
                for id in children.iter().copied() {
                    meter.charge(BudgetKind::XPathOperations, 1)?;
                    let Some(candidate) = self.source.node(id) else {
                        continue;
                    };
                    let matches = match step {
                        "*" => matches!(candidate.kind, NodeKind::Element { .. }),
                        "text()" => matches!(candidate.kind, NodeKind::Text { .. }),
                        "*|text()" => matches!(
                            candidate.kind,
                            NodeKind::Element { .. } | NodeKind::Text { .. }
                        ),
                        lexical => match &candidate.kind {
                            NodeKind::Element { name, .. } => {
                                element_pattern_name_matches(lexical, name, &expression.namespaces)?
                            }
                            _ => false,
                        },
                    };
                    if matches {
                        if let Err(error) =
                            reserve_temporary_vec_slot(&mut next, meter, &mut next_bytes)
                        {
                            meter.release_owned_bytes(selected_bytes);
                            meter.release_owned_bytes(next_bytes);
                            return Err(error);
                        }
                        next.push(SourceNode::Node(id));
                    }
                }
            }
            meter.release_owned_bytes(selected_bytes);
            selected = next;
            selected_bytes = next_bytes;
        }
        Ok(Some((selected, selected_bytes)))
    }

    pub(crate) fn materialize_temporary_string_value(
        &self,
        node: &SourceNode,
        meter: &mut Meter,
    ) -> Result<(String, usize)> {
        let mut length = 0usize;
        self.visit_string_value_metered(node, meter, |value| {
            length = length.saturating_add(value.len());
        })?;
        meter.charge(BudgetKind::OwnedBytes, length)?;
        let mut output = String::with_capacity(length);
        let retained = reconcile_owned_string_capacity(meter, length, output.capacity())?;
        if let Err(error) = self.visit_string_value_metered(node, meter, |value| {
            output.push_str(value);
        }) {
            meter.release_owned_bytes(retained);
            return Err(error);
        }
        Ok((output, retained))
    }

    pub(crate) fn visit_string_value(&self, node: &SourceNode, mut visit: impl FnMut(&str)) {
        match node {
            SourceNode::Node(id) => self.source.visit_string_value(*id, visit),
            SourceNode::Attribute { owner, index } => {
                if let Some(value) = self.source.node(*owner).and_then(|node| match &node.kind {
                    NodeKind::Element { attributes, .. } => attributes
                        .get(*index)
                        .map(|attribute| attribute.value.as_str()),
                    _ => None,
                }) {
                    visit(value);
                }
            }
            SourceNode::Namespace { owner, index } => {
                if let Some(value) = self.source.node(*owner).and_then(|node| match &node.kind {
                    NodeKind::Element { namespaces, .. } => namespaces
                        .get(*index)
                        .map(|namespace| namespace.uri.as_str()),
                    _ => None,
                }) {
                    visit(value);
                }
            }
        }
    }

    pub(crate) fn visit_string_value_metered(
        &self,
        node: &SourceNode,
        meter: &mut Meter,
        mut visit: impl FnMut(&str),
    ) -> Result<()> {
        match node {
            SourceNode::Node(id) => self.source.try_visit_string_value(
                *id,
                |work| meter.charge(BudgetKind::XPathOperations, work),
                visit,
            ),
            SourceNode::Attribute { .. } | SourceNode::Namespace { .. } => {
                meter.charge(BudgetKind::XPathOperations, 1)?;
                let mut bytes = 0;
                self.visit_string_value(node, |value| bytes = value.len());
                meter.charge(BudgetKind::XPathOperations, bytes)?;
                self.visit_string_value(node, &mut visit);
                Ok(())
            }
        }
    }

    pub(crate) fn borrowed_leaf_string_value(&self, node: &SourceNode) -> Option<&str> {
        match node {
            SourceNode::Node(id) => self.source.node(*id).and_then(|node| match &node.kind {
                NodeKind::Text { value, .. } => Some(value.as_str()),
                _ => None,
            }),
            SourceNode::Attribute { owner, index } => {
                self.source.node(*owner).and_then(|node| match &node.kind {
                    NodeKind::Element { attributes, .. } => attributes
                        .get(*index)
                        .map(|attribute| attribute.value.as_str()),
                    _ => None,
                })
            }
            SourceNode::Namespace { owner, index } => {
                self.source.node(*owner).and_then(|node| match &node.kind {
                    NodeKind::Element { namespaces, .. } => namespaces
                        .get(*index)
                        .map(|namespace| namespace.uri.as_str()),
                    _ => None,
                })
            }
        }
    }

    pub(crate) fn is_text_node(&self, node: &SourceNode) -> bool {
        matches!(node, SourceNode::Node(id) if self.source.node(*id).is_some_and(|node| matches!(node.kind, NodeKind::Text { .. })))
    }

    pub(crate) fn is_element_node(&self, node: &SourceNode) -> bool {
        matches!(node, SourceNode::Node(id) if self.source.node(*id).is_some_and(|node| matches!(node.kind, NodeKind::Element { .. })))
    }

    pub(crate) fn visit_qualified_name(&self, node: &SourceNode, mut visit: impl FnMut(&str)) {
        if let SourceNode::Namespace { owner, index } = node {
            if let Some(prefix) = self.source.node(*owner).and_then(|node| match &node.kind {
                NodeKind::Element { namespaces, .. } => namespaces
                    .get(*index)
                    .and_then(|namespace| namespace.prefix.as_deref()),
                _ => None,
            }) {
                visit(prefix);
            }
            return;
        }
        let named = match node {
            SourceNode::Node(id) => self.source.node(*id).and_then(|node| match &node.kind {
                NodeKind::Element { name, prefix, .. } => Some((name, prefix.as_deref())),
                _ => None,
            }),
            SourceNode::Attribute { owner, index } => {
                self.source.node(*owner).and_then(|node| match &node.kind {
                    NodeKind::Element { attributes, .. } => attributes
                        .get(*index)
                        .map(|attribute| (&attribute.name, attribute.prefix.as_deref())),
                    _ => None,
                })
            }
            SourceNode::Namespace { .. } => None,
        };
        if let SourceNode::Node(id) = node
            && let Some(node) = self.source.node(*id)
            && let NodeKind::ProcessingInstruction { target, .. } = &node.kind
        {
            visit(target);
            return;
        }
        let Some((name, prefix)) = named else {
            return;
        };
        if let Some(prefix) = prefix {
            visit(prefix);
            visit(":");
        }
        visit(&name.local);
    }

    pub(crate) fn relative_nodes(
        &self,
        path: &str,
        node: &SourceNode,
        namespaces: &[(String, String)],
        meter: &mut Meter,
    ) -> Result<Option<(Vec<SourceNode>, usize)>> {
        let mut reserved_owned_bytes = 0usize;
        let result = (|| {
            let mut selected = Vec::new();
            reserve_temporary_vec_slot(&mut selected, meter, &mut reserved_owned_bytes)?;
            selected.push(node.clone());
            for step in path.split('/') {
                if step == "." {
                    continue;
                }
                meter.charge(BudgetKind::XPathOperations, selected.len())?;
                let mut next = Vec::new();
                if !self.select_relative_step(
                    step,
                    &selected,
                    namespaces,
                    meter,
                    &mut reserved_owned_bytes,
                    &mut next,
                )? {
                    return Ok(None);
                }
                let retired_bytes = selected
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SourceNode>());
                drop(selected);
                meter.release_owned_bytes(retired_bytes);
                reserved_owned_bytes -= retired_bytes;
                selected = next;
            }
            Ok(Some((selected, reserved_owned_bytes)))
        })();
        if result.is_err() || matches!(result, Ok(None)) {
            meter.release_owned_bytes(reserved_owned_bytes);
        }
        result
    }

    fn select_relative_step(
        &self,
        step: &str,
        selected: &[SourceNode],
        namespaces: &[(String, String)],
        meter: &mut Meter,
        reserved_owned_bytes: &mut usize,
        next: &mut Vec<SourceNode>,
    ) -> Result<bool> {
        match step {
            ".." => {
                for parent in selected.iter().filter_map(|node| self.parent_node(node)) {
                    reserve_temporary_vec_slot(next, meter, reserved_owned_bytes)?;
                    next.push(parent);
                }
            }
            "text()" => {
                for parent in selected {
                    let SourceNode::Node(parent) = parent else {
                        continue;
                    };
                    let Some(parent) = self.source.node(*parent) else {
                        continue;
                    };
                    meter.charge(BudgetKind::XPathOperations, parent.children.len())?;
                    for child in &parent.children {
                        let candidate = SourceNode::Node(*child);
                        if self.is_text_node(&candidate) {
                            reserve_temporary_vec_slot(next, meter, reserved_owned_bytes)?;
                            next.push(candidate);
                        }
                    }
                }
            }
            attribute if attribute.starts_with('@') => {
                let lexical = &attribute[1..];
                for parent in selected {
                    let SourceNode::Node(owner) = parent else {
                        continue;
                    };
                    let owner = *owner;
                    let attribute_count =
                        self.source.node(owner).map_or(0, |node| match &node.kind {
                            NodeKind::Element { attributes, .. } => attributes.len(),
                            _ => 0,
                        });
                    meter.charge(BudgetKind::XPathOperations, attribute_count)?;
                    for index in 0..attribute_count {
                        let candidate = SourceNode::Attribute { owner, index };
                        if self.attribute_name_matches(&candidate, lexical, namespaces)? {
                            reserve_temporary_vec_slot(next, meter, reserved_owned_bytes)?;
                            next.push(candidate);
                        }
                    }
                }
            }
            lexical if is_lexical_qname(lexical) => {
                for parent in selected {
                    let SourceNode::Node(parent) = parent else {
                        continue;
                    };
                    let Some(parent) = self.source.node(*parent) else {
                        continue;
                    };
                    meter.charge(BudgetKind::XPathOperations, parent.children.len())?;
                    for child in &parent.children {
                        let matches = self.source.node(*child).is_some_and(|node| {
        matches!(&node.kind, NodeKind::Element { name, .. } if element_pattern_name_matches(lexical, name, namespaces).unwrap_or(false))
        });
                        if matches {
                            reserve_temporary_vec_slot(next, meter, reserved_owned_bytes)?;
                            next.push(SourceNode::Node(*child));
                        }
                    }
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn parent_node(&self, node: &SourceNode) -> Option<SourceNode> {
        match node {
            SourceNode::Node(id) => self.source.node(*id)?.parent.map(SourceNode::Node),
            SourceNode::Attribute { owner, .. } | SourceNode::Namespace { owner, .. } => {
                self.source.node(*owner).map(|_| SourceNode::Node(*owner))
            }
        }
    }

    fn attribute_name_matches(
        &self,
        node: &SourceNode,
        lexical: &str,
        namespaces: &[(String, String)],
    ) -> Result<bool> {
        let SourceNode::Attribute { owner, index } = node else {
            return Ok(false);
        };
        let Some(attribute) = self.source.node(*owner).and_then(|node| match &node.kind {
            NodeKind::Element { attributes, .. } => attributes.get(*index),
            _ => None,
        }) else {
            return Ok(false);
        };
        element_pattern_name_matches(lexical, &attribute.name, namespaces)
    }
}

/// Buffers an evaluation of `expression` builds before its context exists.
/// The context borrows the expression's namespace bindings instead of
/// copying them, so a compiled expression, which carries its engine text,
/// builds none.
fn xpath_adapter_workspace_upper_bound(expression: &Expression) -> usize {
    if expression.prepared.is_some() {
        return 0;
    }
    // Text created during execution is prepared per evaluation.
    let workspace = xpath_preparation_workspace(&expression.source, &expression.namespaces);
    workspace.buffers.saturating_add(workspace.context_binding)
}

/// Upper bound of the buffers `PreparedXPath::new` allocates for this text, admitted
/// before compilation prepares a stylesheet expression.
pub(crate) fn xpath_preparation_bytes(source: &str, namespaces: &[(String, String)]) -> usize {
    xpath_preparation_workspace(source, namespaces)
        .buffers
        .saturating_add(std::mem::size_of::<XPathRewrite>())
}

struct PreparationWorkspace {
    /// Every preparation stage that allocates, live together, plus the private names.
    buffers: usize,
    /// Scoped-context entry of the private outer-context binding, when one is needed.
    context_binding: usize,
}

/// Each stage is charged only when it allocates. Normalization is measured exactly and
/// allocated at that capacity; the axis and context rewrites may double their capacity while
/// growing and then shrink into the retained text, so they are charged twice plus that copy.
fn xpath_preparation_workspace(
    source: &str,
    namespaces: &[(String, String)],
) -> PreparationWorkspace {
    let normalized = normalized_xpath_len(source);
    let normalized_bytes = normalized.unwrap_or(source.len());
    // Projection hiding rewrites `..` and axis steps; wildcard expansion can add `child::`.
    let isolates = source.contains("..") || source.contains("::") || normalized.is_some();
    let axis_rewrites = source
        .matches("..")
        .count()
        .saturating_add(source.matches("::").count())
        .saturating_add(source.matches('*').count());
    let isolated_bytes = if isolates {
        normalized_bytes.saturating_add(axis_rewrites.saturating_mul(192))
    } else {
        normalized_bytes
    };
    let internal_prefix_bytes = namespaces
        .iter()
        .map(|(prefix, _)| prefix.len())
        .max()
        .unwrap_or(0)
        .max("__xml_sec_ctx".len())
        .saturating_add(1);
    // `unused_internal_name` pads a colliding preferred name past the longest existing one.
    let internal_namespace_bytes = namespaces
        .iter()
        .map(|(_, namespace)| namespace.len())
        .max()
        .unwrap_or(0)
        .max(CONTEXT_NS.len())
        .saturating_add(1);
    let context_calls = source
        .matches("position")
        .count()
        .saturating_add(source.matches("last").count());
    let growing_stage = |bytes: usize| bytes.saturating_mul(3);
    let mut buffers = normalized.unwrap_or(0);
    if isolates {
        buffers = buffers.saturating_add(growing_stage(isolated_bytes));
    }
    if context_calls != 0 {
        let rewritten_bytes = isolated_bytes
            .saturating_add(context_calls.saturating_mul(internal_prefix_bytes.saturating_add(2)));
        buffers = buffers
            .saturating_add(growing_stage(rewritten_bytes))
            .saturating_add(internal_prefix_bytes)
            .saturating_add(internal_namespace_bytes);
    }
    PreparationWorkspace {
        buffers,
        context_binding: if context_calls != 0 {
            hash_table_entry_bytes::<(String, String)>()
                .saturating_add(internal_prefix_bytes)
                .saturating_add(internal_namespace_bytes)
        } else {
            0
        },
    }
}

fn xpath_context_workspace_upper_bound(
    expression: &Expression,
    stylesheet_functions: Option<&HashSet<ExpandedName>>,
    bind_functions: bool,
) -> usize {
    // The fixed library currently registers fewer than 96 core, XSLT, and EXSLT functions.
    // Keep representation slack explicit so additions fail the regression below rather than
    // silently escaping the preflight. Each QNameMap entry owns a collision bucket and a boxed
    // function; four words per hash slot conservatively covers table control/spare capacity.
    const FIXED_FUNCTION_SLOTS: usize = 96;
    const FIXED_FUNCTION_NAME_BYTES: usize = 8 * 1024;
    const FUNCTION_OBJECT_BYTES: usize = 128;
    let stylesheet_functions = stylesheet_functions.filter(|_| bind_functions);
    let function_slots = if bind_functions {
        FIXED_FUNCTION_SLOTS.saturating_add(stylesheet_functions.map_or(0, HashSet::len))
    } else {
        0
    };
    // Namespace bindings are borrowed from the compiled expression, not
    // copied into the context, so they add nothing here.
    let variable_slots = expression.variable_references.len().saturating_add(2);
    let dynamic_name_bytes = expression
        .variable_references
        .iter()
        .chain(stylesheet_functions.into_iter().flatten())
        .fold(0usize, |bytes, name| {
            bytes
                .saturating_add(name.namespace.as_deref().map_or(0, str::len))
                .saturating_add(name.local.len())
        });
    function_slots
        .saturating_mul(
            std::mem::size_of::<(sxd_xpath_no_unsafe::OwnedQName, Box<dyn function::Function>)>()
                .saturating_add(std::mem::size_of::<Vec<()>>())
                .saturating_mul(2)
                .saturating_add(FUNCTION_OBJECT_BYTES),
        )
        .saturating_add(
            variable_slots.saturating_mul(
                std::mem::size_of::<(sxd_xpath_no_unsafe::OwnedQName, SxdValue<'static>)>()
                    .saturating_add(std::mem::size_of::<Vec<()>>())
                    .saturating_mul(2),
            ),
        )
        .saturating_add(if bind_functions {
            FIXED_FUNCTION_NAME_BYTES
        } else {
            0
        })
        .saturating_add(dynamic_name_bytes)
}

fn hash_table_entry_bytes<T>() -> usize {
    std::mem::size_of::<T>().saturating_mul(2)
}

fn reserve_stylesheet_imports(
    principal_stylesheet: &Document,
    module_documents: &[ModuleDocument],
    meter: &mut Meter,
) -> Result<()> {
    let clone_bytes = module_documents.iter().fold(
        principal_stylesheet.estimated_clone_bytes(),
        |total, module| total.saturating_add(module.document.estimated_clone_bytes()),
    );
    meter.charge(BudgetKind::OwnedBytes, clone_bytes)
}

fn import_stylesheet_document(
    target: &mut Document,
    source: &Document,
    whitespace: &[(NameTest, bool, usize, usize)],
    meter: &mut Meter,
) -> Result<NodeId> {
    // XSLT 1.0 sections 3.4 and 12.1 make stylesheet documents addressed by document('')
    // source trees, so whitespace stripping precedes every other use of those imported trees.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#strip
    // https://www.w3.org/TR/1999/REC-xslt-19991116#document
    let clone_bytes = source.estimated_clone_bytes();
    meter.charge(BudgetKind::OwnedBytes, clone_bytes)?;
    let mut prepared = source.clone();
    if let Some((_, remap_owned_bytes)) =
        apply_source_whitespace_rules(&mut prepared, whitespace, meter)?
    {
        meter.release_owned_bytes(remap_owned_bytes);
    }
    let root = target.import(&prepared);
    meter.release_owned_bytes(clone_bytes);
    Ok(root)
}

fn terminal_pattern_node_test(branch: &str) -> &str {
    let branch = trim_xml_whitespace(branch);
    let mut quote = None;
    let mut predicate_depth = 0usize;
    let mut parenthesis_depth = 0usize;
    let mut terminal_start = 0usize;
    let mut terminal_end = branch.len();
    for (index, character) in branch.char_indices() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '[' => {
                if predicate_depth == 0 && parenthesis_depth == 0 {
                    terminal_end = terminal_end.min(index);
                }
                predicate_depth += 1;
            }
            ']' => predicate_depth = predicate_depth.saturating_sub(1),
            '(' if predicate_depth == 0 => parenthesis_depth += 1,
            ')' if predicate_depth == 0 => parenthesis_depth = parenthesis_depth.saturating_sub(1),
            '/' if predicate_depth == 0 && parenthesis_depth == 0 => {
                terminal_start = index + 1;
                terminal_end = branch.len();
            }
            _ => {}
        }
    }
    trim_xml_whitespace(&branch[terminal_start..terminal_end])
}

fn simple_absolute_element_pattern_path(pattern: &str) -> Option<&str> {
    let remainder = pattern.strip_prefix('/')?;
    if remainder.is_empty() || remainder.starts_with('/') {
        return None;
    }
    remainder
        .split('/')
        .map(|segment| segment.trim_matches(super::lexical::is_xml_whitespace))
        .all(|segment| {
            !segment.is_empty()
                && !segment.contains(['[', ']', '(', ')', '|', '@', '*'])
                && !segment.contains("::")
        })
        .then_some(remainder)
}

fn project_semantic_document(
    source: &Document,
    slots: &mut ProjectedSlots,
    meter: &mut Meter,
) -> Result<Package> {
    let requirements = semantic_projection_requirements(source);
    meter.charge(
        BudgetKind::OwnedBytes,
        sxd_document_no_unsafe::estimated_storage_bytes(requirements),
    )?;
    // The node arenas hold the counted nodes from the start; the estimate
    // charged above rounds each arena up past its exact count.
    let package = Package::with_requirements(&requirements);
    let document = package.as_document();
    let documents = document.create_element(QName::new(DOCUMENTS_ELEMENT));
    document.root().append_child(documents);

    for logical_root in source.logical_roots() {
        project_logical_root(source, *logical_root, document, documents, slots, meter)?;
    }
    Ok(package)
}

/// The bindings of `namespaces`, an element's in-scope list, that its
/// parent's list `inherited` does not already hold.
///
/// Every reader of projected bindings walks the ancestors with shadowing,
/// so an element needs only its changes. A child's list starts as its
/// parent's, shared until the child declares something, with rebound
/// prefixes in place and new ones after them; a list that does not line up
/// with its parent's is projected whole.
fn changed_bindings<'n>(
    namespaces: &'n Arc<Vec<Namespace>>,
    inherited: Option<&Arc<Vec<Namespace>>>,
) -> impl Iterator<Item = &'n Namespace> {
    let parent = inherited.filter(|parent| {
        Arc::ptr_eq(parent, namespaces)
            || (parent.len() <= namespaces.len()
                && parent
                    .iter()
                    .zip(namespaces.iter())
                    .all(|(parent, own)| parent.prefix == own.prefix))
    });
    let unchanged = parent.is_some_and(|parent| Arc::ptr_eq(parent, namespaces));
    namespaces
        .iter()
        .enumerate()
        .filter(move |(index, own)| {
            !unchanged
                && parent
                    .and_then(|parent| parent.get(*index))
                    .is_none_or(|parent| parent.uri != own.uri)
        })
        .map(|(_, own)| own)
}

/// Project one element with the namespace bindings it changes and its
/// attributes, recording the arena slots of the element and of each
/// attribute.
fn project_element<'d>(
    document: SxdDocument<'d>,
    (node, inherited): (&Node, Option<&Arc<Vec<Namespace>>>),
    id: NodeId,
    slots: &mut ProjectedSlots,
    meter: &mut Meter,
) -> Result<SxdElement<'d>> {
    let NodeKind::Element {
        name,
        prefix,
        attributes,
        namespaces,
    } = &node.kind
    else {
        return Err(Error::Dynamic(format!(
            "semantic node {id:?} is not an element"
        )));
    };
    let element = document.create_element(QName::with_namespace_uri(
        name.namespace.as_deref(),
        &name.local,
    ));
    // The projection's charge counts every attribute and child edge.
    element.reserve(attributes.len(), node.children.len());
    element.set_preferred_prefix(prefix.as_deref());
    for namespace in changed_bindings(namespaces, inherited) {
        if let Some(prefix) = &namespace.prefix {
            element.register_prefix(prefix, &namespace.uri);
        } else {
            element.set_default_namespace_uri(Some(&namespace.uri));
            element.register_prefix("", &namespace.uri);
        }
    }
    for (index, attribute) in attributes.iter().enumerate() {
        let projected = element.set_attribute_value(
            QName::with_namespace_uri(attribute.name.namespace.as_deref(), &attribute.name.local),
            &attribute.value,
        );
        projected.set_preferred_prefix(attribute.prefix.as_deref());
        ProjectedSlots::record(
            &mut slots.attributes,
            projected.identity_key(),
            (id, index),
            meter,
        )?;
    }
    slots.record_node(
        |slots| &mut slots.elements,
        element.identity_key(),
        id,
        meter,
    )?;
    Ok(element)
}

fn project_logical_root<'d>(
    source: &Document,
    logical_root: NodeId,
    document: SxdDocument<'d>,
    documents: SxdElement<'d>,
    slots: &mut ProjectedSlots,
    meter: &mut Meter,
) -> Result<()> {
    let wrapper = document.create_element(QName::new(DOCUMENT_ELEMENT));
    documents.append_child(wrapper);
    slots.record_node(
        |slots| &mut slots.elements,
        wrapper.identity_key(),
        logical_root,
        meter,
    )?;
    let root = source
        .node(logical_root)
        .ok_or_else(|| Error::Dynamic("missing logical document root".into()))?;
    // Each pending node carries its projected parent and the in-scope
    // bindings of its source parent element, if it has one.
    let mut pending = Vec::new();
    let mut pending_reservation = 0usize;
    let projected = (|| {
        for child in root.children.iter().rev() {
            reserve_temporary_vec_slot(&mut pending, meter, &mut pending_reservation)?;
            pending.push((*child, wrapper, None));
        }
        while let Some((id, parent, inherited)) = pending.pop() {
            let node = source
                .node(id)
                .ok_or_else(|| Error::Dynamic(format!("stale semantic node {id:?}")))?;
            match &node.kind {
                NodeKind::Root => {
                    for child in node.children.iter().rev() {
                        reserve_temporary_vec_slot(&mut pending, meter, &mut pending_reservation)?;
                        pending.push((*child, parent, inherited));
                    }
                }
                NodeKind::Element { namespaces, .. } => {
                    let element = project_element(document, (node, inherited), id, slots, meter)?;
                    parent.append_child(element);
                    for child in node.children.iter().rev() {
                        reserve_temporary_vec_slot(&mut pending, meter, &mut pending_reservation)?;
                        pending.push((*child, element, Some(namespaces)));
                    }
                }
                NodeKind::Text { value, .. } => {
                    let text = document.create_text(value);
                    parent.append_child(text);
                    slots.record_node(|slots| &mut slots.texts, text.identity_key(), id, meter)?;
                }
                NodeKind::Comment(value) => {
                    let comment = document.create_comment(value);
                    parent.append_child(comment);
                    slots.record_node(
                        |slots| &mut slots.comments,
                        comment.identity_key(),
                        id,
                        meter,
                    )?;
                }
                NodeKind::ProcessingInstruction { target, value } => {
                    let instruction =
                        document.create_processing_instruction(target, value.as_deref());
                    parent.append_child(instruction);
                    slots.record_node(
                        |slots| &mut slots.instructions,
                        instruction.identity_key(),
                        id,
                        meter,
                    )?;
                }
            }
        }
        Ok(())
    })();
    drop(pending);
    meter.release_owned_bytes(pending_reservation);
    projected
}

fn semantic_projection_size(source: &Document) -> usize {
    sxd_document_no_unsafe::estimated_storage_bytes(semantic_projection_requirements(source))
}

/// The nodes, edges and strings projecting `source` stores.
fn semantic_projection_requirements(source: &Document) -> StorageRequirements {
    let mut requirements = StorageRequirements {
        roots: 1,
        elements: 1usize.saturating_add(source.logical_roots().len()),
        child_edges: 1usize.saturating_add(source.logical_roots().len()),
        interned_strings: 1usize.saturating_add(source.logical_roots().len()),
        string_bytes: DOCUMENTS_ELEMENT.len().saturating_add(
            source
                .logical_roots()
                .len()
                .saturating_mul(DOCUMENT_ELEMENT.len()),
        ),
        ..StorageRequirements::default()
    };
    for (_, node) in source.nodes() {
        match &node.kind {
            NodeKind::Root => {}
            NodeKind::Text { value, .. } => {
                requirements.texts = requirements.texts.saturating_add(1);
                requirements.child_edges = requirements.child_edges.saturating_add(1);
                requirements.interned_strings = requirements.interned_strings.saturating_add(1);
                requirements.string_bytes = requirements.string_bytes.saturating_add(value.len());
            }
            NodeKind::Comment(value) => {
                requirements.comments = requirements.comments.saturating_add(1);
                requirements.child_edges = requirements.child_edges.saturating_add(1);
                requirements.interned_strings = requirements.interned_strings.saturating_add(1);
                requirements.string_bytes = requirements.string_bytes.saturating_add(value.len());
            }
            NodeKind::ProcessingInstruction { target, value } => {
                requirements.processing_instructions =
                    requirements.processing_instructions.saturating_add(1);
                requirements.child_edges = requirements.child_edges.saturating_add(1);
                requirements.interned_strings = requirements
                    .interned_strings
                    .saturating_add(1 + usize::from(value.is_some()));
                requirements.string_bytes = requirements
                    .string_bytes
                    .saturating_add(target.len())
                    .saturating_add(value.as_deref().map_or(0, str::len));
            }
            NodeKind::Element {
                name,
                prefix,
                attributes,
                namespaces,
            } => {
                requirements.elements = requirements.elements.saturating_add(1);
                requirements.attributes = requirements.attributes.saturating_add(attributes.len());
                requirements.namespace_bindings = requirements
                    .namespace_bindings
                    .saturating_add(namespaces.len());
                requirements.child_edges = requirements.child_edges.saturating_add(1);
                requirements.interned_strings = requirements.interned_strings.saturating_add(
                    1 + usize::from(name.namespace.is_some()) + usize::from(prefix.is_some()),
                );
                requirements.string_bytes = requirements
                    .string_bytes
                    .saturating_add(name.local.len())
                    .saturating_add(name.namespace.as_deref().map_or(0, str::len))
                    .saturating_add(prefix.as_deref().map_or(0, str::len));
                for attribute in attributes {
                    requirements.interned_strings = requirements.interned_strings.saturating_add(
                        2 + usize::from(attribute.name.namespace.is_some())
                            + usize::from(attribute.prefix.is_some()),
                    );
                    requirements.string_bytes = requirements
                        .string_bytes
                        .saturating_add(attribute.name.local.len())
                        .saturating_add(attribute.name.namespace.as_deref().map_or(0, str::len))
                        .saturating_add(attribute.prefix.as_deref().map_or(0, str::len))
                        .saturating_add(attribute.value.len());
                }
                for namespace in namespaces.iter() {
                    requirements.interned_strings = requirements
                        .interned_strings
                        .saturating_add(1 + usize::from(namespace.prefix.is_some()));
                    requirements.string_bytes = requirements
                        .string_bytes
                        .saturating_add(namespace.prefix.as_deref().map_or(0, str::len))
                        .saturating_add(namespace.uri.len());
                }
            }
        }
    }
    requirements
}

fn split_pattern_branches(source: &str) -> Vec<&str> {
    let mut branches = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut quote = None;
    for (index, character) in source.char_indices() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '|' if depth == 0 => {
                branches.push(&source[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    branches.push(&source[start..]);
    branches
}

#[derive(Debug, Clone)]
pub(crate) enum XPathValue {
    NodeSet(Vec<SourceNode>),
    ResultTreeFragment(Arc<Document>),
    Boolean(bool),
    Number(f64),
    String(String),
    StoredExpression(String),
}
impl XPathValue {
    pub(crate) fn boolean(&self) -> bool {
        match self {
            Self::NodeSet(nodes) => !nodes.is_empty(),
            Self::ResultTreeFragment(_) => true,
            Self::Boolean(value) => *value,
            Self::Number(value) => *value != 0.0 && !value.is_nan(),
            Self::String(value) | Self::StoredExpression(value) => !value.is_empty(),
        }
    }
    pub(crate) fn into_temporary_string(
        self,
        evaluator: &Evaluator,
        meter: &mut Meter,
    ) -> Result<(String, usize)> {
        match self {
            Self::String(value) | Self::StoredExpression(value) => Ok((value, 0)),
            Self::NodeSet(nodes) => {
                let Some(node) = nodes.first() else {
                    return Ok((String::new(), 0));
                };
                evaluator.materialize_temporary_string_value(node, meter)
            }
            Self::ResultTreeFragment(document) => temporary_document_string(&document, meter),
            Self::Boolean(value) => {
                let value = if value { "true" } else { "false" };
                meter.charge(BudgetKind::OwnedBytes, value.len())?;
                let value = String::from(value);
                let retained =
                    reconcile_owned_string_capacity(meter, value.len(), value.capacity())?;
                Ok((value, retained))
            }
            Self::Number(value) => {
                // XPath decimal expansion of a finite f64 needs at most 327 bytes (the negative
                // smallest subnormal is the longest). Reserve that bound before formatting.
                const MAX_XPATH_F64_BYTES: usize = 327;
                meter.charge(BudgetKind::OwnedBytes, MAX_XPATH_F64_BYTES)?;
                let value = super::value::format_xpath_number(value);
                let retained =
                    reconcile_owned_string_capacity(meter, MAX_XPATH_F64_BYTES, value.capacity())?;
                Ok((value, retained))
            }
        }
    }

    pub(crate) fn into_fully_metered_temporary_string(
        self,
        evaluator: &Evaluator,
        meter: &mut Meter,
    ) -> Result<(String, usize)> {
        match self {
            Self::String(value) | Self::StoredExpression(value) => {
                let retained = value.capacity();
                meter.charge(BudgetKind::OwnedBytes, retained)?;
                Ok((value, retained))
            }
            value => value.into_temporary_string(evaluator, meter),
        }
    }
    pub(crate) fn into_number(self, evaluator: &Evaluator, meter: &mut Meter) -> Result<f64> {
        match self {
            Self::Number(value) => Ok(value),
            Self::Boolean(true) => Ok(1.0),
            Self::Boolean(false) => Ok(0.0),
            Self::String(value) | Self::StoredExpression(value) => {
                metered_xpath_number(&value, meter)
            }
            Self::NodeSet(nodes) => {
                let Some(node) = nodes.first() else {
                    return Ok(f64::NAN);
                };
                if let Some(value) = evaluator.borrowed_leaf_string_value(node) {
                    return metered_xpath_number(value, meter);
                }
                let (value, temporary_bytes) =
                    evaluator.materialize_temporary_string_value(node, meter)?;
                let number = metered_xpath_number(&value, meter);
                meter.release_owned_bytes(temporary_bytes);
                number
            }
            Self::ResultTreeFragment(document) => {
                let (value, temporary_bytes) = temporary_document_string(&document, meter)?;
                let number = metered_xpath_number(&value, meter);
                meter.release_owned_bytes(temporary_bytes);
                number
            }
        }
    }
}

fn temporary_document_string(document: &Document, meter: &mut Meter) -> Result<(String, usize)> {
    let mut length = 0usize;
    document.try_visit_string_value(
        document.root(),
        |work| meter.charge(BudgetKind::XPathOperations, work),
        |value| length = length.saturating_add(value.len()),
    )?;
    meter.charge(BudgetKind::OwnedBytes, length)?;
    let mut output = String::with_capacity(length);
    let retained = reconcile_owned_string_capacity(meter, length, output.capacity())?;
    if let Err(error) = document.try_visit_string_value(
        document.root(),
        |work| meter.charge(BudgetKind::XPathOperations, work),
        |value| output.push_str(value),
    ) {
        meter.release_owned_bytes(retained);
        return Err(error);
    }
    Ok((output, retained))
}

fn reconcile_owned_string_capacity(
    meter: &mut Meter,
    expected: usize,
    actual: usize,
) -> Result<usize> {
    if actual < expected {
        meter.release_owned_bytes(expected - actual);
    } else if actual > expected
        && let Err(error) = meter.charge(BudgetKind::OwnedBytes, actual - expected)
    {
        meter.release_owned_bytes(expected);
        return Err(error);
    }
    Ok(actual)
}

fn metered_xpath_number(value: &str, meter: &mut Meter) -> Result<f64> {
    meter.charge(BudgetKind::XPathOperations, value.len())?;
    Ok(xpath_number(value))
}

pub(crate) fn xpath_number(value: &str) -> f64 {
    parse_xpath_number(value).unwrap_or(f64::NAN)
}

pub(crate) fn parse_xpath_number(value: &str) -> Option<f64> {
    // XPath 1.0 §§3.5 and 3.7 permit only decimal Number tokens, not host-language
    // spellings such as NaN or infinity: https://www.w3.org/TR/1999/REC-xpath-19991116/#numbers
    let trimmed = value.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    trimmed.strip_prefix('-').map_or_else(
        || parse_xpath_number_token(trimmed),
        |magnitude| parse_xpath_number_token(magnitude).map(|value| -value),
    )
}

pub(crate) fn parse_xpath_number_token(value: &str) -> Option<f64> {
    // XPath 1.0 section 3.7, productions 30-31, has no sign or exponent:
    // https://www.w3.org/TR/1999/REC-xpath-19991116/#exprlex
    let valid = !value.is_empty()
        && value.split_once('.').map_or_else(
            || value.chars().all(|character| character.is_ascii_digit()),
            |(integer, fraction)| {
                (integer.is_empty() || integer.chars().all(|c| c.is_ascii_digit()))
                    && !(integer.is_empty() && fraction.is_empty())
                    && fraction.chars().all(|c| c.is_ascii_digit())
            },
        );
    valid.then(|| value.parse().ok()).flatten()
}

const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";

struct ExpandedXIncludeDocument {
    document: Document,
    principal_mapping: Option<HashMap<NodeId, NodeId>>,
    principal_mapping_owned_bytes: usize,
    retained_owned_bytes: usize,
    retained_namespace_bytes: usize,
}

#[derive(Clone, Copy)]
struct PendingXIncludeNode {
    source: NodeId,
    target_parent: NodeId,
    preserve_context: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum XIncludeDocumentIdentity {
    InMemory(usize),
    External(ResourceIdentity),
}

#[derive(Debug)]
struct XIncludeChainEntry {
    document: XIncludeDocumentIdentity,
    document_owned_bytes: usize,
    selected_root: Vec<usize>,
    selected_root_owned_bytes: usize,
}

impl PartialEq for XIncludeChainEntry {
    fn eq(&self, other: &Self) -> bool {
        self.document == other.document && self.selected_root == other.selected_root
    }
}

impl Eq for XIncludeChainEntry {}

#[derive(Default)]
struct XIncludeChain {
    entries: Vec<XIncludeChainEntry>,
    reserved_owned_bytes: usize,
}

impl XIncludeChain {
    fn contains(&self, document: &XIncludeDocumentIdentity, selected_root: &[usize]) -> bool {
        self.entries
            .iter()
            .any(|entry| &entry.document == document && entry.selected_root == selected_root)
    }

    fn contains_external(&self, identity: &ResourceIdentity, selected_root: &[usize]) -> bool {
        self.entries.iter().any(|entry| {
            matches!(
                &entry.document,
                XIncludeDocumentIdentity::External(candidate) if candidate == identity
            ) && entry.selected_root == selected_root
        })
    }

    fn push(&mut self, entry: XIncludeChainEntry, meter: &mut Meter) -> Result<()> {
        if let Err(error) =
            reserve_temporary_vec_slot(&mut self.entries, meter, &mut self.reserved_owned_bytes)
        {
            meter.release_owned_bytes(
                entry
                    .document_owned_bytes
                    .saturating_add(entry.selected_root_owned_bytes),
            );
            return Err(error);
        }
        self.entries.push(entry);
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "each pop follows the push of the inclusion it leaves"
    )]
    fn pop(&mut self, meter: &mut Meter) {
        let entry = self.entries.pop().expect("XInclude chain entry was pushed");
        meter.release_owned_bytes(
            entry
                .document_owned_bytes
                .saturating_add(entry.selected_root_owned_bytes),
        );
    }
}

fn clone_xinclude_identity(
    identity: &XIncludeDocumentIdentity,
    meter: &mut Meter,
) -> Result<(XIncludeDocumentIdentity, usize)> {
    if let XIncludeDocumentIdentity::External(identity) = identity {
        let (identity, retained) = clone_resource_identity(identity, meter)?;
        return Ok((XIncludeDocumentIdentity::External(identity), retained));
    }
    Ok((identity.clone(), 0))
}

fn clone_resource_identity(
    identity: &ResourceIdentity,
    meter: &mut Meter,
) -> Result<(ResourceIdentity, usize)> {
    let estimated = identity.0.len();
    meter.charge(BudgetKind::OwnedBytes, estimated)?;
    let cloned = identity.clone();
    let retained = cloned.0.capacity();
    if retained > estimated {
        if let Err(error) = meter.charge(BudgetKind::OwnedBytes, retained - estimated) {
            meter.release_owned_bytes(estimated);
            return Err(error);
        }
    } else {
        meter.release_owned_bytes(estimated - retained);
    }
    Ok((cloned, retained))
}

fn xinclude_selected_path(
    document: &Document,
    mut selected: NodeId,
    meter: &mut Meter,
) -> Result<(Vec<usize>, usize)> {
    let mut path = Vec::new();
    let mut reserved_owned_bytes = 0usize;
    let result = (|| {
        while let Some(parent) = document
            .node(selected)
            .ok_or_else(|| Error::Xml("XInclude selected node is stale".into()))?
            .parent
        {
            let index = document
                .node(parent)
                .and_then(|node| node.children.iter().position(|child| *child == selected))
                .ok_or_else(|| Error::Xml("XInclude selected node has a stale parent".into()))?;
            reserve_temporary_vec_slot(&mut path, meter, &mut reserved_owned_bytes)?;
            path.push(index);
            selected = parent;
        }
        path.reverse();
        Ok(())
    })();
    if let Err(error) = result {
        meter.release_owned_bytes(reserved_owned_bytes);
        return Err(error);
    }
    Ok((path, reserved_owned_bytes))
}

struct XIncludeTraversal<'a> {
    source_identity: &'a XIncludeDocumentIdentity,
    chain: &'a mut XIncludeChain,
}

/// `error` from a resolver or a parser, in the run's units: a read or a
/// parse refused past the workspace it was offered (its own storage, or its
/// namespace scopes, offered from the same remainder) reports the octets of
/// that read alone, so it is charged to the run, whose refusal names the
/// run's total and limit.
fn workspace_refusal(error: Error, meter: &mut Meter) -> Error {
    if let Error::Budget {
        kind: BudgetKind::OwnedBytes | BudgetKind::NamespaceScopeBytes,
        actual,
        ..
    } = error
    {
        match meter.charge(BudgetKind::OwnedBytes, actual) {
            Err(refusal) => return refusal,
            // Within what the run has left, the read took nothing either.
            Ok(()) => meter.release_owned_bytes(actual),
        }
    }
    error
}

fn expand_xinclude_document(
    source: &Document,
    source_identity: &XIncludeDocumentIdentity,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    identities: &mut HashMap<ResourceIdentity, ResolvedResource>,
    depth: usize,
    selected_root: Option<NodeId>,
) -> Result<ExpandedXIncludeDocument> {
    let mut chain = XIncludeChain::default();
    let result = expand_xinclude_document_in_chain(
        source,
        resolver,
        meter,
        identities,
        &mut XIncludeTraversal {
            source_identity,
            chain: &mut chain,
        },
        depth,
        selected_root,
    );
    meter.release_owned_bytes(chain.reserved_owned_bytes);
    result
}

struct XIncludeOutput<'a> {
    document: &'a mut Document,
    principal_mapping: &'a mut HashMap<NodeId, NodeId>,
    pending: &'a mut Vec<PendingXIncludeNode>,
    retained_owned_bytes: &'a mut usize,
    retained_namespace_bytes: &'a mut usize,
}

impl XIncludeOutput<'_> {
    fn append_source_node(
        &mut self,
        source: &Document,
        node: &super::model::Node,
        pending: PendingXIncludeNode,
        meter: &mut Meter,
    ) -> Result<()> {
        let PendingXIncludeNode {
            source: source_id,
            target_parent,
            preserve_context,
        } = pending;
        let Some(target) = self.document.append_node_from(target_parent, node) else {
            return Ok(());
        };
        if preserve_context {
            let mut delta = RetainedBytesDelta::default();
            let preserved = preserve_xinclude_context(
                source,
                source_id,
                self.document,
                (target_parent, target),
                &mut delta,
                meter,
            );
            // What the steps that completed changed is the output's, also
            // when a later step failed: its cleanup releases it.
            delta.apply(self.retained_owned_bytes);
            preserved?;
        }
        self.principal_mapping.insert(source_id, target);
        self.pending
            .extend(node.children.iter().rev().map(|child| PendingXIncludeNode {
                source: *child,
                target_parent: target,
                preserve_context: false,
            }));
        Ok(())
    }

    fn append_content(
        &mut self,
        source: &Document,
        target_parent: NodeId,
        fallback: Option<NodeId>,
        result: std::result::Result<XIncludeContent, XIncludeFailure>,
        meter: &mut Meter,
    ) -> Result<()> {
        match result {
            Ok(XIncludeContent::Xml(included)) => {
                self.append_xml(&included, target_parent, meter)?;
            }
            Ok(XIncludeContent::Text {
                value,
                value_reservation,
                base_uri,
                base_uri_reservation,
            }) => {
                *self.retained_owned_bytes = self.retained_owned_bytes.saturating_add(
                    self.document.push_precharged_text_coalesced(
                        target_parent,
                        value,
                        value_reservation,
                        base_uri,
                        base_uri_reservation,
                        meter,
                    )?,
                );
            }
            Err(XIncludeFailure::Fatal(error)) => return Err(error),
            Err(XIncludeFailure::Resource(error)) => {
                let Some(fallback) = fallback else {
                    return Err(error);
                };
                if let Some(fallback) = source.node(fallback) {
                    self.pending
                        .extend(
                            fallback
                                .children
                                .iter()
                                .rev()
                                .map(|child| PendingXIncludeNode {
                                    source: *child,
                                    target_parent,
                                    preserve_context: true,
                                }),
                        );
                }
            }
        }
        Ok(())
    }

    fn append_xml(
        &mut self,
        included: &ExpandedXIncludeDocument,
        target_parent: NodeId,
        meter: &mut Meter,
    ) -> Result<()> {
        let included_nodes = included.document.node_count();
        let copied_bytes = included.document.estimated_clone_bytes();
        let remap_bytes = xinclude_remap_bytes(included_nodes);
        meter.charge(
            BudgetKind::OwnedBytes,
            copied_bytes.saturating_add(remap_bytes),
        )?;
        let mut delta = RetainedBytesDelta::default();
        let copied = self.copy_included(included, target_parent, &mut delta, meter);
        // The copy's storage: what was charged for it, changed by its
        // fixups. A replaced xml:base was a value of the copy, released when
        // it was replaced, so it leaves the copy's count, not the output's.
        let mut copy_bytes = copied_bytes;
        delta.apply(&mut copy_bytes);
        if let Err(error) = copied {
            // The output is dropped with the inclusion: its copy, the copy's
            // scratch and the included document's own reservations go back.
            meter.release_owned_bytes(
                copy_bytes
                    .saturating_add(remap_bytes)
                    .saturating_add(included.retained_owned_bytes),
            );
            return Err(error);
        }
        let disposable_bytes = included
            .retained_owned_bytes
            .saturating_sub(included.retained_namespace_bytes);
        meter.release_owned_bytes(remap_bytes.saturating_add(disposable_bytes));
        *self.retained_owned_bytes = self
            .retained_owned_bytes
            .saturating_add(copy_bytes)
            .saturating_add(included.retained_namespace_bytes);
        *self.retained_namespace_bytes = self
            .retained_namespace_bytes
            .saturating_add(included.retained_namespace_bytes);
        Ok(())
    }

    /// Copies `included` under `target_parent` and merges its IDs and
    /// unparsed entities into the output, within the reservation
    /// [`Self::append_xml`] made for it; what its fixups changed of the
    /// copy's storage goes to `delta`, whether it completes or fails.
    fn copy_included(
        &mut self,
        included: &ExpandedXIncludeDocument,
        target_parent: NodeId,
        delta: &mut RetainedBytesDelta,
        meter: &mut Meter,
    ) -> Result<()> {
        let mut included_mapping = HashMap::with_capacity(included.document.node_count());
        if let Some(root) = included.document.node(included.document.root()) {
            for child in root.children.iter().copied() {
                let target = self.document.append_subtree_from(
                    target_parent,
                    &included.document,
                    child,
                    &mut included_mapping,
                    meter,
                )?;
                preserve_xinclude_context(
                    &included.document,
                    child,
                    self.document,
                    (target_parent, target),
                    delta,
                    meter,
                )?;
            }
        }
        self.document
            .remap_ids_from(&included.document, &included_mapping)?;
        self.document
            .merge_unparsed_entities_from(&included.document, self.document.root())
    }
}

fn expand_xinclude_document_in_chain(
    source: &Document,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    identities: &mut HashMap<ResourceIdentity, ResolvedResource>,
    traversal: &mut XIncludeTraversal<'_>,
    depth: usize,
    selected_root: Option<NodeId>,
) -> Result<ExpandedXIncludeDocument> {
    meter.recursion_with_ceiling(depth, XINCLUDE_RECURSION_DEPTH_CEILING)?;
    let (source_nodes, source_clone_bytes) = selected_root.map_or_else(
        || (source.node_count(), source.estimated_clone_bytes()),
        |root| source.estimated_subtree_projection(root),
    );
    let mapping_bytes = xinclude_remap_bytes(source_nodes);
    let pending_bytes = xinclude_pending_bytes(source_nodes);
    meter.charge(
        BudgetKind::OwnedBytes,
        source_clone_bytes
            .saturating_add(mapping_bytes)
            .saturating_add(pending_bytes),
    )?;
    let mut retained_owned_bytes = source_clone_bytes.saturating_add(mapping_bytes);
    let mut retained_namespace_bytes = 0usize;
    let base_uri = source
        .node(source.root())
        .and_then(|node| node.base_uri.clone());
    let mut output = Document::empty(base_uri);
    // The copy keeps the root's base URI, and with it the values it was resolved from.
    let output_root = output.root();
    output.set_xml_base_components(output_root, source.xml_base_components(source.root()));
    let mut principal_mapping = HashMap::with_capacity(source_nodes);
    principal_mapping.insert(source.root(), output.root());
    let mut pending = Vec::with_capacity(source_nodes.saturating_sub(1));
    if let Some(selected_root) = selected_root {
        pending.push(PendingXIncludeNode {
            source: selected_root,
            target_parent: output.root(),
            preserve_context: false,
        });
    } else {
        pending.extend(
            source
                .node(source.root())
                .into_iter()
                .flat_map(|root| root.children.iter().rev())
                .map(|child| PendingXIncludeNode {
                    source: *child,
                    target_parent: output.root(),
                    preserve_context: false,
                }),
        );
    }
    let mut state = XIncludeOutput {
        document: &mut output,
        principal_mapping: &mut principal_mapping,
        pending: &mut pending,
        retained_owned_bytes: &mut retained_owned_bytes,
        retained_namespace_bytes: &mut retained_namespace_bytes,
    };
    let expanded = expand_pending_xinclude_nodes(
        source, resolver, meter, identities, traversal, depth, &mut state,
    )
    .and_then(|()| {
        output.remap_ids_from(source, &principal_mapping)?;
        output.merge_unparsed_entities_from(source, output.root())
    });
    if let Err(error) = expanded {
        // The output and its scratch are dropped, so their workspace goes
        // back; resources the operation caches keep their own charge.
        meter.release_owned_bytes(retained_owned_bytes.saturating_add(pending_bytes));
        return Err(error);
    }
    meter.release_owned_bytes(pending_bytes);
    Ok(ExpandedXIncludeDocument {
        document: output,
        principal_mapping: Some(principal_mapping),
        principal_mapping_owned_bytes: mapping_bytes,
        retained_owned_bytes,
        retained_namespace_bytes,
    })
}

/// Expands the nodes `state` has pending, in document order.
fn expand_pending_xinclude_nodes(
    source: &Document,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    identities: &mut HashMap<ResourceIdentity, ResolvedResource>,
    traversal: &mut XIncludeTraversal<'_>,
    depth: usize,
    state: &mut XIncludeOutput<'_>,
) -> Result<()> {
    while let Some(pending_node) = state.pending.pop() {
        let source_id = pending_node.source;
        let node = source
            .node(source_id)
            .ok_or_else(|| Error::Xml("XInclude source node is stale".into()))?;
        let is_include = matches!(
            &node.kind,
            NodeKind::Element { name, .. }
                if name.namespace.as_deref() == Some(XINCLUDE_NS) && name.local == "include"
        );
        if matches!(
            &node.kind,
            NodeKind::Element { name, .. }
                if name.namespace.as_deref() == Some(XINCLUDE_NS) && name.local == "fallback"
        ) {
            // XInclude 1.0 section 3.1 permits xi:fallback only as a direct xi:include child.
            // https://www.w3.org/TR/xinclude/#syntax
            return Err(Error::Xml(
                "xi:fallback must be a direct child of xi:include".into(),
            ));
        }
        if !is_include {
            state.append_source_node(source, node, pending_node, meter)?;
            continue;
        }
        let fallback = validate_xinclude_children(source, node)?;
        let result = resolve_xinclude(
            source, source_id, resolver, meter, identities, traversal, depth,
        );
        state.append_content(source, pending_node.target_parent, fallback, result, meter)?;
    }
    Ok(())
}

fn effective_xml_language(document: &Document, mut id: NodeId) -> Option<&str> {
    loop {
        let node = document.node(id)?;
        if let NodeKind::Element { attributes, .. } = &node.kind
            && let Some(language) = attributes.iter().find(|attribute| {
                attribute.name.namespace.as_deref() == Some("http://www.w3.org/XML/1998/namespace")
                    && attribute.name.local == "lang"
            })
        {
            return Some(language.value.as_str());
        }
        id = node.parent?;
    }
}

#[derive(Default)]
struct RetainedBytesDelta {
    added: usize,
    removed: usize,
}

impl RetainedBytesDelta {
    #[expect(
        clippy::expect_used,
        reason = "the delta was measured against the live cloned storage the count holds"
    )]
    fn apply(self, retained: &mut usize) {
        *retained = retained
            .checked_sub(self.removed)
            .and_then(|value| value.checked_add(self.added))
            .expect("XInclude retained-byte delta matches live cloned storage");
    }
}

/// Fixes up the `xml:base` and `xml:lang` of the top-level included `target`,
/// adding to `delta` what each step changed of the output's storage as it
/// completes, so a step that fails leaves the earlier one's change counted.
fn preserve_xinclude_context(
    source: &Document,
    source_id: NodeId,
    output: &mut Document,
    (target_parent, target): (NodeId, NodeId),
    delta: &mut RetainedBytesDelta,
    meter: &mut Meter,
) -> Result<()> {
    let base = preserve_xinclude_base(source, source_id, output, target_parent, target, meter)?;
    // Each sum is storage charged to the meter: far below the address space.
    delta.added += base.added;
    delta.removed += base.removed;
    delta.added +=
        preserve_xinclude_language(source, source_id, output, target_parent, target, meter)?;
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "the inclusion's fixup target is an element of the document, which stays present"
)]
fn preserve_xinclude_base(
    source: &Document,
    source_id: NodeId,
    output: &mut Document,
    target_parent: NodeId,
    target: NodeId,
    meter: &mut Meter,
) -> Result<RetainedBytesDelta> {
    if !matches!(
        output.node(target).map(|node| &node.kind),
        Some(NodeKind::Element { .. })
    ) {
        return Ok(RetainedBytesDelta::default());
    }
    let Some(acquired_base) = source
        .node(source_id)
        .and_then(|node| node.base_uri.as_deref())
    else {
        return Ok(RetainedBytesDelta::default());
    };
    let parent_base = output
        .node(target_parent)
        .and_then(|node| node.base_uri.as_deref());
    if parent_base == Some(acquired_base) {
        return Ok(RetainedBytesDelta::default());
    }

    // XInclude 1.0 section 4.5.5 requires a real xml:base attribute on each top-level included
    // element whose acquired base differs from the include parent's base, replacing an existing
    // attribute. Use the acquired absolute URI, one of the two representations allowed there.
    // https://www.w3.org/TR/xinclude/#base
    let existing = output.node(target).and_then(|node| match &node.kind {
        NodeKind::Element { attributes, .. } => attributes.iter().position(|attribute| {
            attribute.name.namespace.as_deref() == Some("http://www.w3.org/XML/1998/namespace")
                && attribute.name.local == "base"
        }),
        _ => None,
    });
    if let Some(index) = existing {
        meter.charge(BudgetKind::OwnedBytes, acquired_base.len())?;
        let value = acquired_base.to_owned();
        let node = output
            .node_mut(target)
            .expect("XInclude fixup target remains present");
        let NodeKind::Element { attributes, .. } = &mut node.kind else {
            unreachable!("XInclude base fixup target was checked as an element");
        };
        let retired = std::mem::replace(&mut attributes[index].value, value);
        let removed = retired.len();
        drop(retired);
        meter.release_owned_bytes(removed);
        return Ok(RetainedBytesDelta {
            added: acquired_base.len(),
            removed,
        });
    }

    let bytes = std::mem::size_of::<Attribute>()
        .saturating_add("http://www.w3.org/XML/1998/namespace".len())
        .saturating_add("base".len())
        .saturating_add("xml".len())
        .saturating_add(acquired_base.len());
    meter.charge(BudgetKind::OwnedBytes, bytes)?;
    // The copy kept the acquired base, so the attribute only names it.
    output.add_xml_base_fixup(target, acquired_base.to_owned());
    Ok(RetainedBytesDelta {
        added: bytes,
        removed: 0,
    })
}

fn preserve_xinclude_language(
    source: &Document,
    source_id: NodeId,
    output: &mut Document,
    target_parent: NodeId,
    target: NodeId,
    meter: &mut Meter,
) -> Result<usize> {
    let explicit_language = output.node(target).and_then(|node| match &node.kind {
        NodeKind::Element { attributes, .. } => attributes.iter().find(|attribute| {
            attribute.name.namespace.as_deref() == Some("http://www.w3.org/XML/1998/namespace")
                && attribute.name.local == "lang"
        }),
        _ => None,
    });
    if explicit_language.is_some() {
        return Ok(0);
    }
    if !matches!(
        output.node(target).map(|node| &node.kind),
        Some(NodeKind::Element { .. })
    ) {
        return Ok(0);
    }
    let original = effective_xml_language(source, source_id);
    if original == effective_xml_language(output, target_parent) {
        return Ok(0);
    }
    // XInclude 1.0 section 4.5.7 requires top-level included items to preserve their acquired
    // language; an empty xml:lang prevents accidental inheritance when no language was present.
    // https://www.w3.org/TR/xinclude/#language
    let value = original.unwrap_or_default();
    let bytes = std::mem::size_of::<Attribute>()
        .saturating_add("http://www.w3.org/XML/1998/namespace".len())
        .saturating_add("lang".len())
        .saturating_add("xml".len())
        .saturating_add(value.len());
    meter.charge(BudgetKind::OwnedBytes, bytes)?;
    let value = value.to_owned();
    output.add_default_attribute(
        target,
        Attribute {
            name: ExpandedName::new(Some("http://www.w3.org/XML/1998/namespace"), "lang"),
            prefix: Some("xml".into()),
            value,
        },
    )?;
    Ok(bytes)
}

fn validate_xinclude_children(source: &Document, include: &Node) -> Result<Option<NodeId>> {
    let mut fallback = None;
    for child in &include.children {
        let Some(Node {
            kind: NodeKind::Element { name, .. },
            ..
        }) = source.node(*child)
        else {
            continue;
        };
        if name.namespace.as_deref() == Some(XINCLUDE_NS) {
            // XInclude 1.0 section 3.1 permits local/foreign extension children (which are
            // ignored), but makes every XInclude-namespace child except one fallback fatal.
            // https://www.w3.org/TR/xinclude/#syntax
            if name.local != "fallback" {
                return Err(Error::Xml(format!(
                    "XInclude namespace child xi:{} is not permitted in xi:include",
                    name.local
                )));
            }
            if fallback.replace(*child).is_some() {
                return Err(Error::Xml(
                    "XInclude xi:include permits at most one xi:fallback child".into(),
                ));
            }
            // XInclude 1.0 section 3.2 requires ignored fallback content to remain completely
            // unexamined until a resource error activates it. Validation resumes when that
            // subtree is processed as replacement content.
            // https://www.w3.org/TR/xinclude/#fallback_element
        }
        // XInclude 1.0 sections 3.1 and 3.2 permit extension children and require their content
        // to remain unexamined. A fallback encountered by normal traversal is still rejected
        // unless its direct include parent consumed it here.
        // https://www.w3.org/TR/xinclude/#syntax
        // https://www.w3.org/TR/xinclude/#fallback_element
    }
    Ok(fallback)
}

fn select_xpointer_element(document: &Document, pointer: &str) -> Result<Option<NodeId>> {
    let pointer = pointer.trim_matches(is_xml_whitespace);
    if is_ncname(pointer) {
        return Ok(xpointer_id(document, pointer));
    }

    let bytes = pointer.as_bytes();
    let mut cursor = 0usize;
    let mut saw_part = false;
    while cursor < bytes.len() {
        while bytes
            .get(cursor)
            .is_some_and(|byte| byte_is_xml_whitespace(*byte))
        {
            cursor += 1;
        }
        if cursor == bytes.len() {
            break;
        }
        let scheme_start = cursor;
        while bytes.get(cursor).is_some_and(|byte| *byte != b'(') {
            if byte_is_xml_whitespace(bytes[cursor]) {
                return Err(Error::Unsupported(
                    "XInclude xpointer has whitespace before scheme data".into(),
                ));
            }
            cursor += 1;
        }
        let scheme = pointer.get(scheme_start..cursor).ok_or_else(|| {
            Error::Unsupported("XInclude xpointer scheme boundary is invalid UTF-8".into())
        })?;
        if cursor == bytes.len() || !is_xpointer_scheme_name(scheme) {
            return Err(Error::Unsupported(
                "XInclude xpointer has an invalid scheme name".into(),
            ));
        }
        cursor += 1;
        let data_start = cursor;
        let mut nested = 0usize;
        let data_end = loop {
            let byte = *bytes.get(cursor).ok_or_else(|| {
                Error::Unsupported("XInclude xpointer has unbalanced scheme data".into())
            })?;
            match byte {
                b'^' => {
                    let escaped = *bytes.get(cursor + 1).ok_or_else(|| {
                        Error::Unsupported("XInclude xpointer ends with an escape".into())
                    })?;
                    if !matches!(escaped, b'^' | b'(' | b')') {
                        return Err(Error::Unsupported(
                            "XInclude xpointer has an invalid scheme-data escape".into(),
                        ));
                    }
                    cursor += 2;
                }
                b'(' => {
                    nested += 1;
                    cursor += 1;
                }
                b')' if nested == 0 => break cursor,
                b')' => {
                    nested -= 1;
                    cursor += 1;
                }
                _ => cursor += 1,
            }
        };
        let data = pointer.get(data_start..data_end).ok_or_else(|| {
            Error::Unsupported("XInclude xpointer data boundary is invalid UTF-8".into())
        })?;
        cursor += 1;
        saw_part = true;
        // XPointer Framework section 3.3 skips unsupported schemes and continues left-to-right.
        // The unqualified element scheme does not use the namespace binding context.
        // https://www.w3.org/TR/xptr-framework/#scheme
        if scheme == "element"
            && let Some(selected) = select_xpointer_element_part(document, data)
        {
            return Ok(Some(selected));
        }
        // XPointer Framework section 3.3 defines `PointerPart (S? PointerPart)*`, so the next
        // scheme may begin immediately after this closing parenthesis.
        // https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#scheme
    }
    if !saw_part {
        return Err(Error::Unsupported("XInclude xpointer is empty".into()));
    }
    Ok(None)
}

fn select_xpointer_element_part(document: &Document, data: &str) -> Option<NodeId> {
    // XPointer element() section 3 defines either an NCName anchor, an absolute child sequence,
    // or an NCName followed by a child sequence. Child numbers are positive and count elements.
    // https://www.w3.org/TR/xptr-element/#language
    let (mut current, mut sequence) = if data.starts_with('/') {
        (document.root(), data)
    } else {
        let (anchor, suffix) = data
            .find('/')
            .map_or((data, ""), |slash| (&data[..slash], &data[slash..]));
        if !is_ncname(anchor) {
            return None;
        }
        (xpointer_id(document, anchor)?, suffix)
    };
    while !sequence.is_empty() {
        sequence = sequence.strip_prefix('/')?;
        let end = sequence.find('/').unwrap_or(sequence.len());
        let step = sequence.get(..end)?;
        if step.starts_with('0') || !step.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let position = step.parse::<usize>().ok()?;
        current = document
            .node(current)?
            .children
            .iter()
            .filter(|child| {
                matches!(
                    document.node(**child).map(|node| &node.kind),
                    Some(NodeKind::Element { .. })
                )
            })
            .nth(position - 1)
            .copied()?;
        sequence = sequence.get(end..)?;
    }
    matches!(
        document.node(current).map(|node| &node.kind),
        Some(NodeKind::Element { .. })
    )
    .then_some(current)
}

fn xpointer_id(document: &Document, value: &str) -> Option<NodeId> {
    document
        .ids()
        .find(|(candidate, root, _)| *candidate == value && *root == document.root())
        .map(|(_, _, owner)| owner)
}

fn is_xpointer_scheme_name(value: &str) -> bool {
    value.split_once(':').map_or_else(
        || is_ncname(value),
        |(prefix, local)| is_ncname(prefix) && is_ncname(local) && !local.contains(':'),
    )
}

const fn byte_is_xml_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn decode_document_fragment<'a>(
    fragment: &'a str,
    meter: &mut Meter,
) -> Result<(Cow<'a, str>, usize)> {
    let fragment = ValidatedXPointerFragment::new(fragment)?;
    let Some(decoded_len) = fragment.decoded_len() else {
        return Ok((Cow::Borrowed(fragment.source()), 0));
    };

    meter.charge(BudgetKind::OwnedBytes, decoded_len)?;
    let mut decoded = Vec::with_capacity(decoded_len);
    fragment.write_decoded_bytes(&mut decoded);
    let decoded = String::from_utf8(decoded).map_err(|_| {
        meter.release_owned_bytes(decoded_len);
        Error::Unsupported("validated URI fragment became invalid UTF-8".into())
    })?;
    Ok((Cow::Owned(decoded), decoded_len))
}

fn xinclude_pending_bytes(node_count: usize) -> usize {
    node_count.saturating_mul(std::mem::size_of::<PendingXIncludeNode>())
}

fn xinclude_remap_bytes(node_count: usize) -> usize {
    node_count.saturating_mul(
        std::mem::size_of::<(NodeId, NodeId)>().saturating_add(std::mem::size_of::<usize>()),
    )
}

enum XIncludeContent {
    Xml(ExpandedXIncludeDocument),
    Text {
        value: String,
        value_reservation: usize,
        base_uri: String,
        base_uri_reservation: usize,
    },
}

enum XIncludeFailure {
    Resource(Error),
    Fatal(Error),
}

fn resolve_xinclude(
    source: &Document,
    include: NodeId,
    resolver: &dyn Resolver,
    meter: &mut Meter,
    identities: &mut HashMap<ResourceIdentity, ResolvedResource>,
    traversal: &mut XIncludeTraversal<'_>,
    depth: usize,
) -> std::result::Result<XIncludeContent, XIncludeFailure> {
    let node = source
        .node(include)
        .ok_or_else(|| XIncludeFailure::Fatal(Error::Xml("XInclude node is stale".into())))?;
    let syntax = XIncludeSyntax::read(node, meter)?;
    let mut execution = XIncludeExecution {
        resolver,
        meter,
        identities,
        traversal,
        depth,
    };
    if syntax.href.is_empty() && syntax.parse == "xml" {
        return execution.same_document(source, syntax.xpointer);
    }
    let (resource, identity_is_new) = execution.acquire(node, &syntax)?;
    if syntax.parse == "text" {
        execution.text(resource, identity_is_new, syntax.encoding)
    } else {
        execution.xml(resource, identity_is_new, syntax.xpointer)
    }
}

struct XIncludeSyntax<'a> {
    attributes: &'a [super::model::Attribute],
    href: &'a str,
    parse: &'a str,
    xpointer: Option<&'a str>,
    encoding: Option<&'a str>,
}

impl<'a> XIncludeSyntax<'a> {
    fn read(
        node: &'a super::model::Node,
        meter: &mut Meter,
    ) -> std::result::Result<Self, XIncludeFailure> {
        let NodeKind::Element { attributes, .. } = &node.kind else {
            return Err(XIncludeFailure::Fatal(Error::Xml(
                "XInclude node is not an element".into(),
            )));
        };
        // XInclude 1.0 section 3.1 reserves unknown unprefixed attributes for future revisions and
        // requires 1.0 processors to ignore them; foreign-namespaced attributes are also extensible.
        // https://www.w3.org/TR/xinclude/#include_element
        let attribute = |local: &str| {
            attributes
                .iter()
                .find(|attribute| {
                    attribute.name.namespace.is_none() && attribute.name.local == local
                })
                .map(|attribute| attribute.value.as_str())
        };
        let href_attribute = attribute("href");
        // XInclude 1.0 section 3.1 requires printable ASCII negotiation values, even for
        // same-document includes: https://www.w3.org/TR/xinclude/#include_element
        for name in ["accept", "accept-language"] {
            if let Some(value) = attribute(name) {
                meter
                    .charge(BudgetKind::XPathOperations, value.len())
                    .map_err(XIncludeFailure::Fatal)?;
                if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
                    return Err(XIncludeFailure::Fatal(Error::Xml(format!(
                        "XInclude {name} must contain only printable ASCII"
                    ))));
                }
            }
        }
        let href = href_attribute.unwrap_or_default();
        let parse = attribute("parse").unwrap_or("xml");
        if !matches!(parse, "xml" | "text") {
            return Err(XIncludeFailure::Fatal(Error::Xml(format!(
                "unsupported XInclude parse mode {parse}"
            ))));
        }
        let xpointer = attribute("xpointer");
        let encoding = attribute("encoding");
        if parse == "text" && xpointer.is_some() {
            // XInclude 1.0 section 3.1 permits xpointer only when parse="xml".
            // https://www.w3.org/TR/xinclude/#include_element
            return Err(XIncludeFailure::Fatal(Error::Xml(
                "XInclude xpointer is not permitted with parse=\"text\"".into(),
            )));
        }
        // XInclude 1.0 section 3.1 says encoding has no effect in XML mode. Keep it available for
        // text decoding below, but do not reject or apply it when parse="xml".
        // https://www.w3.org/TR/xinclude/#include_element
        // XInclude 1.0 section 3.1 forbids fragment identifiers in href, including an empty
        // fragment; subresources are selected through the separate xpointer attribute.
        // https://www.w3.org/TR/xinclude/#include_element
        if href.contains('#') {
            return Err(XIncludeFailure::Fatal(Error::Xml(
                "XInclude href must not contain a fragment identifier".into(),
            )));
        }
        if href_attribute.is_none() && xpointer.is_none() {
            // XInclude 1.0 section 3.1 requires xpointer whenever href is omitted. Since xpointer
            // is permitted only for parse="xml", omitting href is always fatal in text mode.
            // https://www.w3.org/TR/xinclude/#include_element
            return Err(XIncludeFailure::Fatal(Error::Xml(
                "XInclude without href must provide xpointer".into(),
            )));
        }

        Ok(Self {
            attributes,
            href,
            parse,
            xpointer,
            encoding,
        })
    }

    fn attribute(&self, local: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name.namespace.is_none() && attribute.name.local == local)
            .map(|attribute| attribute.value.as_str())
    }
}

struct XIncludeExecution<'a, 'chain> {
    resolver: &'a dyn Resolver,
    meter: &'a mut Meter,
    identities: &'a mut HashMap<ResourceIdentity, ResolvedResource>,
    traversal: &'a mut XIncludeTraversal<'chain>,
    depth: usize,
}

impl XIncludeExecution<'_, '_> {
    fn same_document(
        &mut self,
        source: &Document,
        xpointer: Option<&str>,
    ) -> std::result::Result<XIncludeContent, XIncludeFailure> {
        let resolver = self.resolver;
        let meter = &mut *self.meter;
        let identities = &mut *self.identities;
        let traversal = &mut *self.traversal;
        let depth = self.depth;
        // XInclude 1.0 sections 3.1 and 4.2 define an empty location as the source infoset. Keep
        // this path inside the semantic document so it cannot accidentally acquire resolver
        // authority: https://www.w3.org/TR/xinclude/#include_element
        let selected_root = match xpointer {
            Some(pointer) => select_xpointer_element(source, pointer)
                .map_err(XIncludeFailure::Resource)?
                .ok_or_else(|| {
                    XIncludeFailure::Resource(Error::Unsupported(
                        "XInclude xpointer did not identify an element".into(),
                    ))
                })?,
            None => source.root(),
        };
        let (selected_path, selected_path_owned_bytes) =
            xinclude_selected_path(source, selected_root, meter).map_err(XIncludeFailure::Fatal)?;
        if traversal
            .chain
            .contains(traversal.source_identity, &selected_path)
        {
            meter.release_owned_bytes(selected_path_owned_bytes);
            // XInclude 1.0 section 4.2.7 identifies a loop by the include location and XPointer,
            // not by the resource alone. The selected node is the semantic identity of that pair,
            // including equivalent XPointer spellings: https://www.w3.org/TR/xinclude/#loops
            return Err(XIncludeFailure::Fatal(Error::Xml(
                "XInclude same-document cycle detected".into(),
            )));
        }
        let (document, document_owned_bytes) =
            clone_xinclude_identity(traversal.source_identity, meter).map_err(|error| {
                meter.release_owned_bytes(selected_path_owned_bytes);
                XIncludeFailure::Fatal(error)
            })?;
        let entry = XIncludeChainEntry {
            document,
            document_owned_bytes,
            selected_root: selected_path,
            selected_root_owned_bytes: selected_path_owned_bytes,
        };
        traversal
            .chain
            .push(entry, meter)
            .map_err(XIncludeFailure::Fatal)?;
        let expanded = expand_xinclude_document_in_chain(
            source,
            resolver,
            meter,
            identities,
            traversal,
            depth.saturating_add(1),
            Some(selected_root),
        );
        traversal.chain.pop(meter);
        expanded
            .map(XIncludeContent::Xml)
            .map_err(XIncludeFailure::Fatal)
    }

    fn acquire(
        &mut self,
        node: &super::model::Node,
        syntax: &XIncludeSyntax<'_>,
    ) -> std::result::Result<(ResolvedResource, bool), XIncludeFailure> {
        let resolver = self.resolver;
        let meter = &mut *self.meter;
        let identities = &mut *self.identities;
        // Denied operations must not cross the resolver boundary. Charging before resolution also
        // bounds repeated failed attempts that are handled by xi:fallback.
        meter
            .charge(BudgetKind::ExternalDocuments, 1)
            .map_err(XIncludeFailure::Fatal)?;
        // XInclude 1.0 section 3.1 defines these values as HTTP content-negotiation inputs.
        // Preserve them without interpreting transport semantics.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#include_element
        // An authorization acquires nothing, so it carries no bound
        // (`ResolveRequest::most_bytes`).
        let request = ResolveRequest {
            uri: syntax.href,
            base_uri: node.base_uri.as_deref(),
            purpose: ResolvePurpose::XInclude,
            accept: syntax.attribute("accept"),
            accept_language: syntax.attribute("accept-language"),
            most_bytes: usize::MAX,
        };
        resolver
            .authorize(super::ResourceAccess::Request(request))
            .map_err(XIncludeFailure::Fatal)?;
        // The included resource is held in the workspace as a document's is.
        let read = request.holding_at_most(meter.remaining_owned_bytes());
        let resource = resolver.resolve(read).map_err(|error| match error {
            Error::ResourceNotFound { .. } | Error::Resolver { .. } => {
                XIncludeFailure::Resource(error)
            }
            error => XIncludeFailure::Fatal(workspace_refusal(error, meter)),
        })?;
        resolver
            .authorize(super::ResourceAccess::Retained {
                request,
                identity: &resource.identity,
            })
            .map_err(XIncludeFailure::Fatal)?;
        let identity_is_new = match identities.get(&resource.identity) {
            Some(previous) if previous != &resource => {
                return Err(XIncludeFailure::Fatal(Error::StaleResource {
                    identity: resource.identity,
                }));
            }
            Some(_) => false,
            None => true,
        };

        Ok((resource, identity_is_new))
    }

    fn text(
        &mut self,
        resource: ResolvedResource,
        identity_is_new: bool,
        encoding: Option<&str>,
    ) -> std::result::Result<XIncludeContent, XIncludeFailure> {
        let meter = &mut *self.meter;
        let identities = &mut *self.identities;
        // XInclude 1.0 section 4.3 gives external encoding information priority over the
        // xi:include encoding attribute. The resolver's explicit label and media-type charset
        // are both external information; only then may the attribute select an encoding.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
        let external_encoding = resource
            .encoding
            .as_deref()
            .or_else(|| resource.media_type.as_deref().and_then(media_type_charset));
        let xml_media_type = external_encoding.is_none()
            && resource
                .media_type
                .as_deref()
                .is_some_and(is_xml_media_type);
        let mode = if xml_media_type {
            XIncludeParseMode::TextXmlMediaType
        } else {
            XIncludeParseMode::Text
        };
        let mut value =
            decode_xinclude_resource(&resource, external_encoding.or(encoding), meter, mode)?;
        normalize_xinclude_text_line_endings(&mut value, meter).map_err(XIncludeFailure::Fatal)?;
        // XInclude 1.0 section 4.3 makes every character forbidden in XML documents a fatal
        // error, even after successful decoding: https://www.w3.org/TR/xinclude/#text_included
        if let Some(character) = value
            .value
            .chars()
            .find(|character| !super::lexical::is_xml10_character(*character))
        {
            return Err(XIncludeFailure::Fatal(Error::Xml(format!(
                "XInclude text resource contains forbidden XML character U+{:04X}",
                u32::from(character)
            ))));
        }
        let expected_uri_bytes = resource.canonical_uri.len();
        meter
            .charge(BudgetKind::OwnedBytes, expected_uri_bytes)
            .map_err(XIncludeFailure::Fatal)?;
        let canonical_uri = resource.canonical_uri.clone();
        let canonical_uri_reservation =
            reconcile_owned_string_capacity(meter, expected_uri_bytes, canonical_uri.capacity())
                .map_err(XIncludeFailure::Fatal)?;
        if identity_is_new {
            charge_resource_identity_cache_entry(&resource, meter)
                .map_err(XIncludeFailure::Fatal)?;
            identities.insert(resource.identity.clone(), resource);
        } else {
            meter.release_owned_bytes(resource.bytes.capacity());
        }
        Ok(XIncludeContent::Text {
            value: value.value,
            value_reservation: value.temporary_bytes,
            base_uri: canonical_uri,
            base_uri_reservation: canonical_uri_reservation,
        })
    }

    fn prepare_xml(
        &mut self,
        resource: ResolvedResource,
        xpointer: Option<&str>,
    ) -> std::result::Result<(ResolvedResource, XIncludeXmlSelection), XIncludeFailure> {
        let meter = &mut *self.meter;
        let traversal = &mut *self.traversal;
        // XInclude 1.0 section 4.2 delegates XML encoding to the higher-level protocol
        // and XML declaration; xi:include's own encoding attribute has no effect here.
        // https://www.w3.org/TR/2006/REC-xinclude-20061115/#xml
        let xml_encoding = resource
            .encoding
            .as_deref()
            .or_else(|| resource.media_type.as_deref().and_then(media_type_charset));
        let xml = decode_xinclude_resource(&resource, xml_encoding, meter, XIncludeParseMode::Xml)?;
        // XInclude 1.0 section 4.2 explicitly makes non-well-formed acquired XML a fatal error,
        // unlike resource acquisition/encoding failures that may activate xi:fallback.
        // https://www.w3.org/TR/xinclude/#xml
        let (document, parsed_reservation) =
            parse_external_document_metered(&xml.value, Some(&resource.canonical_uri), meter)
                .map_err(XIncludeFailure::Fatal)?;
        let selected_root = if let Some(pointer) = xpointer {
            // XInclude 1.0 section 4.2 requires the XPointer Framework and element() scheme and
            // classifies any XPointer error, including malformed syntax or an empty selection, as a
            // resource error that permits xi:fallback; malformed acquired XML remains fatal above.
            // https://www.w3.org/TR/xinclude/#fragment
            // https://www.w3.org/TR/xptr-framework/#scheme
            // https://www.w3.org/TR/xptr-element/#language
            match select_xpointer_element(&document, pointer).and_then(|selected| {
                selected.ok_or_else(|| {
                    Error::Unsupported("XInclude xpointer did not identify an element".into())
                })
            }) {
                Ok(selected) => Some(selected),
                Err(error) => {
                    meter.release_owned_bytes(parsed_reservation);
                    meter.release_owned_bytes(xml.temporary_bytes);
                    meter.release_owned_bytes(resource.bytes.capacity());
                    return Err(XIncludeFailure::Resource(error));
                }
            }
        } else {
            None
        };
        let selected_node = selected_root.unwrap_or_else(|| document.root());
        let (selected_path, selected_path_owned_bytes) =
            match xinclude_selected_path(&document, selected_node, meter) {
                Ok(selected) => selected,
                Err(error) => {
                    meter.release_owned_bytes(parsed_reservation);
                    meter.release_owned_bytes(xml.temporary_bytes);
                    meter.release_owned_bytes(resource.bytes.capacity());
                    return Err(XIncludeFailure::Fatal(error));
                }
            };
        if traversal
            .chain
            .contains_external(&resource.identity, &selected_path)
        {
            meter.release_owned_bytes(selected_path_owned_bytes);
            meter.release_owned_bytes(parsed_reservation);
            meter.release_owned_bytes(xml.temporary_bytes);
            meter.release_owned_bytes(resource.bytes.capacity());
            return Err(XIncludeFailure::Fatal(Error::Resolver {
                uri: resource.canonical_uri,
                message: "XInclude cycle detected".into(),
            }));
        }
        let retained_namespace_bytes =
            match document.retained_namespace_arena_bytes(selected_root, meter) {
                Ok(bytes) => bytes,
                Err(error) => {
                    meter.release_owned_bytes(selected_path_owned_bytes);
                    meter.release_owned_bytes(parsed_reservation);
                    meter.release_owned_bytes(xml.temporary_bytes);
                    meter.release_owned_bytes(resource.bytes.capacity());
                    return Err(XIncludeFailure::Fatal(error));
                }
            };

        Ok((
            resource,
            XIncludeXmlSelection {
                document,
                xml,
                parsed_reservation,
                selected_root,
                selected_path,
                selected_path_owned_bytes,
                retained_namespace_bytes,
            },
        ))
    }

    fn xml(
        &mut self,
        resource: ResolvedResource,
        identity_is_new: bool,
        xpointer: Option<&str>,
    ) -> std::result::Result<XIncludeContent, XIncludeFailure> {
        let (resource, mut selection) = self.prepare_xml(resource, xpointer)?;
        let (external_identity, resource_identity_owned_bytes, chain_entry) =
            prepare_xinclude_chain(&resource, &mut selection, self.meter)?;
        let XIncludeXmlSelection {
            document,
            xml,
            parsed_reservation,
            selected_root,
            retained_namespace_bytes,
            ..
        } = selection;
        let resolver = self.resolver;
        let meter = &mut *self.meter;
        let identities = &mut *self.identities;
        let traversal = &mut *self.traversal;
        let depth = self.depth;
        if identity_is_new {
            if let Err(error) = charge_resource_identity_cache_entry(&resource, meter) {
                meter.release_owned_bytes(
                    resource_identity_owned_bytes
                        .saturating_add(chain_entry.document_owned_bytes)
                        .saturating_add(chain_entry.selected_root_owned_bytes),
                );
                meter.release_owned_bytes(parsed_reservation);
                meter.release_owned_bytes(xml.temporary_bytes);
                meter.release_owned_bytes(resource.bytes.capacity());
                return Err(XIncludeFailure::Fatal(error));
            }
            let XIncludeDocumentIdentity::External(resource_identity) = &external_identity else {
                unreachable!("external XInclude identity")
            };
            identities.insert(resource_identity.clone(), resource);
        } else {
            meter.release_owned_bytes(resource.bytes.capacity());
        }
        if let Err(error) = traversal.chain.push(chain_entry, meter) {
            meter.release_owned_bytes(resource_identity_owned_bytes);
            meter.release_owned_bytes(parsed_reservation);
            meter.release_owned_bytes(xml.temporary_bytes);
            return Err(XIncludeFailure::Fatal(error));
        }
        let expanded = expand_xinclude_document_in_chain(
            &document,
            resolver,
            meter,
            identities,
            &mut XIncludeTraversal {
                source_identity: &external_identity,
                chain: traversal.chain,
            },
            depth.saturating_add(1),
            selected_root,
        );
        traversal.chain.pop(meter);
        meter.release_owned_bytes(resource_identity_owned_bytes);

        finish_xinclude_xml(
            expanded,
            parsed_reservation,
            xml.temporary_bytes,
            retained_namespace_bytes,
            meter,
        )
    }
}

struct XIncludeXmlSelection {
    document: Document,
    xml: MeteredDecodedResource,
    parsed_reservation: usize,
    selected_root: Option<NodeId>,
    selected_path: Vec<usize>,
    selected_path_owned_bytes: usize,
    retained_namespace_bytes: usize,
}

fn prepare_xinclude_chain(
    resource: &ResolvedResource,
    selection: &mut XIncludeXmlSelection,
    meter: &mut Meter,
) -> std::result::Result<(XIncludeDocumentIdentity, usize, XIncludeChainEntry), XIncludeFailure> {
    let selected_path_owned_bytes = selection.selected_path_owned_bytes;
    let parsed_reservation = selection.parsed_reservation;
    let xml = &selection.xml;
    let (resource_identity, resource_identity_owned_bytes) =
        match clone_resource_identity(&resource.identity, meter) {
            Ok(identity) => identity,
            Err(error) => {
                meter.release_owned_bytes(selected_path_owned_bytes);
                meter.release_owned_bytes(parsed_reservation);
                meter.release_owned_bytes(xml.temporary_bytes);
                meter.release_owned_bytes(resource.bytes.capacity());
                return Err(XIncludeFailure::Fatal(error));
            }
        };
    let external_identity = XIncludeDocumentIdentity::External(resource_identity);
    let (document_identity, document_owned_bytes) =
        match clone_xinclude_identity(&external_identity, meter) {
            Ok(identity) => identity,
            Err(error) => {
                meter.release_owned_bytes(resource_identity_owned_bytes);
                meter.release_owned_bytes(selected_path_owned_bytes);
                meter.release_owned_bytes(parsed_reservation);
                meter.release_owned_bytes(xml.temporary_bytes);
                meter.release_owned_bytes(resource.bytes.capacity());
                return Err(XIncludeFailure::Fatal(error));
            }
        };
    let chain_entry = XIncludeChainEntry {
        document: document_identity,
        document_owned_bytes,
        selected_root: std::mem::take(&mut selection.selected_path),
        selected_root_owned_bytes: selected_path_owned_bytes,
    };

    Ok((
        external_identity,
        resource_identity_owned_bytes,
        chain_entry,
    ))
}

fn finish_xinclude_xml(
    expanded: Result<ExpandedXIncludeDocument>,
    parsed_reservation: usize,
    decoded_reservation: usize,
    retained_namespace_bytes: usize,
    meter: &mut Meter,
) -> std::result::Result<XIncludeContent, XIncludeFailure> {
    match expanded {
        Ok(mut expanded) => {
            let transferred_from_parse = retained_namespace_bytes.min(parsed_reservation);
            let transferred_from_decode = retained_namespace_bytes - transferred_from_parse;
            if transferred_from_decode > decoded_reservation {
                meter.release_owned_bytes(parsed_reservation);
                meter.release_owned_bytes(decoded_reservation);
                return Err(XIncludeFailure::Fatal(Error::Xml(
                    "XInclude namespace retention exceeds parsed document storage".into(),
                )));
            }
            meter.release_owned_bytes(parsed_reservation - transferred_from_parse);
            meter.release_owned_bytes(decoded_reservation - transferred_from_decode);
            expanded.retained_owned_bytes = expanded
                .retained_owned_bytes
                .saturating_add(retained_namespace_bytes);
            expanded.retained_namespace_bytes = expanded
                .retained_namespace_bytes
                .saturating_add(retained_namespace_bytes);
            Ok(XIncludeContent::Xml(expanded))
        }
        Err(error) => {
            meter.release_owned_bytes(parsed_reservation);
            meter.release_owned_bytes(decoded_reservation);
            Err(XIncludeFailure::Fatal(error))
        }
    }
}

fn normalize_xinclude_text_line_endings(
    value: &mut MeteredDecodedResource,
    meter: &mut Meter,
) -> Result<()> {
    if !value.value.as_bytes().contains(&b'\r') {
        return Ok(());
    }

    let requested = value.value.len();
    meter.charge(BudgetKind::OwnedBytes, requested)?;
    let mut normalized = String::new();
    if let Err(error) = normalized.try_reserve_exact(requested) {
        meter.release_owned_bytes(requested);
        return Err(Error::Dynamic(format!(
            "failed to reserve XInclude line-normalization storage: {error}"
        )));
    }
    reconcile_replacement_growth(meter, requested, normalized.capacity())?;

    let mut characters = value.value.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\r' {
            if characters.peek() == Some(&'\n') {
                characters.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(character);
        }
    }

    let old_capacity = value.value.capacity();
    value.temporary_bytes = value
        .temporary_bytes
        .saturating_sub(old_capacity)
        .saturating_add(normalized.capacity());
    value.value = normalized;
    meter.release_owned_bytes(old_capacity);
    Ok(())
}

fn parse_external_document_metered(
    xml: &str,
    base_uri: Option<&str>,
    meter: &mut Meter,
) -> Result<(Document, usize)> {
    // The decoded-source reservation already covers one lexical payload copy. Reserve every
    // additional parser arena and traversal slot before untrusted tokenization starts.
    let workspace_reservation = parser_workspace_bytes(xml);
    meter.charge(BudgetKind::OwnedBytes, workspace_reservation)?;
    let structural_node_bytes = std::mem::size_of::<Node>()
        .saturating_add(std::mem::size_of::<NodeId>())
        .max(1);
    let remaining = meter.remaining_owned_bytes();
    let budget = ParseBudget::new(
        xml.len(),
        remaining / structural_node_bytes,
        meter.recursion_limit(),
        usize::MAX,
        remaining,
        remaining,
    )
    .with_parse_work_bytes(meter.parse_work_remaining())
    .with_xml_base(meter.xml_base_remaining())
    // Parsing and its xml:base resolution are both work under the execution's
    // ceiling, so they share what it leaves.
    .with_work_bytes(meter.work_remaining());
    // Every pass the parse made is the execution's work, whether it succeeded.
    let reported = Document::parse_with_budget_reported(xml, base_uri, budget);
    let document = match meter.charge_reported_parse_work(reported) {
        Ok(document) => document,
        Err(error) => {
            // The parser's workspace refusal counts from what it was offered;
            // the run's counts the reservation held beside it too.
            let error = workspace_refusal(error, meter);
            meter.release_owned_bytes(workspace_reservation);
            return Err(error);
        }
    };
    // One decoded-size reservation already represents parser-owned lexical payload. Reserve the
    // arena, indexes, and any semantic payload beyond that proxy until projection completes.
    let retained_reservation = document.estimated_owned_bytes().saturating_sub(xml.len());
    if retained_reservation < workspace_reservation {
        meter.release_owned_bytes(workspace_reservation - retained_reservation);
    } else if retained_reservation > workspace_reservation
        && let Err(error) = meter.charge(
            BudgetKind::OwnedBytes,
            retained_reservation - workspace_reservation,
        )
    {
        meter.release_owned_bytes(workspace_reservation);
        return Err(error);
    }
    Ok((document, retained_reservation))
}

#[derive(Clone, Copy)]
enum XIncludeParseMode {
    Xml,
    Text,
    TextXmlMediaType,
}

#[derive(Clone, Copy)]
enum ResourceDecodeMode {
    Xml,
    Text,
    XmlText,
}

fn decode_xinclude_resource(
    resource: &ResolvedResource,
    encoding: Option<&str>,
    meter: &mut Meter,
    mode: XIncludeParseMode,
) -> std::result::Result<MeteredDecodedResource, XIncludeFailure> {
    let source_owned_bytes = resource.bytes.capacity();
    let bytes = resource.bytes.as_slice();
    let (bytes, encoding, decode_mode) = match mode {
        XIncludeParseMode::Text => {
            let (bytes, encoding) = xinclude_text_payload(bytes, encoding);
            (bytes, Some(encoding), ResourceDecodeMode::Text)
        }
        XIncludeParseMode::TextXmlMediaType => (bytes, None, ResourceDecodeMode::XmlText),
        XIncludeParseMode::Xml => (bytes, encoding, ResourceDecodeMode::Xml),
    };
    decode_resource_metered_inner(bytes, source_owned_bytes, encoding, meter, decode_mode).map_err(
        |error| match error {
            MeteredDecodeError::Budget(error) => XIncludeFailure::Fatal(error),
            MeteredDecodeError::Decode(error) => classify_xinclude_decode_error(&error, mode),
        },
    )
}

fn classify_xinclude_decode_error(
    error: &xml_sec_xml_input::Error,
    mode: XIncludeParseMode,
) -> XIncludeFailure {
    // XInclude 1.0 sections 4.2 and 4.3 both classify a resource in an unsupported encoding as a
    // resource error. Invalid byte sequences and non-well-formed XML remain fatal; the mode is
    // explicit here so those two contracts cannot be accidentally collapsed into parser syntax.
    // https://www.w3.org/TR/xinclude/#xml
    // https://www.w3.org/TR/xinclude/#text_included
    let unsupported_encoding = matches!(
        error,
        xml_sec_xml_input::Error::UnsupportedByteEncoding(_)
            | xml_sec_xml_input::Error::UnsupportedEncoding(_)
    );
    let error = Error::Xml(error.to_string());
    match (mode, unsupported_encoding) {
        (
            XIncludeParseMode::Xml | XIncludeParseMode::Text | XIncludeParseMode::TextXmlMediaType,
            true,
        ) => XIncludeFailure::Resource(error),
        (
            XIncludeParseMode::Xml | XIncludeParseMode::Text | XIncludeParseMode::TextXmlMediaType,
            false,
        ) => XIncludeFailure::Fatal(error),
    }
}

fn xinclude_text_payload<'a>(bytes: &'a [u8], encoding: Option<&'a str>) -> (&'a [u8], &'a str) {
    // XInclude 1.0 section 4.3 says an encoding signature is not part of generic UTF text.
    // Select generic UTF byte order from that signature, then borrow past it so neither decoding
    // nor post-decode buffer shifting performs work for a character that must be discarded.
    // https://www.w3.org/TR/xinclude/#text_included
    let encoding = match encoding {
        Some(encoding) => encoding,
        None if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) => "UTF-32",
        None if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) => "UTF-32",
        None if bytes.starts_with(&[0xFE, 0xFF]) => "UTF-16",
        None if bytes.starts_with(&[0xFF, 0xFE]) => "UTF-16",
        None => "UTF-8",
    };
    if (encoding.eq_ignore_ascii_case("UTF-8") || encoding.eq_ignore_ascii_case("UTF8"))
        && let Some(payload) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF])
    {
        return (payload, encoding);
    }
    if encoding.eq_ignore_ascii_case("UTF-16") || encoding.eq_ignore_ascii_case("UTF16") {
        if let Some(payload) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            return (payload, "UTF-16BE");
        }
        if let Some(payload) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            return (payload, "UTF-16LE");
        }
    }
    if encoding.eq_ignore_ascii_case("UTF-32") || encoding.eq_ignore_ascii_case("UTF32") {
        if let Some(payload) = bytes.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
            return (payload, "UTF-32BE");
        }
        if let Some(payload) = bytes.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
            return (payload, "UTF-32LE");
        }
    }
    // Explicit-endian UTF-16/32 treats the leading U+FEFF as text, not a BOM.
    // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
    (bytes, encoding)
}

fn media_type_charset(media_type: &str) -> Option<&str> {
    media_type.split(';').skip(1).find_map(|parameter| {
        let (name, value) = parameter.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then_some(value)
    })
}

fn is_xml_media_type(media_type: &str) -> bool {
    let kind = media_type.split(';').next().unwrap_or(media_type).trim();
    if kind.eq_ignore_ascii_case("text/xml") || kind.eq_ignore_ascii_case("application/xml") {
        return true;
    }
    let Some((type_name, subtype)) = kind.split_once('/') else {
        return false;
    };
    // RFC 3023 section 7 uses +xml across top-level types (including image/svg+xml), so
    // XInclude 1.0 section 4.3 must apply XML encoding detection to all of them.
    // https://www.rfc-editor.org/rfc/rfc3023.html#section-7
    // https://www.w3.org/TR/2006/REC-xinclude-20061115/#text
    !type_name.is_empty()
        && subtype.len() > 4
        && subtype
            .get(subtype.len() - 4..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case("+xml"))
}

fn decode_resource_for_xml_parse(
    resource: &ResolvedResource,
    meter: &mut Meter,
) -> Result<MeteredDecodedResource> {
    decode_resource_metered(
        &resource.bytes,
        resource.bytes.capacity(),
        resource.encoding.as_deref(),
        meter,
        true,
    )
}

fn hash_entry_storage<K, V>() -> usize {
    std::mem::size_of::<(K, V)>().saturating_mul(2)
}

fn resource_identity_cache_entry_owned_bytes(resource: &ResolvedResource) -> usize {
    hash_entry_storage::<ResourceIdentity, ResolvedResource>()
        .saturating_add(resource.identity.0.len())
        .saturating_add(resource.canonical_uri.capacity())
        .saturating_add(resource.identity.0.capacity())
        .saturating_add(resource.bytes.capacity())
        .saturating_add(resource.media_type.as_ref().map_or(0, String::capacity))
        .saturating_add(resource.encoding.as_ref().map_or(0, String::capacity))
}

fn charge_resource_identity_cache_entry(
    resource: &ResolvedResource,
    meter: &mut Meter,
) -> Result<()> {
    // The decoder already reserves the complete resolver byte allocation. Charge the retained
    // container, key clone, URI, identity, and metadata before cache insertion.
    let additional = resource_identity_cache_entry_owned_bytes(resource)
        .saturating_sub(resource.bytes.capacity());
    meter.charge(BudgetKind::OwnedBytes, additional)
}

fn cache_new_resource_identity(
    identities: &mut HashMap<ResourceIdentity, ResolvedResource>,
    resource: ResolvedResource,
    meter: &mut Meter,
) -> Result<ResourceIdentity> {
    charge_resource_identity_cache_entry(&resource, meter)?;
    let identity = resource.identity.clone();
    identities.insert(identity.clone(), resource);
    Ok(identity)
}

fn resource_document_cache_entry_owned_bytes(identity: &ResourceIdentity) -> usize {
    hash_entry_storage::<ResourceIdentity, (SourceNode, Arc<ResourceIdentity>)>()
        .saturating_add(identity.0.len())
}

fn decode_resource_metered(
    bytes: &[u8],
    source_owned_bytes: usize,
    encoding: Option<&str>,
    meter: &mut Meter,
    parsed_xml: bool,
) -> Result<MeteredDecodedResource> {
    let mode = if parsed_xml {
        ResourceDecodeMode::Xml
    } else {
        ResourceDecodeMode::Text
    };
    decode_resource_metered_inner(bytes, source_owned_bytes, encoding, meter, mode).map_err(
        |error| match error {
            MeteredDecodeError::Budget(error) => error,
            MeteredDecodeError::Decode(error) => Error::Xml(error.to_string()),
        },
    )
}

struct MeteredDecodedResource {
    value: String,
    temporary_bytes: usize,
}

enum MeteredDecodeError {
    Budget(Error),
    Decode(xml_sec_xml_input::Error),
}

fn decode_resource_metered_inner(
    bytes: &[u8],
    source_owned_bytes: usize,
    encoding: Option<&str>,
    meter: &mut Meter,
    mode: ResourceDecodeMode,
) -> std::result::Result<MeteredDecodedResource, MeteredDecodeError> {
    let parsed_xml = matches!(mode, ResourceDecodeMode::Xml);
    // XML parsing retains one decoded source copy while the decoder's output is still live.
    let decoded_copies = if parsed_xml { 2 } else { 1 };
    let (used, limit) = meter
        .usage(BudgetKind::OwnedBytes)
        .map_err(MeteredDecodeError::Budget)?;
    debug_assert!(source_owned_bytes >= bytes.len());
    let Some(source_total) = used.checked_add(source_owned_bytes) else {
        return Err(MeteredDecodeError::Budget(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit,
            actual: usize::MAX,
        }));
    };
    if source_total > limit {
        return Err(MeteredDecodeError::Budget(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit,
            actual: source_total,
        }));
    }
    let available = limit - source_total;
    let maximum_decoded = available / decoded_copies;
    let decoded = match mode {
        ResourceDecodeMode::XmlText => {
            xml_sec_xml_input::decode_xml_text_bounded(bytes, encoding, maximum_decoded)
                .map(std::borrow::Cow::into_owned)
        }
        ResourceDecodeMode::Xml | ResourceDecodeMode::Text => {
            decode_resource(bytes, encoding, parsed_xml, maximum_decoded)
        }
    }
    .map_err(|error| match error {
        xml_sec_xml_input::Error::DecodedLimit { actual, .. } => {
            MeteredDecodeError::Budget(Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit,
                actual: used
                    .saturating_add(source_owned_bytes)
                    .saturating_add(actual.saturating_mul(decoded_copies)),
            })
        }
        error => MeteredDecodeError::Decode(error),
    })?;
    let parser_owned_bytes = if parsed_xml { decoded.len() } else { 0 };
    let temporary_bytes = decoded.capacity().saturating_add(parser_owned_bytes);
    let retained = source_owned_bytes.saturating_add(temporary_bytes);
    meter
        .charge(BudgetKind::OwnedBytes, retained)
        .map_err(MeteredDecodeError::Budget)?;
    Ok(MeteredDecodedResource {
        value: decoded,
        temporary_bytes,
    })
}

/// The semantic node behind each SXD arena slot, per arena. Projection fills
/// these, so a node the evaluator returns maps back without walking its siblings.
/// Every evaluator node lives in the one projection document (result fragments
/// and loaded documents are imported into the semantic document and projected
/// there), so the arena slot alone identifies it.
#[derive(Default)]
struct ProjectedSlots {
    elements: Vec<Option<NodeId>>,
    texts: Vec<Option<NodeId>>,
    comments: Vec<Option<NodeId>>,
    instructions: Vec<Option<NodeId>>,
    /// The owner and attribute index behind each attribute slot.
    attributes: Vec<Option<(NodeId, usize)>>,
    /// The inverse: the arena slot of each projected semantic node, by node id;
    /// the node's kind names the arena.
    sxd: Vec<Option<usize>>,
}

impl ProjectedSlots {
    /// Record that semantic node `id` projected to slot `key` of `arena`, in
    /// both directions.
    fn record_node(
        &mut self,
        arena: fn(&mut Self) -> &mut Vec<Option<NodeId>>,
        key: (usize, usize, usize),
        id: NodeId,
        meter: &mut Meter,
    ) -> Result<()> {
        Self::record(arena(self), key, id, meter)?;
        while self.sxd.len() <= id.0 {
            reserve_retained_vec_slot(&mut self.sxd, meter)?;
            self.sxd.push(None);
        }
        self.sxd[id.0] = Some(key.2);
        Ok(())
    }

    fn record<T>(
        slots: &mut Vec<Option<T>>,
        key: (usize, usize, usize),
        id: T,
        meter: &mut Meter,
    ) -> Result<()> {
        let (_, _, slot) = key;
        while slots.len() <= slot {
            reserve_retained_vec_slot(slots, meter)?;
            slots.push(None);
        }
        slots[slot] = Some(id);
        Ok(())
    }

    fn element(&self, element: &sxd_document_no_unsafe::dom::Element<'_>) -> Option<NodeId> {
        let (_, _, slot) = element.identity_key();
        self.elements.get(slot).copied().flatten()
    }
}

/// Maps semantic nodes to their projection. Paths and ordering derive from the
/// tree and two dense per-node tables, so nothing here is stored per path.
struct NodeMaps {
    /// Document-order rank of each node, across every projected document.
    ranks: Vec<usize>,
    /// Index within the parent's children; a logical root's is its document index.
    positions: Vec<usize>,
    slots: ProjectedSlots,
    next_order: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct NodeOrder(usize, u8, usize);

const UNPLACED: usize = usize::MAX;

impl NodeMaps {
    fn new(source: &Document, slots: ProjectedSlots, meter: &mut Meter) -> Result<Self> {
        let mut maps = Self {
            ranks: Vec::new(),
            positions: Vec::new(),
            slots,
            next_order: 0,
        };
        maps.extend(source, 0, meter)?;
        Ok(maps)
    }

    fn extend(&mut self, source: &Document, first_node: usize, meter: &mut Meter) -> Result<()> {
        for _ in first_node..source.nodes().len() {
            reserve_retained_vec_slot(&mut self.ranks, meter)?;
            self.ranks.push(UNPLACED);
            reserve_retained_vec_slot(&mut self.positions, meter)?;
            self.positions.push(UNPLACED);
        }
        let mut pending = Vec::new();
        let mut pending_bytes = 0usize;
        let placed = self.place_nodes(source, first_node, &mut pending, &mut pending_bytes, meter);
        drop(pending);
        meter.release_owned_bytes(pending_bytes);
        placed?;
        match source
            .nodes()
            .skip(first_node)
            .find(|(id, _)| self.ranks[id.0] == UNPLACED)
        {
            Some((id, _)) => Err(Error::Dynamic(format!(
                "semantic node {id:?} has no document path"
            ))),
            None => Ok(()),
        }
    }

    fn place_nodes(
        &mut self,
        source: &Document,
        first_node: usize,
        pending: &mut Vec<NodeId>,
        pending_bytes: &mut usize,
        meter: &mut Meter,
    ) -> Result<()> {
        for (document_index, logical_root) in source.logical_roots().iter().copied().enumerate() {
            if logical_root.0 < first_node {
                continue;
            }
            self.positions[logical_root.0] = document_index;
            reserve_temporary_vec_slot(pending, meter, pending_bytes)?;
            pending.push(logical_root);
            while let Some(parent) = pending.pop() {
                let node = source.node(parent).ok_or_else(|| {
                    Error::Dynamic(format!("stale semantic node {parent:?} in document path"))
                })?;
                self.ranks[parent.0] = self.next_order;
                self.next_order = self.next_order.saturating_add(1);
                for (index, child) in node.children.iter().copied().enumerate().rev() {
                    self.positions[child.0] = index;
                    reserve_temporary_vec_slot(pending, meter, pending_bytes)?;
                    pending.push(child);
                }
            }
        }
        Ok(())
    }

    fn rank(&self, id: NodeId) -> Option<usize> {
        self.ranks
            .get(id.0)
            .copied()
            .filter(|rank| *rank != UNPLACED)
    }

    fn order(&self, source: &Document, node: &SourceNode) -> Option<NodeOrder> {
        let rank = self.rank(source_node_owner(node))?.saturating_mul(3);
        Some(match node {
            SourceNode::Node(_) => NodeOrder(rank, 0, 0),
            SourceNode::Attribute { index, .. } => NodeOrder(rank, 2, *index),
            SourceNode::Namespace { owner, index } => {
                let NodeKind::Element { namespaces, .. } = &source.node(*owner)?.kind else {
                    return None;
                };
                // XPath 1.0 leaves namespace-axis order implementation-defined.
                // libxml2 exposes the implicit `xml` binding first and the
                // remaining declarations newest-first.
                let order = if namespaces.get(*index)?.prefix.as_deref() == Some("xml") {
                    0
                } else {
                    namespaces.len().saturating_sub(*index).saturating_add(1)
                };
                NodeOrder(rank, 1, order)
            }
        })
    }

    /// Entries of the ordinary path of a placed node: the container index and
    /// one position per level.
    fn path_len(&self, source: &Document, id: NodeId) -> Option<usize> {
        self.rank(id)?;
        let mut len = 1;
        let mut current = Some(id);
        while let Some(node) = current {
            len += 1;
            current = source.node(node)?.parent;
        }
        Some(len)
    }

    /// The ordinary path of `id`, whose [`Self::path_len`] the caller already
    /// read to admit its allocation.
    fn ordinary_path(&self, source: &Document, id: NodeId, len: usize) -> Option<Vec<usize>> {
        // Allocated at its exact length, which the caller admits beforehand.
        let mut path = vec![0; len];
        let mut current = Some(id);
        for slot in path.get_mut(1..)?.iter_mut().rev() {
            let node = current?;
            *slot = *self.positions.get(node.0)?;
            current = source.node(node)?.parent;
        }
        Some(path)
    }

    /// Heap bytes [`Self::path`] allocates for `node`, known before it does.
    fn path_bytes(&self, source: &Document, node: &SourceNode) -> Option<usize> {
        let len = self.path_len(source, source_node_owner(node))?;
        Self::path_bytes_of(source, node, len)
    }

    /// [`Self::path_bytes`] for an owner whose path length is already known.
    fn path_bytes_of(source: &Document, node: &SourceNode, len: usize) -> Option<usize> {
        let words = len.checked_mul(std::mem::size_of::<usize>())?;
        let owner = &source.node(source_node_owner(node))?.kind;
        let strings = match (node, owner) {
            (SourceNode::Node(_), _) => 0,
            (SourceNode::Attribute { index, .. }, NodeKind::Element { attributes, .. }) => {
                let name = &attributes.get(*index)?.name;
                name.namespace.as_ref().map_or(0, String::len) + name.local.len()
            }
            (SourceNode::Namespace { index, .. }, NodeKind::Element { namespaces, .. }) => {
                let namespace = namespaces.get(*index)?;
                namespace.prefix.as_ref().map_or(0, String::len) + namespace.uri.len()
            }
            _ => return None,
        };
        words.checked_add(strings)
    }

    fn path(&self, source: &Document, node: &SourceNode) -> Option<NodePath> {
        let len = self.path_len(source, source_node_owner(node))?;
        self.path_of(source, node, len)
    }

    /// [`Self::path`] for an owner whose path length is already known.
    fn path_of(&self, source: &Document, node: &SourceNode, len: usize) -> Option<NodePath> {
        let path = self.ordinary_path(source, source_node_owner(node), len)?;
        let owner = &source.node(source_node_owner(node))?.kind;
        Some(match (node, owner) {
            (SourceNode::Node(_), _) => NodePath::Ordinary(path),
            (SourceNode::Attribute { index, .. }, NodeKind::Element { attributes, .. }) => {
                let attribute = attributes.get(*index)?;
                NodePath::Attribute {
                    parent: path,
                    namespace: attribute.name.namespace.clone(),
                    local: attribute.name.local.clone(),
                }
            }
            (SourceNode::Namespace { index, .. }, NodeKind::Element { namespaces, .. }) => {
                let namespace = namespaces
                    .get(*index)
                    .filter(|namespace| xpath_namespace_is_visible(namespace))?;
                NodePath::Namespace {
                    parent: path,
                    prefix: namespace.prefix.clone().unwrap_or_default(),
                    uri: namespace.uri.clone(),
                }
            }
            _ => return None,
        })
    }

    /// The semantic node at `path`, the inverse of [`Self::path`].
    fn source_of_path(
        source: &Document,
        path: &NodePath,
        meter: &mut Meter,
    ) -> Result<Option<SourceNode>> {
        let ordinary = path.ordinary();
        let Some((&[0, document], children)) = ordinary.split_first_chunk::<2>() else {
            return Ok(None);
        };
        meter.charge(BudgetKind::XPathOperations, children.len())?;
        let Some(mut id) = source.logical_roots().get(document).copied() else {
            return Ok(None);
        };
        for index in children {
            let Some(child) = source.node(id).and_then(|node| node.children.get(*index)) else {
                return Ok(None);
            };
            id = *child;
        }
        // A path names an attribute or namespace node rather than indexing it,
        // so the owner's declarations are searched; the search is admitted first.
        if let (
            NodePath::Attribute { .. } | NodePath::Namespace { .. },
            Some(NodeKind::Element {
                attributes,
                namespaces,
                ..
            }),
        ) = (path, source.node(id).map(|node| &node.kind))
        {
            let declarations = if matches!(path, NodePath::Attribute { .. }) {
                attributes.len()
            } else {
                namespaces.len()
            };
            meter.charge(BudgetKind::XPathOperations, declarations)?;
        }
        Ok(match path {
            NodePath::Ordinary(_) => Some(SourceNode::Node(id)),
            NodePath::Attribute {
                namespace, local, ..
            } => attribute_of(source, id, namespace.as_deref(), local),
            NodePath::Namespace { prefix, uri, .. } => namespace_of(source, id, prefix, uri),
        })
    }

    /// The semantic node an evaluator result came from.
    fn source_of_sxd(
        &self,
        source: &Document,
        node: &nodeset::Node<'_>,
        meter: &mut Meter,
    ) -> Result<Option<SourceNode>> {
        let projected = |slots: &[Option<NodeId>], (_, _, slot): (usize, usize, usize)| {
            slots.get(slot).copied().flatten().map(SourceNode::Node)
        };
        Ok(match node {
            nodeset::Node::Root(_) => None,
            nodeset::Node::Element(node) => projected(&self.slots.elements, node.identity_key()),
            nodeset::Node::Text(node) => projected(&self.slots.texts, node.identity_key()),
            nodeset::Node::Comment(node) => projected(&self.slots.comments, node.identity_key()),
            nodeset::Node::ProcessingInstruction(node) => {
                projected(&self.slots.instructions, node.identity_key())
            }
            nodeset::Node::Attribute(attribute) => {
                let (_, _, slot) = attribute.identity_key();
                self.slots
                    .attributes
                    .get(slot)
                    .copied()
                    .flatten()
                    .map(|(owner, index)| SourceNode::Attribute { owner, index })
            }
            nodeset::Node::Namespace(namespace) => {
                let Some(owner) = self.slots.element(&namespace.parent) else {
                    return Ok(None);
                };
                // A namespace node has no arena slot: the owner's declarations
                // are searched, and that search is admitted before it runs.
                if let NodeKind::Element { namespaces, .. } = &source
                    .node(owner)
                    .ok_or_else(|| Error::Dynamic(format!("stale semantic node {owner:?}")))?
                    .kind
                {
                    meter.charge(BudgetKind::XPathOperations, namespaces.len())?;
                }
                namespace_of(source, owner, namespace.prefix(), namespace.uri())
            }
        })
    }

    /// The evaluator node of a semantic node, read from the arena slot its
    /// projection recorded rather than found by a walk or a name search.
    fn to_sxd<'d>(
        &self,
        source: &Document,
        document: SxdDocument<'d>,
        node: &SourceNode,
    ) -> Option<nodeset::Node<'d>> {
        let owner = source_node_owner(node);
        let slot = self.slots.sxd.get(owner.0).copied().flatten()?;
        let kind = &source.node(owner)?.kind;
        let projected: nodeset::Node<'d> = match kind {
            NodeKind::Root | NodeKind::Element { .. } => document.element_at_slot(slot)?.into(),
            NodeKind::Text { .. } => document.text_at_slot(slot)?.into(),
            NodeKind::Comment(_) => document.comment_at_slot(slot)?.into(),
            NodeKind::ProcessingInstruction { .. } => {
                document.processing_instruction_at_slot(slot)?.into()
            }
        };
        match (node, kind) {
            (SourceNode::Node(_), _) => Some(projected),
            (SourceNode::Attribute { index, .. }, NodeKind::Element { attributes, .. }) => {
                // Projection sets the attributes in source order and their names
                // are distinct, so the evaluator keeps each at its source index.
                let expected = &attributes.get(*index)?.name;
                let attribute = projected.element()?.attribute_at(*index)?;
                let name = attribute.name();
                let name = name.get();
                (name.local_part() == expected.local
                    && name.namespace_uri() == expected.namespace.as_deref())
                .then_some(nodeset::Node::Attribute(attribute))
            }
            (SourceNode::Namespace { index, .. }, NodeKind::Element { namespaces, .. }) => {
                let namespace = namespaces
                    .get(*index)
                    .filter(|namespace| xpath_namespace_is_visible(namespace))?;
                resolve_namespace_node(
                    &projected,
                    namespace.prefix.as_deref().unwrap_or_default(),
                    &namespace.uri,
                )
            }
            _ => None,
        }
    }

    fn project_value(
        &self,
        source: &Document,
        value: SxdValue<'_>,
        meter: &mut Meter,
    ) -> Result<XPathValue> {
        Ok(match value {
            SxdValue::Boolean(value) => XPathValue::Boolean(value),
            SxdValue::Number(value) => XPathValue::Number(value),
            SxdValue::String(value) => XPathValue::String(value),
            #[cfg(feature = "embedded")]
            SxdValue::AccountedString(text) => {
                let mut value = String::new();
                super::budget::append_metered_string(&mut value, text.as_str(), meter)?;
                XPathValue::String(value)
            }
            SxdValue::ResultTreeFragment(_, _) => {
                return Err(Error::Dynamic(
                    "result-tree fragment escaped without its owning document".into(),
                ));
            }
            SxdValue::Nodeset(nodes) => {
                let mut projected = projected_node_storage(nodes.size(), meter)?;
                // Steps add nodes in document order unless they cross axes or
                // documents; a result already in order is not sorted again.
                let mut previous = None;
                let mut ordered = true;
                for node in nodes {
                    meter.charge(BudgetKind::XPathOperations, 1)?;
                    if let Some(node) = self.source_of_sxd(source, &node, meter)? {
                        if ordered {
                            let order = self.order(source, &node);
                            ordered = previous <= order;
                            previous = order;
                        }
                        projected.push(node);
                    }
                }
                if !ordered {
                    // The evaluator's set yields nodes in hash order. Each
                    // node's key is computed once rather than per comparison;
                    // the key table is transient and admitted before it exists.
                    meter.check_additional(
                        BudgetKind::OwnedBytes,
                        projected
                            .len()
                            .saturating_mul(std::mem::size_of::<(Option<NodeOrder>, usize)>()),
                    )?;
                    projected.sort_by_cached_key(|node| self.order(source, node));
                }
                XPathValue::NodeSet(projected)
            }
        })
    }
}

/// The projection an `XPath` evaluation runs over, lent to the functions that
/// name evaluator nodes by path for the duration of that evaluation.
#[derive(Clone, Copy)]
struct ProjectedPaths<'a> {
    source: &'a Document,
    maps: &'a NodeMaps,
}

/// Where an evaluator node's path starts in the projected package.
enum PathOwner {
    /// The package root, whose path is empty.
    Root,
    /// The container of the logical documents, the root's only child.
    Documents,
    Projected(NodeId),
}

impl ProjectedPaths<'_> {
    fn owner(&self, node: &nodeset::Node<'_>) -> Option<PathOwner> {
        let slots = &self.maps.slots;
        let projected = |table: &[Option<NodeId>], (_, _, slot): (usize, usize, usize)| {
            table.get(slot).copied().flatten().map(PathOwner::Projected)
        };
        match node {
            nodeset::Node::Root(_) => Some(PathOwner::Root),
            nodeset::Node::Element(element) => slots
                .element(element)
                .map(PathOwner::Projected)
                .or_else(|| {
                    matches!(node.parent(), Some(nodeset::Node::Root(_)))
                        .then_some(PathOwner::Documents)
                }),
            nodeset::Node::Text(text) => projected(&slots.texts, text.identity_key()),
            nodeset::Node::Comment(comment) => projected(&slots.comments, comment.identity_key()),
            nodeset::Node::ProcessingInstruction(instruction) => {
                projected(&slots.instructions, instruction.identity_key())
            }
            nodeset::Node::Attribute(attribute) => {
                self.owner(&nodeset::Node::Element(attribute.parent()?))
            }
            nodeset::Node::Namespace(namespace) => {
                self.owner(&nodeset::Node::Element(namespace.parent))
            }
        }
    }

    /// The path of `node`, read from the per-node positions the projection
    /// recorded: one charged step per level, never a scan of siblings.
    /// Attribute and namespace leaves take their names from the evaluator
    /// node, which also exposes the implicit `xml` binding.
    fn path(
        &self,
        node: &nodeset::Node<'_>,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    ) -> std::result::Result<NodePath, function::Error> {
        let owner = self.owner(node).ok_or_else(outside_projection)?;
        let words = match owner {
            PathOwner::Root => 0,
            PathOwner::Documents => 1,
            PathOwner::Projected(id) => self
                .maps
                .path_len(self.source, id)
                .ok_or_else(outside_projection)?,
        };
        context.charge_work(words.max(1))?;
        let leaf = match node {
            nodeset::Node::Attribute(attribute) => {
                let name = attribute.name();
                let name = name.get();
                name.namespace_uri().map_or(0, str::len) + name.local_part().len()
            }
            nodeset::Node::Namespace(namespace) => namespace.prefix().len() + namespace.uri().len(),
            _ => 0,
        };
        context.reserve_temporary_allocation(words * std::mem::size_of::<usize>() + leaf)?;
        let parent = match owner {
            PathOwner::Root => Vec::new(),
            PathOwner::Documents => vec![0],
            PathOwner::Projected(id) => self
                .maps
                .ordinary_path(self.source, id, words)
                .ok_or_else(outside_projection)?,
        };
        Ok(match node {
            nodeset::Node::Attribute(attribute) => {
                let name = attribute.name();
                let name = name.get();
                NodePath::Attribute {
                    parent,
                    namespace: name.namespace_uri().map(str::to_owned),
                    local: name.local_part().to_owned(),
                }
            }
            nodeset::Node::Namespace(namespace) => NodePath::Namespace {
                parent,
                prefix: namespace.prefix().to_owned(),
                uri: namespace.uri().to_owned(),
            },
            _ => NodePath::Ordinary(parent),
        })
    }

    /// The logical document holding `node`, the second entry of its path,
    /// found by walking to its logical root without building the path. The
    /// package root and the documents container belong to none.
    fn document_index(
        &self,
        node: &nodeset::Node<'_>,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    ) -> std::result::Result<Option<usize>, function::Error> {
        let mut id = match self.owner(node).ok_or_else(outside_projection)? {
            PathOwner::Root | PathOwner::Documents => return Ok(None),
            PathOwner::Projected(id) => id,
        };
        loop {
            context.charge_work(1)?;
            match self.source.node(id).ok_or_else(outside_projection)?.parent {
                Some(parent) => id = parent,
                None => break,
            }
        }
        Ok(self
            .maps
            .positions
            .get(id.0)
            .copied()
            .filter(|position| *position != UNPLACED))
    }
}

fn outside_projection() -> function::Error {
    function::Error::Other {
        what: "node is outside the projected documents".into(),
    }
}

fn attribute_of(
    source: &Document,
    owner: NodeId,
    namespace: Option<&str>,
    local: &str,
) -> Option<SourceNode> {
    let NodeKind::Element { attributes, .. } = &source.node(owner)?.kind else {
        return None;
    };
    let index = attributes.iter().position(|attribute| {
        #[cfg(test)]
        ATTRIBUTE_SCANS.with(|count| count.set(count.get() + 1));
        attribute.name.namespace.as_deref() == namespace && attribute.name.local == local
    })?;
    Some(SourceNode::Attribute { owner, index })
}

#[cfg(test)]
thread_local! {
    static ATTRIBUTE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Attribute comparisons made by name lookups on this thread since the last call.
#[cfg(test)]
fn take_attribute_scans() -> usize {
    ATTRIBUTE_SCANS.with(|count| count.replace(0))
}

fn namespace_of(source: &Document, owner: NodeId, prefix: &str, uri: &str) -> Option<SourceNode> {
    let NodeKind::Element { namespaces, .. } = &source.node(owner)?.kind else {
        return None;
    };
    let index = namespaces.iter().position(|namespace| {
        xpath_namespace_is_visible(namespace)
            && namespace.prefix.as_deref().unwrap_or_default() == prefix
            && namespace.uri == uri
    })?;
    Some(SourceNode::Namespace { owner, index })
}

fn xpath_namespace_is_visible(namespace: &super::Namespace) -> bool {
    !namespace.uri.is_empty()
}

fn extend_node_base_uri_entries(
    source: &Document,
    maps: &NodeMaps,
    first_node: usize,
    index: &mut HashMap<Vec<usize>, Option<String>>,
    index_bytes: &mut usize,
    meter: &mut Meter,
) -> Result<()> {
    for (id, semantic_node) in source.nodes().skip(first_node) {
        let base_uri = semantic_node.base_uri.as_deref();
        let inherited = semantic_node
            .parent
            .and_then(|parent| source.node(parent))
            .and_then(|parent| parent.base_uri.as_deref());
        let is_logical_root = source.logical_roots().binary_search(&id).is_ok();
        if !is_logical_root && base_uri == inherited {
            continue;
        }
        let stale = || Error::Dynamic(format!("stale semantic node {id:?}"));
        let len = maps.path_len(source, id).ok_or_else(stale)?;
        meter.charge(
            BudgetKind::OwnedBytes,
            len.saturating_mul(std::mem::size_of::<usize>())
                .saturating_add(base_uri.map_or(0, str::len)),
        )?;
        let key = maps.ordinary_path(source, id, len).ok_or_else(stale)?;
        reserve_retained_hash_map_slot(index, meter, index_bytes)?;
        index.insert(key, base_uri.map(str::to_owned));
    }
    Ok(())
}

fn node_base_uri_at<'a>(
    index: &'a HashMap<Vec<usize>, Option<String>>,
    path: &NodePath,
) -> Option<&'a str> {
    let mut ordinary = path.ordinary();
    loop {
        if let Some(base_uri) = index.get(ordinary) {
            return base_uri.as_deref();
        }
        if ordinary.len() <= 2 {
            return None;
        }
        ordinary = &ordinary[..ordinary.len() - 1];
    }
}

#[expect(
    clippy::expect_used,
    reason = "a compiled pattern's prefixed name was checked to resolve a namespace"
)]
fn element_pattern_name_matches(
    lexical: &str,
    name: &super::ExpandedName,
    namespaces: &[(String, String)],
) -> Result<bool> {
    if let Some((_, local)) = lexical.split_once(':') {
        let namespace = pattern_name_namespace(lexical, namespaces)?
            .expect("a prefixed lexical name resolves a namespace");
        Ok(name.namespace.as_deref() == Some(namespace) && (local == "*" || name.local == local))
    } else {
        Ok(name.namespace.is_none() && name.local == lexical)
    }
}

fn pattern_name_namespace<'a>(
    lexical: &str,
    namespaces: &'a [(String, String)],
) -> Result<Option<&'a str>> {
    let Some((prefix, _)) = lexical.split_once(':') else {
        return Ok(None);
    };
    namespaces
        .iter()
        .find_map(|(candidate, uri)| (candidate == prefix).then_some(uri.as_str()))
        .map(Some)
        .ok_or_else(|| Error::Static(format!("unbound pattern namespace prefix {prefix}")))
}

fn quoted_pattern_literal(value: &str) -> Option<&str> {
    let quote = value.as_bytes().first().copied()?;
    if !matches!(quote, b'\'' | b'"') || value.as_bytes().last().copied() != Some(quote) {
        return None;
    }
    let literal = &value[1..value.len().checked_sub(1)?];
    (!literal.as_bytes().contains(&quote)).then_some(literal)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtensionCallKind {
    NodeSet,
    ObjectType,
    Replace,
    Split,
    Tokenize,
    DynamicEvaluate,
    DynamicMap,
    SaxonExpression,
    SaxonEval,
    SaxonEvaluate,
    SaxonLineNumber,
}

struct CompiledXPathInput<'document> {
    /// The engine form's index in the execution's cache.
    form: usize,
    context_node: nodeset::Node<'document>,
    operations: (usize, usize),
    extensions: (usize, usize),
}

struct XPathLimits {
    owned_bytes: (usize, usize),
    operations: (usize, usize),
    extensions: (usize, usize),
}

fn configure_xpath_limits(
    context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'_, '_>,
    meter: &Meter,
    adapter_workspace: usize,
) -> Result<XPathLimits> {
    let (owned_bytes, owned_bytes_limit) = meter.usage(BudgetKind::OwnedBytes)?;
    context.set_string_allocation_limit(
        owned_bytes_limit
            .saturating_sub(owned_bytes)
            .saturating_sub(adapter_workspace),
    );
    let (xpath_operations, xpath_operations_limit) = meter.usage(BudgetKind::XPathOperations)?;
    context.set_evaluation_work_limit(xpath_operations_limit.saturating_sub(xpath_operations));
    let (extension_operations, extension_operations_limit) =
        meter.usage(BudgetKind::ExtensionOperations)?;
    context
        .set_extension_work_limit(extension_operations_limit.saturating_sub(extension_operations));
    Ok(XPathLimits {
        owned_bytes: (owned_bytes, owned_bytes_limit),
        operations: (xpath_operations, xpath_operations_limit),
        extensions: (extension_operations, extension_operations_limit),
    })
}

#[expect(
    clippy::expect_used,
    reason = "a failed XPath work charge records the total it attempted"
)]
fn xpath_work_refusal(
    meter: &Meter,
    context: &sxd_xpath_no_unsafe::context::ScopedContext<'_, '_>,
    admission: &XPathAdmission,
    (xpath_operations, xpath_operations_limit): (usize, usize),
) -> Error {
    if let Some(attempted) = admission.ceiling_crossed.get() {
        return admission.refusal(meter, attempted);
    }
    let attempted = context
        .evaluation_work_exceeded()
        .expect("failed XPath work charge records its attempted total");
    Error::Budget {
        kind: BudgetKind::XPathOperations,
        limit: xpath_operations_limit,
        actual: xpath_operations.saturating_add(attempted),
    }
}

fn xpath_allocation_error(
    (owned_bytes, owned_bytes_limit): (usize, usize),
    adapter_workspace: usize,
    attempted: usize,
) -> Error {
    Error::Budget {
        kind: BudgetKind::OwnedBytes,
        limit: owned_bytes_limit,
        actual: owned_bytes
            .saturating_add(adapter_workspace)
            .saturating_add(attempted),
    }
}

struct XPathAdmission {
    work_remaining: usize,
    admitted_work: Cell<usize>,
    ceiling_crossed: Cell<Option<usize>>,
}

impl XPathAdmission {
    fn new(work_remaining: usize) -> Self {
        Self {
            work_remaining,
            admitted_work: Cell::new(0),
            ceiling_crossed: Cell::new(None),
        }
    }

    fn admit(&self, units: usize) -> std::result::Result<(), function::Error> {
        if let Some(total) = self
            .admitted_work
            .get()
            .checked_add(units)
            .filter(|total| *total <= self.work_remaining)
        {
            self.admitted_work.set(total);
            Ok(())
        } else {
            if self.ceiling_crossed.get().is_none() {
                // A total past usize::MAX is reported as that sentinel.
                self.ceiling_crossed
                    .set(Some(self.admitted_work.get().saturating_add(units)));
            }
            Err(function::Error::Other {
                what: "XSLT work ceiling exceeded".into(),
            })
        }
    }

    fn refusal(&self, meter: &Meter, attempted: usize) -> Error {
        Error::Budget {
            kind: BudgetKind::AggregateWork,
            limit: meter.work_ceiling(),
            actual: (meter.work_ceiling() - self.work_remaining).saturating_add(attempted),
        }
    }
}

struct XPathProjection<'a> {
    expression: &'a Expression,
    variables: &'a dyn VariableBindings,
    custom_calls: Option<&'a CustomCallSession>,
    owned_bytes: usize,
    owned_bytes_limit: usize,
    adapter_workspace: usize,
    context_workspace: usize,
}

fn admit_xpath_workspace(
    expression: &Expression,
    stylesheet_functions: Option<&HashSet<ExpandedName>>,
    bind_functions: bool,
    meter: &mut Meter,
) -> Result<(usize, usize)> {
    let context_workspace =
        xpath_context_workspace_upper_bound(expression, stylesheet_functions, bind_functions);
    let adapter_workspace =
        xpath_adapter_workspace_upper_bound(expression).saturating_add(context_workspace);
    meter.check_additional(BudgetKind::OwnedBytes, adapter_workspace)?;
    Ok((context_workspace, adapter_workspace))
}

/// Prefix resolution of one evaluation: the private binding for the outer
/// `position()` and `last()`, then the implicit `xml` binding, then the
/// expression's in-scope bindings, prepared once when it was compiled.
struct EvaluationNamespaces<'a> {
    bindings: &'a NamespaceBindings,
    context: Option<(&'a str, &'a str)>,
}

impl sxd_xpath_no_unsafe::context::NamespaceLookup for EvaluationNamespaces<'_> {
    fn namespace_for(&self, prefix: &str) -> std::result::Result<Option<&str>, function::Error> {
        if let Some((bound, namespace)) = self.context
            && bound == prefix
        {
            return Ok(Some(namespace));
        }
        // Namespaces in XML 1.0 section 3 binds `xml` in every scope.
        // https://www.w3.org/TR/xml-names/#ns-decl
        if prefix == "xml" {
            return Ok(Some("http://www.w3.org/XML/1998/namespace"));
        }
        Ok(self.bindings.lookup(prefix))
    }
}

fn bind_xpath_namespaces(
    context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'_, '_>,
    context_namespace: Option<(&str, &str)>,
    position: usize,
    size: usize,
    current_path: Option<NodePath>,
) {
    if let Some((_, namespace)) = context_namespace {
        context.set_variable((namespace, "position"), super::number::size(position));
        context.set_variable((namespace, "last"), super::number::size(size));
    }
    if let Some(path) = current_path {
        // The path was built from the projection's positions for this
        // evaluation, its bytes charged before it existed, and moves into the
        // function rather than being copied.
        context.set_function("current", CurrentNode { path });
    }
}

fn settle_xpath_work(
    context: &sxd_xpath_no_unsafe::context::ScopedContext<'_, '_>,
    meter: &mut Meter,
    document_access_error: &RefCell<Option<Error>>,
    admission: &XPathAdmission,
    (xpath_operations, xpath_operations_limit): (usize, usize),
    (extension_operations, extension_operations_limit): (usize, usize),
) -> Result<()> {
    meter.charge(BudgetKind::XPathOperations, context.evaluation_work_used())?;
    meter.charge(
        BudgetKind::ExtensionOperations,
        context.extension_work_used(),
    )?;
    if let Some(error) = document_access_error.borrow_mut().take() {
        return Err(error);
    }
    if let Some(attempted) = admission.ceiling_crossed.get() {
        return Err(admission.refusal(meter, attempted));
    }
    if let Some(attempted) = context.evaluation_work_exceeded() {
        return Err(Error::Budget {
            kind: BudgetKind::XPathOperations,
            limit: xpath_operations_limit,
            actual: xpath_operations.saturating_add(attempted),
        });
    }
    if let Some(attempted) = context.extension_work_exceeded() {
        return Err(Error::Budget {
            kind: BudgetKind::ExtensionOperations,
            limit: extension_operations_limit,
            actual: extension_operations.saturating_add(attempted),
        });
    }
    Ok(())
}

fn prepare_extension_expression(
    expression: &Expression,
    meter: &mut Meter,
    reserved_owned_bytes: &mut usize,
) -> Result<(Expression, String)> {
    let extension_prefix_bytes = unused_internal_name_owned_len(
        expression
            .namespaces
            .iter()
            .map(|(prefix, _)| prefix.as_str()),
        "__xml_sec_ext",
        '_',
    );
    let extension_namespace_bytes = unused_internal_name_owned_len(
        expression
            .namespaces
            .iter()
            .map(|(_, namespace)| namespace.as_str()),
        EXTENSION_CONTEXT_NS,
        ':',
    );
    let rewrite_bytes =
        expression
            .source
            .len()
            .saturating_add(
                // Each binding and its prefix-index slot.
                expression
                    .namespaces
                    .len()
                    .saturating_add(1)
                    .saturating_mul(
                        std::mem::size_of::<(String, String)>() + std::mem::size_of::<usize>(),
                    ),
            )
            .saturating_add(expression.namespaces.iter().fold(
                0usize,
                |total, (prefix, namespace)| {
                    total
                        .saturating_add(prefix.len())
                        .saturating_add(namespace.len())
                },
            ))
            .saturating_add(extension_prefix_bytes)
            .saturating_add(extension_namespace_bytes)
            .saturating_add(std::mem::size_of::<NamespaceBindings>())
            .saturating_add(2 * std::mem::size_of::<usize>());
    meter.charge(BudgetKind::OwnedBytes, rewrite_bytes)?;
    *reserved_owned_bytes = reserved_owned_bytes.saturating_add(rewrite_bytes);
    let (extension_prefix, extension_namespace) = unused_internal_namespace(
        &expression.namespaces,
        "__xml_sec_ext",
        EXTENSION_CONTEXT_NS,
    );
    let mut namespaces = Vec::with_capacity(expression.namespaces.len().saturating_add(1));
    namespaces.extend(expression.namespaces.iter().cloned());
    namespaces.push((
        extension_prefix.into_owned(),
        extension_namespace.into_owned(),
    ));
    let prepared_expression = Expression {
        source: String::new(),
        namespaces: Arc::new(NamespaceBindings::new(namespaces)),
        variable_references: Arc::clone(&expression.variable_references),
        static_base_uri: expression.static_base_uri.clone(),
        stylesheet_document: expression.stylesheet_document,
        prepared: None,
        reads_documents: expression.reads_documents,
        generated_extension_binding: true,
    };
    let source = expression.source.clone();
    Ok((prepared_expression, source))
}

fn prepared_extension_kind(call: &super::expression::FunctionCall) -> ExtensionCallKind {
    match (call.namespace.as_str(), call.local.as_str()) {
        (EXSLT_COMMON_NS | LIBXSLT_NS | SAXON_NS | XT_NS, "node-set") => ExtensionCallKind::NodeSet,
        (EXSLT_COMMON_NS, "object-type") => ExtensionCallKind::ObjectType,
        (EXSLT_STRINGS_NS, "split") => ExtensionCallKind::Split,
        (EXSLT_STRINGS_NS, "tokenize") => ExtensionCallKind::Tokenize,
        (EXSLT_STRINGS_NS, "replace") => ExtensionCallKind::Replace,
        (EXSLT_DYNAMIC_NS, "evaluate") => ExtensionCallKind::DynamicEvaluate,
        (EXSLT_DYNAMIC_NS, "map") => ExtensionCallKind::DynamicMap,
        (SAXON_NS, "expression") => ExtensionCallKind::SaxonExpression,
        (SAXON_NS, "eval") => ExtensionCallKind::SaxonEval,
        (SAXON_NS, "evaluate") => ExtensionCallKind::SaxonEvaluate,
        (SAXON_NS, "line-number") => ExtensionCallKind::SaxonLineNumber,
        _ => unreachable!("extension call predicate admits only known functions"),
    }
}

struct ExtensionEvaluation<'a> {
    expression: &'a Expression,
    node: &'a SourceNode,
    position: usize,
    size: usize,
    variables: &'a dyn VariableBindings,
    custom_calls: Option<&'a CustomCallSession>,
}

impl ExtensionEvaluation<'_> {
    fn evaluate(
        &self,
        evaluator: &Evaluator,
        expression: &Expression,
        meter: &mut Meter,
    ) -> Result<XPathValue> {
        evaluator.evaluate_core(
            expression,
            self.node,
            self.position,
            self.size,
            self.variables,
            meter,
            self.custom_calls,
        )
    }

    fn evaluate_dynamic(
        &self,
        evaluator: &mut Evaluator,
        expression: &Expression,
        meter: &mut Meter,
    ) -> Result<XPathValue> {
        evaluator.evaluate_dynamic(
            expression,
            self.node,
            self.position,
            self.size,
            self.variables,
            meter,
            self.custom_calls,
        )
    }

    fn evaluate_strings(
        &self,
        evaluator: &Evaluator,
        expression: &Expression,
        meter: &mut Meter,
    ) -> Result<TemporaryStrings> {
        evaluator.evaluate_extension_strings(
            expression,
            self.node,
            self.position,
            self.size,
            self.variables,
            meter,
            self.custom_calls,
        )
    }
}

fn variable_reference_name(source: &str, namespaces: &[(String, String)]) -> Option<ExpandedName> {
    let lexical = trim_xml_whitespace(source).strip_prefix('$')?;
    if let Some((prefix, local)) = lexical.split_once(':') {
        let namespace = namespaces
            .iter()
            .find_map(|(candidate, namespace)| (candidate == prefix).then(|| namespace.clone()))?;
        Some(ExpandedName::new(Some(namespace), local))
    } else {
        Some(ExpandedName::new(None::<String>, lexical))
    }
}

/// The index of the deferred extension call `source` is, as extension
/// preparation writes it under its generated namespace, the last binding.
fn deferred_call_index(source: &str, namespaces: &[(String, String)]) -> Option<usize> {
    let (prefix, namespace) = namespaces.last()?;
    if !namespace.starts_with(EXTENSION_CONTEXT_NS) {
        return None;
    }
    source
        .strip_prefix(prefix.as_str())?
        .strip_prefix(':')?
        .strip_prefix(DEFERRED_EXTENSION_CALL)?
        .strip_prefix("('")?
        .strip_suffix("')")?
        .parse()
        .ok()
}

fn validate_dynamic_expression(source: &str, namespaces: &[(String, String)]) -> Result<()> {
    let normalized = normalize_xpath_for_sxd(source);
    Factory::new()
        .build(&normalized)
        .map_err(|error| Error::Dynamic(format!("invalid dynamic XPath `{source}`: {error}")))?;

    let bytes = source.as_bytes();
    let mut quote = None;
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let character = bytes[cursor] as char;
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            cursor += 1;
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            cursor += 1;
            continue;
        }
        if !is_xpath_name_start(character) {
            cursor += 1;
            continue;
        }
        let start = cursor;
        cursor += 1;
        while cursor < bytes.len()
            && ((bytes[cursor] as char).is_ascii_alphanumeric()
                || matches!(bytes[cursor], b'_' | b'-' | b'.'))
        {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b':' || bytes.get(cursor + 1) == Some(&b':') {
            continue;
        }
        let prefix = &source[start..cursor];
        if prefix != "xml" && !namespaces.iter().any(|(candidate, _)| candidate == prefix) {
            return Err(Error::Dynamic(format!(
                "dynamic XPath `{source}` uses undeclared namespace prefix `{prefix}`"
            )));
        }
        cursor += 1;
    }
    Ok(())
}

fn is_xpath_name_start(character: char) -> bool {
    character == '_' || character.is_ascii_alphabetic()
}

fn xpath_value_to_public(value: XPathValue) -> Value {
    match value {
        XPathValue::NodeSet(nodes) => Value::NodeSet(nodes),
        XPathValue::ResultTreeFragment(document) => Value::ResultTreeFragment(document),
        XPathValue::Boolean(value) => Value::Boolean(value),
        XPathValue::Number(value) => Value::Number(value),
        XPathValue::String(value) => Value::String(value),
        XPathValue::StoredExpression(value) => Value::StoredExpression(value),
    }
}

fn token_document(
    input: &str,
    delimiters: &str,
    kind: ExtensionCallKind,
    meter: &mut Meter,
) -> Result<Document> {
    let scan_work = match kind {
        ExtensionCallKind::Tokenize => input.len().saturating_mul(delimiters.len().max(1)),
        ExtensionCallKind::Split => input.len().saturating_add(delimiters.len()),
        _ => unreachable!("token documents are produced only by split and tokenize"),
    };
    // Tokenize tests every input character against the delimiter set, while split scans for one
    // delimiter string. Charge a conservative byte upper bound before either scan starts.
    meter.charge(BudgetKind::ExtensionOperations, scan_work)?;
    let mut document = Document::empty(None);
    meter.charge(
        BudgetKind::OwnedBytes,
        document.retained_tree_container_bytes(),
    )?;
    visit_exslt_tokens(input, delimiters, kind, |token| {
        meter.charge(BudgetKind::ResultNodes, 2)?;
        meter.charge(BudgetKind::OwnedBytes, "token".len() + token.len())?;
        document.reserve_metered_push_containers(document.root(), meter)?;
        let element = document.push(
            document.root(),
            NodeKind::Element {
                name: ExpandedName::new(None::<String>, "token"),
                prefix: None,
                attributes: Vec::new(),
                namespaces: Arc::new(Vec::new()),
            },
            None,
        );
        document.reserve_metered_push_containers(element, meter)?;
        document.push(
            element,
            NodeKind::Text {
                value: token.to_owned(),
                disable_output_escaping: false,
            },
            None,
        );
        Ok(())
    })?;
    Ok(document)
}

fn visit_exslt_tokens(
    input: &str,
    delimiters: &str,
    kind: ExtensionCallKind,
    mut visit: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    if delimiters.is_empty() {
        for (offset, character) in input.char_indices() {
            visit(&input[offset..offset + character.len_utf8()])?;
        }
        return Ok(());
    }
    match kind {
        ExtensionCallKind::Split => {
            for token in input.split(delimiters).filter(|token| !token.is_empty()) {
                visit(token)?;
            }
        }
        ExtensionCallKind::Tokenize => {
            for token in input
                .split(|character| delimiters.contains(character))
                .filter(|token| !token.is_empty())
            {
                visit(token)?;
            }
        }
        _ => unreachable!("token documents are produced only by split and tokenize"),
    }
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "the owned-byte usage only grows while the document is constructed"
)]
fn dynamic_map_document(values: &[(&str, String)], meter: &mut Meter) -> Result<(Document, usize)> {
    const RESULT_PREFIX: &str = "exsl";

    let owned_bytes_before = meter.usage(BudgetKind::OwnedBytes)?.0;
    let mut document = Document::empty(None);
    meter.charge(
        BudgetKind::OwnedBytes,
        document.retained_tree_container_bytes(),
    )?;
    for (local, value) in values {
        meter.charge(BudgetKind::ResultNodes, 2)?;
        meter.charge(
            BudgetKind::OwnedBytes,
            local
                .len()
                .saturating_add(value.len())
                .saturating_add(2usize.saturating_mul(RESULT_PREFIX.len()))
                .saturating_add(2usize.saturating_mul(EXSLT_COMMON_NS.len()))
                .saturating_add(std::mem::size_of::<Vec<super::Namespace>>())
                .saturating_add(2usize.saturating_mul(std::mem::size_of::<usize>()))
                .saturating_add(std::mem::size_of::<super::Namespace>()),
        )?;
        document.reserve_metered_push_containers(document.root(), meter)?;
        let element = document.push(
            document.root(),
            NodeKind::Element {
                name: ExpandedName::new(Some(EXSLT_COMMON_NS), *local),
                prefix: Some(RESULT_PREFIX.into()),
                attributes: Vec::new(),
                namespaces: Arc::new(vec![super::Namespace {
                    prefix: Some(RESULT_PREFIX.into()),
                    uri: EXSLT_COMMON_NS.into(),
                }]),
            },
            None,
        );
        document.reserve_metered_push_containers(element, meter)?;
        document.push(
            element,
            NodeKind::Text {
                value: value.clone(),
                disable_output_escaping: false,
            },
            None,
        );
    }
    let owned_bytes_after = meter.usage(BudgetKind::OwnedBytes)?.0;
    Ok((
        document,
        owned_bytes_after
            .checked_sub(owned_bytes_before)
            .expect("dynamic-map owned-byte usage is monotonic while constructing its document"),
    ))
}

fn text_document(value: &str, meter: &mut Meter) -> Result<Document> {
    let mut document = Document::empty(None);
    meter.charge(BudgetKind::ResultNodes, 1)?;
    meter.charge(
        BudgetKind::OwnedBytes,
        document
            .retained_tree_container_bytes()
            .saturating_add(value.len()),
    )?;
    document.reserve_metered_push_containers(document.root(), meter)?;
    document.push(
        document.root(),
        NodeKind::Text {
            value: value.to_owned(),
            disable_output_escaping: false,
        },
        None,
    );
    Ok(document)
}

fn replace_exslt_string(
    input: &str,
    searches: &[String],
    replacements: &[String],
    meter: &mut Meter,
) -> Result<String> {
    let mut output_bytes = 0usize;
    for_each_exslt_replacement_segment(input, searches, replacements, meter, |segment| {
        output_bytes = output_bytes
            .checked_add(segment.len())
            .ok_or_else(|| Error::Dynamic("str:replace() result length overflow".into()))?;
        Ok(())
    })?;
    meter.charge(BudgetKind::OwnedBytes, output_bytes)?;
    let mut output = String::with_capacity(output_bytes);
    for_each_exslt_replacement_segment(input, searches, replacements, meter, |segment| {
        output.push_str(segment);
        Ok(())
    })?;
    Ok(output)
}

#[expect(
    clippy::expect_used,
    reason = "a character is read only while the cursor is inside the input"
)]
fn for_each_exslt_replacement_segment(
    input: &str,
    searches: &[String],
    replacements: &[String],
    meter: &mut Meter,
    mut emit: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut cursor = 0;
    let empty_search = searches.iter().position(String::is_empty);
    while cursor < input.len() {
        let remaining = &input[cursor..];
        let mut matched = None;
        for (index, search) in searches.iter().enumerate() {
            if search.is_empty() {
                continue;
            }
            // Extension-internal candidate comparisons are execution work even when the XPath
            // expression has a tiny result. Charging before starts_with prevents input x search
            // fan-out from bypassing the operation's typed extension-work ceiling.
            meter.charge(BudgetKind::ExtensionOperations, 1)?;
            if remaining.starts_with(search.as_str())
                && matched.is_none_or(|(_, best): (usize, &String)| search.len() > best.len())
            {
                matched = Some((index, search));
            }
        }
        if let Some((index, search)) = matched {
            emit(replacements.get(index).map_or("", String::as_str))?;
            cursor += search.len();
            continue;
        }
        let character = remaining
            .chars()
            .next()
            .expect("cursor remains inside the input");
        emit(&remaining[..character.len_utf8()])?;
        cursor += character.len_utf8();
        if let Some(index) = empty_search
            && cursor < input.len()
        {
            emit(replacements.get(index).map_or("", String::as_str))?;
        }
    }
    Ok(())
}

/// The engine form of an expression and the bindings it needs. It depends only on the
/// expression's text and in-scope namespaces, so it is derived once rather than per evaluation.
#[derive(Debug, Clone)]
pub(crate) struct PreparedXPath {
    /// Out of line and absent for the common expression that evaluates its own text
    /// without extra bindings, so every compiled expression grows by one pointer only.
    rewrite: Option<Box<XPathRewrite>>,
    /// Unique within the stylesheet: an evaluation finds this expression's
    /// engine form by index once the first one has looked it up by text.
    slot: usize,
}

#[derive(Debug, Clone)]
struct XPathRewrite {
    /// Engine text, kept only when it differs from the expression's own text.
    text: Option<Box<str>>,
    /// Private binding for the outer `position()` and `last()` values.
    context_namespace: Option<(Box<str>, Box<str>)>,
    uses_current: bool,
}

impl XPathRewrite {
    fn new(source: &str, namespaces: &[(String, String)], uses_current: bool) -> Self {
        let normalized = normalize_xpath_for_sxd(source);
        let isolated = hide_projection_elements_from_axes(&normalized);
        let context_namespace = (isolated.contains("position") || isolated.contains("last"))
            .then(|| unused_internal_namespace(namespaces, "__xml_sec_ctx", CONTEXT_NS));
        let rewritten =
            context_namespace.as_ref().and_then(
                |(prefix, _)| match rewrite_outer_context_functions(&isolated, prefix) {
                    Cow::Owned(text) => Some(text),
                    Cow::Borrowed(_) => None,
                },
            );
        // Take the last owned stage instead of copying it; each stage borrows only when
        // it left its input unchanged.
        let isolated = match isolated {
            Cow::Owned(text) => Some(text),
            Cow::Borrowed(_) => None,
        };
        let text = rewritten.or(isolated).or(match normalized {
            Cow::Owned(text) => Some(text),
            Cow::Borrowed(_) => None,
        });
        Self {
            text: text
                .filter(|text| text != source)
                .map(String::into_boxed_str),
            context_namespace: context_namespace.map(|(prefix, namespace)| {
                (prefix.into_owned().into(), namespace.into_owned().into())
            }),
            uses_current,
        }
    }

    fn text<'a>(&'a self, source: &'a str) -> &'a str {
        self.text.as_deref().unwrap_or(source)
    }

    fn context_namespace(&self) -> Option<(&str, &str)> {
        self.context_namespace
            .as_ref()
            .map(|(prefix, namespace)| (prefix.as_ref(), namespace.as_ref()))
    }
}

fn xpath_uses_current(expression: &Expression) -> bool {
    expression.prepared.as_ref().map_or_else(
        || super::expression::has_unprefixed_function_call(&expression.source, "current"),
        PreparedXPath::uses_current,
    )
}

/// The engine form of `expression`. Text created during execution is prepared here, after
/// its evaluation workspace has been admitted.
fn evaluation_rewrite(
    expression: &Expression,
    uses_current: bool,
) -> Option<Cow<'_, XPathRewrite>> {
    match &expression.prepared {
        Some(prepared) => prepared.rewrite.as_deref().map(Cow::Borrowed),
        None => Some(Cow::Owned(XPathRewrite::new(
            &expression.source,
            &expression.namespaces,
            uses_current,
        ))),
    }
}

impl PreparedXPath {
    pub(crate) fn new(source: &str, namespaces: &[(String, String)], slot: usize) -> Self {
        let uses_current = super::expression::has_unprefixed_function_call(source, "current");
        let rewrite = XPathRewrite::new(source, namespaces, uses_current);
        Self {
            rewrite: (rewrite.text.is_some()
                || rewrite.context_namespace.is_some()
                || rewrite.uses_current)
                .then(|| Box::new(rewrite)),
            slot,
        }
    }

    fn uses_current(&self) -> bool {
        self.rewrite
            .as_ref()
            .is_some_and(|rewrite| rewrite.uses_current)
    }

    fn slot(&self) -> usize {
        self.slot
    }

    /// Heap bytes owned beyond the expression's own text.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.rewrite.as_ref().map_or(0, |rewrite| {
            std::mem::size_of::<XPathRewrite>()
                + rewrite.text.as_ref().map_or(0, |text| text.len())
                + rewrite
                    .context_namespace
                    .as_ref()
                    .map_or(0, |(prefix, namespace)| prefix.len() + namespace.len())
        })
    }
}

fn unused_internal_namespace<'a>(
    namespaces: &[(String, String)],
    preferred_prefix: &'a str,
    preferred_namespace: &'a str,
) -> (Cow<'a, str>, Cow<'a, str>) {
    (
        unused_internal_name(
            namespaces.iter().map(|(prefix, _)| prefix.as_str()),
            preferred_prefix,
            '_',
        ),
        unused_internal_name(
            namespaces.iter().map(|(_, namespace)| namespace.as_str()),
            preferred_namespace,
            ':',
        ),
    )
}

fn unused_internal_name<'existing, 'preferred>(
    existing: impl Iterator<Item = &'existing str> + Clone,
    preferred: &'preferred str,
    padding: char,
) -> Cow<'preferred, str> {
    if existing.clone().all(|value| value != preferred) {
        return Cow::Borrowed(preferred);
    }
    let longest = existing.map(str::len).max().unwrap_or(0);
    let mut unique = String::with_capacity(longest + padding.len_utf8());
    unique.push_str(preferred);
    while unique.len() <= longest {
        unique.push(padding);
    }
    Cow::Owned(unique)
}

fn unused_internal_name_owned_len<'existing>(
    existing: impl Iterator<Item = &'existing str> + Clone,
    preferred: &str,
    padding: char,
) -> usize {
    if existing.clone().all(|value| value != preferred) {
        return preferred.len();
    }
    existing
        .map(str::len)
        .max()
        .unwrap_or(0)
        .saturating_add(padding.len_utf8())
}

#[expect(
    clippy::expect_used,
    reason = "the cursor advances by whole characters, so it stays at a character boundary"
)]
fn rewrite_outer_context_functions<'a>(source: &'a str, prefix: &str) -> Cow<'a, str> {
    if !source.contains("position") && !source.contains("last") {
        return std::borrow::Cow::Borrowed(source);
    }
    // XSLT supplies the outer position and size, while predicates must retain XPath's
    // native dynamic context. Only calls outside predicates become private variables.
    let mut output = String::with_capacity(source.len());
    let mut quote = None;
    let mut predicate_depth = 0usize;
    let mut cursor = 0;
    while cursor < source.len() {
        let tail = &source[cursor..];
        let character = tail
            .chars()
            .next()
            .expect("cursor is at a character boundary");
        if let Some(active) = quote {
            output.push(character);
            cursor += character.len_utf8();
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '[' => predicate_depth += 1,
            ']' => predicate_depth = predicate_depth.saturating_sub(1),
            _ => {}
        }
        if predicate_depth == 0 {
            let replacement = [("position", "position"), ("last", "last")]
                .into_iter()
                .find_map(|(function, local)| {
                    outer_context_call_len(tail, function).and_then(|length| {
                        source[..cursor]
                            .chars()
                            .next_back()
                            .is_none_or(|before| !is_xpath_name_character(before))
                            .then_some((length, local))
                    })
                });
            if let Some((length, local)) = replacement {
                output.push('$');
                output.push_str(prefix);
                output.push(':');
                output.push_str(local);
                cursor += length;
                continue;
            }
        }
        output.push(character);
        cursor += character.len_utf8();
    }
    if output == source {
        std::borrow::Cow::Borrowed(source)
    } else {
        std::borrow::Cow::Owned(output)
    }
}

fn outer_context_call_len(source: &str, function: &str) -> Option<usize> {
    let mut cursor = function.len();
    if !source.starts_with(function)
        || source[cursor..]
            .chars()
            .next()
            .is_some_and(is_xpath_name_character)
    {
        return None;
    }
    cursor += source[cursor..]
        .find(|character: char| !is_xpath_whitespace(character))
        .unwrap_or(source.len() - cursor);
    if source.as_bytes().get(cursor) != Some(&b'(') {
        return None;
    }
    cursor += 1;
    cursor += source[cursor..]
        .find(|character: char| !is_xpath_whitespace(character))
        .unwrap_or(source.len() - cursor);
    (source.as_bytes().get(cursor) == Some(&b')')).then_some(cursor + 1)
}

fn is_xpath_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n')
}

fn is_xpath_name_character(character: char) -> bool {
    character == ':' || is_ncname_char(character)
}

fn is_lexical_qname(value: &str) -> bool {
    let mut parts = value.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    is_ncname(first) && parts.next().is_none_or(is_ncname) && parts.next().is_none()
}

#[derive(Default)]
struct GeneratedIdCache {
    assigned: HashMap<GeneratedNodeIdentity, usize>,
    owned_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GeneratedNodeIdentity {
    document: sxd_document_no_unsafe::dom::DocumentIdentity,
    path: NodePath,
}

struct GenerateId<'a> {
    paths: ProjectedPaths<'a>,
    assigned: &'a RefCell<GeneratedIdCache>,
}
impl function::Function for GenerateId<'_> {
    #[expect(clippy::expect_used, reason = "writing to a String cannot fail")]
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if args.len() != 1 {
            return Err(function::Error::Other {
                what: "generate-id() requires one argument".into(),
            });
        }
        let SxdValue::Nodeset(nodes) = &args[0] else {
            return Err(function::Error::Other {
                what: "generate-id() requires a node-set".into(),
            });
        };
        let Some(node) = nodes.document_order_first_with_context(context)? else {
            return Ok(SxdValue::String(String::new()));
        };
        let id = assign_generated_id(
            context,
            self.assigned,
            GeneratedNodeIdentity {
                document: node.document().identity(),
                path: self.paths.path(&node, context)?,
            },
        )?;
        let digits = id.checked_ilog10().unwrap_or(0) as usize + 1;
        let output_len = 2usize.saturating_add(digits);
        context.reserve_string_allocation(output_len)?;
        let mut output = String::new();
        if output.try_reserve_exact(output_len).is_err() {
            context.release_temporary_allocation(output_len)?;
            return Err(function::Error::Other {
                what: "failed to reserve generated-ID result storage".into(),
            });
        }
        let actual_bytes = output.capacity();
        if actual_bytes > output_len
            && let Err(error) =
                context.reserve_string_allocation(actual_bytes.saturating_sub(output_len))
        {
            context.release_temporary_allocation(output_len)?;
            return Err(error);
        }
        write!(&mut output, "id{id}").expect("writing to String cannot fail");
        Ok(SxdValue::String(output))
    }
}

fn assign_generated_id(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    assigned: &RefCell<GeneratedIdCache>,
    identity: GeneratedNodeIdentity,
) -> std::result::Result<usize, function::Error> {
    let mut cache = assigned.borrow_mut();
    if let Some(id) = cache.assigned.get(&identity) {
        return Ok(*id);
    }
    let entry_bytes = identity
        .path
        .owned_bytes()
        .saturating_add(std::mem::size_of::<(GeneratedNodeIdentity, usize)>());
    context.reserve_string_allocation(entry_bytes)?;
    if let Err(error) = reserve_generated_id_slot(context, &mut cache) {
        context.release_temporary_allocation(entry_bytes)?;
        return Err(error);
    }
    let id = cache.assigned.len() + 1;
    cache.assigned.insert(identity, id);
    cache.owned_bytes = cache.owned_bytes.saturating_add(entry_bytes);
    Ok(id)
}

#[expect(
    clippy::expect_used,
    reason = "the hash's old capacity was accounted when it grew"
)]
fn reserve_generated_id_slot(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    cache: &mut GeneratedIdCache,
) -> std::result::Result<(), function::Error> {
    if cache.assigned.len() < cache.assigned.capacity() {
        return Ok(());
    }
    let old_bytes =
        retained_hash_storage::<(GeneratedNodeIdentity, usize)>(cache.assigned.capacity());
    let old_capacity = cache.assigned.capacity();
    let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
    let requested_bytes = retained_hash_storage::<(GeneratedNodeIdentity, usize)>(target_capacity);
    // The old and replacement tables coexist during growth, so the XPath allocation gate must
    // reserve the complete replacement before its allocator is invoked.
    context.reserve_string_allocation(requested_bytes)?;
    let mut replacement = HashMap::new();
    if replacement.try_reserve(target_capacity).is_err() {
        context.release_temporary_allocation(requested_bytes)?;
        return Err(function::Error::Other {
            what: "failed to reserve generated-ID cache storage".into(),
        });
    }
    let actual_bytes =
        retained_hash_storage::<(GeneratedNodeIdentity, usize)>(replacement.capacity());
    if actual_bytes > requested_bytes {
        if let Err(error) = context.reserve_string_allocation(actual_bytes - requested_bytes) {
            context.release_temporary_allocation(requested_bytes)?;
            return Err(error);
        }
    } else {
        context.release_temporary_allocation(requested_bytes - actual_bytes)?;
    }
    replacement.extend(cache.assigned.drain());
    cache.assigned = replacement;
    context.release_temporary_allocation(old_bytes)?;
    cache.owned_bytes = cache
        .owned_bytes
        .checked_sub(old_bytes)
        .expect("generated-ID hash capacity was previously accounted")
        .saturating_add(actual_bytes);
    Ok(())
}

enum NodeNameFunction {
    Qualified,
    Local,
    NamespaceUri,
}

fn is_projection_document_wrapper(node: &nodeset::Node<'_>) -> bool {
    let Some(name) = node.expanded_name() else {
        return false;
    };
    if name.namespace_uri().is_some() || name.local_part() != DOCUMENT_ELEMENT {
        return false;
    }
    let Some(container) = node.parent().and_then(|parent| parent.element()) else {
        return false;
    };
    let container_node = nodeset::Node::Element(container);
    container_node.expanded_name().is_some_and(|name| {
        name.namespace_uri().is_none() && name.local_part() == DOCUMENTS_ELEMENT
    }) && container
        .parent()
        .is_some_and(|parent| parent.root().is_some())
}

fn projected_document_root(node: nodeset::Node<'_>) -> nodeset::Node<'_> {
    let mut current = node;
    loop {
        if is_projection_document_wrapper(&current) {
            return current;
        }
        let Some(parent) = current.parent() else {
            return current.document().root().into();
        };
        current = parent;
    }
}

impl function::Function for NodeNameFunction {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        let node = match args.as_slice() {
            [] => Some(context.node.clone()),
            [SxdValue::Nodeset(nodes)] => nodes.document_order_first_with_context(context)?,
            [_] => {
                return Err(function::Error::Other {
                    what: "node name functions require a node-set argument".into(),
                });
            }
            _ => {
                return Err(function::Error::Other {
                    what: "node name functions accept at most one argument".into(),
                });
            }
        };
        let Some(node) = node else {
            return Ok(SxdValue::String(String::new()));
        };
        if is_projection_document_wrapper(&node) {
            // Projection wrappers represent XPath document nodes. Their implementation
            // QName must never leak through the XSLT node-name functions.
            return Ok(SxdValue::String(String::new()));
        }
        let value = match self {
            Self::Qualified => qualified_node_name(context, &node)?,
            Self::Local => node.expanded_name().map_or_else(
                || Ok(String::new()),
                |name| materialize_node_name(context, name.local_part()),
            )?,
            Self::NamespaceUri => node.expanded_name().map_or_else(
                || Ok(String::new()),
                |name| materialize_node_name(context, name.namespace_uri().unwrap_or_default()),
            )?,
        };
        Ok(SxdValue::String(value))
    }
}

fn qualified_node_name(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    node: &nodeset::Node<'_>,
) -> std::result::Result<String, function::Error> {
    match node {
        nodeset::Node::Element(element) => {
            let prefix = element.preferred_prefix();
            let name = element.name();
            materialize_qualified_node_name(context, prefix.as_deref(), name.get().local_part())
        }
        nodeset::Node::Attribute(attribute) => {
            let prefix = attribute.preferred_prefix();
            let name = attribute.name();
            materialize_qualified_node_name(context, prefix.as_deref(), name.get().local_part())
        }
        nodeset::Node::ProcessingInstruction(instruction) => {
            let value = instruction.target();
            materialize_node_name(context, &value)
        }
        nodeset::Node::Namespace(namespace) => {
            let value = namespace.prefix();
            materialize_node_name(context, value)
        }
        _ => Ok(String::new()),
    }
}

fn materialize_qualified_node_name(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    prefix: Option<&str>,
    local: &str,
) -> std::result::Result<String, function::Error> {
    let prefix = prefix.filter(|prefix| !prefix.is_empty());
    let output_len = prefix.map_or(local.len(), |prefix| prefix.len() + 1 + local.len());
    context.charge_work(output_len)?;
    context.reserve_string_allocation(output_len)?;
    let Some(prefix) = prefix else {
        return Ok(local.to_owned());
    };
    let mut output = String::with_capacity(output_len);
    output.push_str(prefix);
    output.push(':');
    output.push_str(local);
    Ok(output)
}

fn materialize_node_name(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    value: &str,
) -> std::result::Result<String, function::Error> {
    context.charge_work(value.len())?;
    context.reserve_string_allocation(value.len())?;
    Ok(value.to_owned())
}

struct LangFunction;

impl function::Function for LangFunction {
    #[expect(
        clippy::expect_used,
        reason = "the arity was checked to be one, and an attribute index comes from the element's attributes"
    )]
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if args.len() != 1 {
            return Err(function::Error::Other {
                what: "lang() requires one argument".into(),
            });
        }
        let requested = args.into_iter().next().expect("arity checked above");
        let requested = function::string_argument_view(&requested, context)?;
        context.charge_work(requested.len())?;
        let mut current = context
            .node
            .element()
            .or_else(|| context.node.parent().and_then(|node| node.element()));
        while let Some(element) = current {
            context.charge_work(1)?;
            for index in 0..element.attributes_len() {
                context.charge_work(1)?;
                let attribute = element
                    .attribute_at(index)
                    .expect("attribute index is in range");
                let name = attribute.name();
                let name = name.get();
                if name.local_part() == "lang"
                    && name.namespace_uri() == Some("http://www.w3.org/XML/1998/namespace")
                {
                    let language = attribute.value();
                    context.charge_work(requested.len().min(language.len()).saturating_mul(2))?;
                    return Ok(SxdValue::Boolean(language_tag_matches(
                        &language, &requested,
                    )));
                }
            }
            current = element
                .parent()
                .and_then(sxd_document_no_unsafe::dom::ParentOfChild::element);
        }
        Ok(SxdValue::Boolean(false))
    }
}

fn language_tag_matches(language: &str, requested: &str) -> bool {
    // XPath 1.0 section 4.3 requires ASCII case-insensitive matching of the language token and
    // permits a sublanguage suffix separated by '-'. XML 1.0 section 2.12 defines an empty
    // xml:lang as no language, not a tag that lang('') can match. Avoid allocating folded copies.
    // https://www.w3.org/TR/1999/REC-xpath-19991116#function-lang
    // https://www.w3.org/TR/2008/REC-xml-20081126/#sec-lang-tag
    !language.is_empty()
        && (language.eq_ignore_ascii_case(requested)
            || language
                .get(..requested.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(requested))
                && language.as_bytes().get(requested.len()) == Some(&b'-'))
}

type IdIndex = Vec<HashMap<String, NodePath>>;

struct IdFunction<'a> {
    paths: ProjectedPaths<'a>,
    nodes_by_document: &'a RefCell<IdIndex>,
}

impl function::Function for IdFunction<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if args.len() != 1 {
            return Err(function::Error::Other {
                what: "id() requires one argument".into(),
            });
        }
        // XPath 1.0 section 4.1 binds id() to the document containing the dynamic context node.
        // Every projected logical document occupies root/containers/document[index].
        // https://www.w3.org/TR/1999/REC-xpath-19991116/#function-id
        let document_index = self.paths.document_index(&context.node, context)?;
        let nodes_by_document = self.nodes_by_document.borrow();
        let Some(nodes) = document_index.and_then(|index| nodes_by_document.get(index)) else {
            return Ok(SxdValue::Nodeset(nodeset::Nodeset::new()));
        };
        let mut result = nodeset::Nodeset::new();
        let mut add_tokens = |value: &str| -> std::result::Result<(), function::Error> {
            // XPath 1.0 id() splits on XML's four S characters, not the host language's wider
            // ASCII whitespace class: https://www.w3.org/TR/1999/REC-xpath-19991116/#function-id
            context.charge_work(value.len())?;
            for token in value
                .split(super::lexical::is_xml_whitespace)
                .filter(|token| !token.is_empty())
            {
                context.charge_work(token.len())?;
                context.charge_work(1)?;
                if let Some(path) = nodes.get(token)
                    && let Some(node) = resolve_node_path(context, path)?
                {
                    result.add_metered(context, node)?;
                }
            }
            Ok(())
        };
        match &args[0] {
            SxdValue::Nodeset(nodes) => {
                for node in nodes {
                    let value = node.string_value_with_context(context)?;
                    add_tokens(&value)?;
                }
            }
            SxdValue::String(value) => {
                add_tokens(value)?;
            }
            SxdValue::ResultTreeFragment(_, value) => {
                add_tokens(value)?;
            }
            value => {
                context.reserve_string_allocation(value.string_len())?;
                add_tokens(&value.string())?;
            }
        }
        Ok(SxdValue::Nodeset(result))
    }
}

fn extend_id_index(
    source: &Document,
    maps: &NodeMaps,
    first_node: usize,
    index: &mut IdIndex,
    meter: &mut Meter,
) -> Result<()> {
    while index.len() < source.logical_roots().len() {
        reserve_retained_vec_slot(index, meter)?;
        index.push(HashMap::new());
    }
    for (value, root, owner) in source.ids().filter(|(_, _, owner)| owner.0 >= first_node) {
        let Some(root_index) = source.logical_roots().binary_search(&root).ok() else {
            continue;
        };
        let Some(path) = maps.path(source, &SourceNode::Node(owner)) else {
            continue;
        };
        let retained_bytes = value
            .len()
            .saturating_add(path.owned_bytes())
            .saturating_add(std::mem::size_of::<(String, NodePath)>().saturating_mul(2));
        meter.charge(BudgetKind::OwnedBytes, retained_bytes)?;
        index[root_index].insert(value.to_owned(), path);
    }
    Ok(())
}

fn build_unparsed_entity_index(
    source: &Document,
    meter: &mut Meter,
) -> Result<Vec<HashMap<String, String>>> {
    let root_count = source.logical_roots().len();
    let requested_index_bytes =
        root_count.saturating_mul(std::mem::size_of::<HashMap<String, String>>());
    meter.charge(BudgetKind::OwnedBytes, requested_index_bytes)?;
    let mut index = Vec::new();
    if let Err(error) = index.try_reserve_exact(root_count) {
        meter.release_owned_bytes(requested_index_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve unparsed-entity document index: {error}"
        )));
    }
    let actual_index_bytes = index
        .capacity()
        .saturating_mul(std::mem::size_of::<HashMap<String, String>>());
    if actual_index_bytes < requested_index_bytes {
        meter.release_owned_bytes(requested_index_bytes - actual_index_bytes);
    } else if actual_index_bytes > requested_index_bytes {
        meter.charge(
            BudgetKind::OwnedBytes,
            actual_index_bytes - requested_index_bytes,
        )?;
    }
    let count_bytes = root_count.saturating_mul(std::mem::size_of::<usize>());
    meter.charge(BudgetKind::OwnedBytes, count_bytes)?;
    let mut entity_counts = Vec::new();
    if let Err(error) = entity_counts.try_reserve_exact(root_count) {
        meter.release_owned_bytes(count_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve unparsed-entity document counts: {error}"
        )));
    }
    entity_counts.resize(root_count, 0usize);
    for (_, _, root) in source.unparsed_entities() {
        if let Ok(root_index) = source.logical_roots().binary_search(&root) {
            entity_counts[root_index] = entity_counts[root_index].saturating_add(1);
        }
    }
    for entity_count in entity_counts {
        let requested_table_bytes = unparsed_entity_table_bytes(entity_count);
        meter.charge(BudgetKind::OwnedBytes, requested_table_bytes)?;
        let mut entities = HashMap::new();
        if let Err(error) = entities.try_reserve(entity_count) {
            meter.release_owned_bytes(requested_table_bytes);
            meter.release_owned_bytes(count_bytes);
            return Err(Error::Dynamic(format!(
                "failed to reserve unparsed-entity lookup table: {error}"
            )));
        }
        reconcile_unparsed_entity_table_reservation(&entities, requested_table_bytes, meter)?;
        index.push(entities);
    }
    meter.release_owned_bytes(count_bytes);
    for (name, uri, root) in source.unparsed_entities() {
        let Some(entities) = source
            .logical_roots()
            .binary_search(&root)
            .ok()
            .and_then(|root_index| index.get_mut(root_index))
        else {
            continue;
        };
        meter.charge(BudgetKind::OwnedBytes, name.len().saturating_add(uri.len()))?;
        entities.insert(name.to_owned(), uri.to_owned());
    }
    Ok(index)
}

fn append_unparsed_entity_document(
    source: &Document,
    root: NodeId,
    index: &mut Vec<HashMap<String, String>>,
    meter: &mut Meter,
) -> Result<()> {
    let entity_count = source
        .unparsed_entities()
        .filter(|(_, _, candidate)| *candidate == root)
        .count();
    let requested_table_bytes = unparsed_entity_table_bytes(entity_count);
    meter.charge(BudgetKind::OwnedBytes, requested_table_bytes)?;
    let mut entities = HashMap::new();
    if let Err(error) = entities.try_reserve(entity_count) {
        meter.release_owned_bytes(requested_table_bytes);
        return Err(Error::Dynamic(format!(
            "failed to reserve unparsed-entity lookup table: {error}"
        )));
    }
    reconcile_unparsed_entity_table_reservation(&entities, requested_table_bytes, meter)?;
    for (name, uri, _) in source
        .unparsed_entities()
        .filter(|(_, _, candidate)| *candidate == root)
    {
        meter.charge(BudgetKind::OwnedBytes, name.len().saturating_add(uri.len()))?;
        entities.insert(name.to_owned(), uri.to_owned());
    }
    reserve_retained_vec_slot(index, meter)?;
    index.push(entities);
    Ok(())
}

fn reconcile_unparsed_entity_table_reservation(
    entities: &HashMap<String, String>,
    requested_bytes: usize,
    meter: &mut Meter,
) -> Result<()> {
    let actual_bytes = unparsed_entity_table_bytes(entities.capacity());
    if actual_bytes < requested_bytes {
        meter.release_owned_bytes(requested_bytes - actual_bytes);
    } else if actual_bytes > requested_bytes {
        meter.charge(BudgetKind::OwnedBytes, actual_bytes - requested_bytes)?;
    }
    Ok(())
}

fn unparsed_entity_table_bytes(capacity: usize) -> usize {
    // Account conservatively for buckets, control bytes, and spare capacity without coupling the
    // public budget contract to the standard library's hash-table implementation.
    capacity
        .saturating_mul(std::mem::size_of::<(String, String)>())
        .saturating_mul(2)
}

struct UnparsedEntityUriFunction<'a> {
    paths: ProjectedPaths<'a>,
    documents: &'a RefCell<Vec<HashMap<String, String>>>,
}

impl function::Function for UnparsedEntityUriFunction<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if args.len() != 1 {
            return Err(function::Error::Other {
                what: "unparsed-entity-uri() requires one argument".into(),
            });
        }
        let document_index = self
            .paths
            .document_index(&context.node, context)?
            .ok_or_else(|| function::Error::Other {
                what: "unparsed-entity-uri() context has no logical document".into(),
            })?;
        let name = function::string_argument_view(&args[0], context)?;
        context.charge_work(name.len())?;
        let documents = self.documents.borrow();
        let uri = documents
            .get(document_index)
            .and_then(|entities| entities.get(name.as_ref()));
        context.reserve_string_allocation(uri.map_or(0, String::len))?;
        Ok(SxdValue::String(uri.cloned().unwrap_or_default()))
    }
}

struct DocumentFunction<'a, R: Resolver + ?Sized> {
    paths: ProjectedPaths<'a>,
    resolver: &'a R,
    access_error: &'a RefCell<Option<Error>>,
    roots: &'a RefCell<HashMap<DocumentRequest, CachedDocumentRoots>>,
    pending: &'a RefCell<PendingDocumentRequests>,
    /// Counts the resources this call's results were authorized for.
    uses: &'a Cell<usize>,
    node_base_uris: &'a RefCell<HashMap<Vec<usize>, Option<String>>>,
    static_base_uri: Option<&'a str>,
    static_document: StylesheetDocumentId,
    /// How many extension calls are being prepared that the evaluation is
    /// not yet known to reach ([`ExtensionDeferral::unreached`]).
    unreached: &'a Cell<usize>,
    /// What makes this attempt provisional: a variable a dynamic evaluation
    /// named before it was initialized (known when the attempt starts), a
    /// `key()` index not built yet, or a suspended stylesheet function call.
    provisional: Provisional<'a>,
}

/// What makes an evaluation attempt provisional: the empty result it gave in
/// place of a pending variable, index or function decides nothing, and the
/// runtime evaluates the expression again.
#[derive(Clone, Copy)]
struct Provisional<'a> {
    variables: bool,
    key: Option<&'a RefCell<Option<(usize, usize)>>>,
    custom_calls: Option<&'a CustomCallSession>,
}

impl Provisional<'_> {
    /// An attempt nothing makes provisional.
    #[cfg(test)]
    const NONE: Self = Self {
        variables: false,
        key: None,
        custom_calls: None,
    };

    fn now(&self) -> bool {
        self.variables
            || self.key.is_some_and(|key| key.borrow().is_some())
            || self.custom_calls.is_some_and(CustomCallSession::suspended)
    }
}

fn authorize_document_request<R: Resolver + ?Sized>(
    resolver: &R,
    request: &DocumentRequest,
    identity: Option<&ResourceIdentity>,
) -> Result<()> {
    if request.empty_document.is_some() {
        return Ok(());
    }
    // XSLT 1.0 section 12.1 preserves document identity on repeated access. Cache ownership is
    // not permission: fail-closed lease checks are product policy rather than the specification's
    // optional empty node-set recovery. https://www.w3.org/TR/1999/REC-xslt-19991116#document
    let uri = request
        .href
        .split_once('#')
        .map_or(request.href.as_str(), |(uri, _)| uri);
    let request = ResolveRequest::new(uri, request.base_uri.as_deref(), ResolvePurpose::Document);
    resolver.authorize(match identity {
        Some(identity) => super::ResourceAccess::Retained { request, identity },
        None => super::ResourceAccess::Request(request),
    })
}

enum DocumentBaseSelection {
    Omitted,
    Explicit {
        base_uri: Option<String>,
        logical_document: Option<usize>,
    },
}

fn clone_metered_optional_string(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    value: Option<&str>,
) -> std::result::Result<Option<String>, function::Error> {
    context.reserve_temporary_allocation(value.map_or(0, str::len))?;
    Ok(value.map(str::to_owned))
}

fn register_exslt_functions(
    context: &mut sxd_xpath_no_unsafe::context::ScopedContext<'_, '_>,
    clock: Option<&Arc<dyn Clock>>,
) {
    macro_rules! register {
        ($namespace:expr, $name:expr, $function:expr) => {{
            context.set_function(($namespace, $name), $function);
        }};
    }
    super::exslt_date::register(context, clock);
    register!(EXSLT_MATH_NS, "max", ExsltMathFunction::Max);
    register!(EXSLT_MATH_NS, "min", ExsltMathFunction::Min);
    register!(EXSLT_MATH_NS, "highest", ExsltMathFunction::Highest);
    register!(EXSLT_MATH_NS, "lowest", ExsltMathFunction::Lowest);
    register!(EXSLT_MATH_NS, "power", ExsltMathFunction::Power);
    register!(EXSLT_SETS_NS, "difference", ExsltSetFunction::Difference);
    register!(
        EXSLT_SETS_NS,
        "intersection",
        ExsltSetFunction::Intersection
    );
    register!(EXSLT_SETS_NS, "distinct", ExsltSetFunction::Distinct);
    register!(
        EXSLT_SETS_NS,
        "has-same-node",
        ExsltSetFunction::HasSameNode
    );
    register!(EXSLT_SETS_NS, "leading", ExsltSetFunction::Leading);
    register!(EXSLT_SETS_NS, "trailing", ExsltSetFunction::Trailing);
    register!(EXSLT_STRINGS_NS, "align", ExsltStringFunction::Align);
    register!(EXSLT_STRINGS_NS, "padding", ExsltStringFunction::Padding);
    register!(
        EXSLT_STRINGS_NS,
        "encode-uri",
        ExsltStringFunction::EncodeUri
    );
    register!(
        EXSLT_STRINGS_NS,
        "decode-uri",
        ExsltStringFunction::DecodeUri
    );
    register!(EXSLT_CRYPTO_NS, "md5", ExsltCryptoFunction::Md5);
    register!(EXSLT_CRYPTO_NS, "sha1", ExsltCryptoFunction::Sha1);
    register!(
        EXSLT_CRYPTO_NS,
        "rc4_encrypt",
        ExsltCryptoFunction::Rc4Encrypt
    );
    register!(
        EXSLT_CRYPTO_NS,
        "rc4_decrypt",
        ExsltCryptoFunction::Rc4Decrypt
    );
    register!(LIBXSLT_TEST_NS, "test", IdentityStringFunction);
    register!(LIBXSLT_TEST_PLUGIN_NS, "testplugin", IdentityStringFunction);
}

struct IdentityStringFunction;

impl function::Function for IdentityStringFunction {
    fn evaluate<'c, 'd>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'c, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        let Ok([value]) = <[SxdValue<'d>; 1]>::try_from(args) else {
            return Err(function::Error::Other {
                what: "libxslt test function requires one argument".into(),
            });
        };
        if let SxdValue::String(text) = value {
            context.charge_extension_work(text.len().max(1))?;
            return Ok(SxdValue::String(text));
        }
        let text = extension_string(context, &value)?;
        if matches!(text, Cow::Borrowed(_)) {
            context.reserve_string_allocation(text.len())?;
        }
        Ok(SxdValue::String(text.into_owned()))
    }
}

enum ExsltCryptoFunction {
    Md5,
    Sha1,
    Rc4Encrypt,
    Rc4Decrypt,
}

impl function::Function for ExsltCryptoFunction {
    fn evaluate<'c, 'd>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'c, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        use sha1::Digest as _;

        match self {
            Self::Md5 | Self::Sha1 => {
                let Ok([value]) = <[SxdValue<'d>; 1]>::try_from(args) else {
                    return Err(function::Error::Other {
                        what: "EXSLT hash function requires one argument".into(),
                    });
                };
                let value = extension_string(context, &value)?;
                if value.is_empty() {
                    return Ok(SxdValue::String(String::new()));
                }
                let output_len = match self {
                    Self::Md5 => 32,
                    Self::Sha1 => 40,
                    _ => unreachable!(),
                };
                context.reserve_string_allocation(output_len)?;
                let output = match self {
                    Self::Md5 => hex_encode(&md5::Md5::digest(value.as_bytes())),
                    Self::Sha1 => hex_encode(&sha1::Sha1::digest(value.as_bytes())),
                    _ => unreachable!(),
                };
                Ok(SxdValue::String(output))
            }
            Self::Rc4Encrypt | Self::Rc4Decrypt => {
                let Ok([key, input]) = <[SxdValue<'d>; 2]>::try_from(args) else {
                    return Err(function::Error::Other {
                        what: "EXSLT RC4 function requires key and data".into(),
                    });
                };
                let key = extension_string(context, &key)?;
                if key.is_empty() {
                    return Ok(SxdValue::String(String::new()));
                }
                let input = extension_string(context, &input)?;
                let input_len = input.len();
                let workspace_bytes = if matches!(self, Self::Rc4Decrypt) {
                    if !input_len.is_multiple_of(2) {
                        return Err(function::Error::Other {
                            what: "EXSLT RC4 ciphertext must contain complete hex octets".into(),
                        });
                    }
                    input_len
                } else {
                    input_len
                        .checked_mul(3)
                        .ok_or_else(|| function::Error::Other {
                            what: "EXSLT RC4 allocation length overflow".into(),
                        })?
                };
                context.reserve_string_allocation(workspace_bytes)?;
                context.charge_extension_work(input.len().saturating_add(256))?;
                let input = if matches!(self, Self::Rc4Decrypt) {
                    Cow::Owned(hex_decode(&input)?)
                } else {
                    Cow::Borrowed(input.as_bytes())
                };
                let mut padded_key = [0_u8; 128];
                let key_bytes = key.as_bytes();
                let copied = key_bytes.len().min(padded_key.len());
                padded_key[..copied].copy_from_slice(&key_bytes[..copied]);
                let output = rc4(&padded_key, &input);
                if matches!(self, Self::Rc4Encrypt) {
                    Ok(SxdValue::String(hex_encode(&output)))
                } else {
                    String::from_utf8(output)
                        .map(SxdValue::String)
                        .map_err(|_| function::Error::Other {
                            what: "EXSLT RC4 plaintext is not UTF-8".into(),
                        })
                }
            }
        }
    }
}

pub(crate) fn extension_string<'a>(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    value: &'a SxdValue<'_>,
) -> std::result::Result<Cow<'a, str>, function::Error> {
    let text = match value {
        SxdValue::String(text) => Cow::Borrowed(text.as_str()),
        SxdValue::ResultTreeFragment(_, text) => Cow::Borrowed(text.as_str()),
        SxdValue::Nodeset(nodes) => {
            context.charge_extension_work(nodes.size())?;
            match nodes.document_order_first_with_context(context)? {
                Some(node) => Cow::Owned(node.string_value_with_extension_context(context)?),
                None => Cow::Borrowed(""),
            }
        }
        _ => {
            context.reserve_temporary_allocation(value.string_len())?;
            Cow::Owned(value.string())
        }
    };
    // Reserve the consumer's linear lexical processing before it inspects argument bytes.
    context.charge_extension_work(text.len().max(1))?;
    Ok(text)
}

fn rc4(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut state = [0_u8; 256];
    for (value, index) in state.iter_mut().zip(0..=u8::MAX) {
        *value = index;
    }
    let mut j = 0_u8;
    for index in 0..256 {
        j = j
            .wrapping_add(state[index])
            .wrapping_add(key[index % key.len()]);
        state.swap(index, usize::from(j));
    }
    let (mut i, mut j) = (0_u8, 0_u8);
    input
        .iter()
        .map(|byte| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(state[usize::from(i)]);
            state.swap(usize::from(i), usize::from(j));
            let stream =
                state[usize::from(state[usize::from(i)].wrapping_add(state[usize::from(j)]))];
            byte ^ stream
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn hex_decode(value: &str) -> std::result::Result<Vec<u8>, function::Error> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(function::Error::Other {
            what: "EXSLT RC4 ciphertext must contain complete hex octets".into(),
        });
    }
    pairs
        .iter()
        .map(|pair| {
            let [high, low] = pair.map(hex_nibble);
            high.zip(low)
                .map(|(high, low)| high << 4 | low)
                .ok_or_else(|| function::Error::Other {
                    what: "EXSLT RC4 ciphertext contains invalid hex".into(),
                })
        })
        .collect()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

enum ExsltMathFunction {
    Max,
    Min,
    Highest,
    Lowest,
    Power,
}

impl function::Function for ExsltMathFunction {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if matches!(self, Self::Power) {
            if args.len() != 2 {
                return extension_argument_error("math:power() requires two arguments");
            }
            context.charge_extension_work(1)?;
            return Ok(SxdValue::Number(
                args[0].number(context)?.powf(args[1].number(context)?),
            ));
        }
        let [SxdValue::Nodeset(nodes)] = args.as_slice() else {
            return extension_argument_error("EXSLT math node functions require one node-set");
        };
        let node_count = nodes.size();
        context.charge_extension_work(node_count)?;
        let vector_bytes = node_count.saturating_mul(
            std::mem::size_of::<nodeset::Node<'_>>().saturating_add(std::mem::size_of::<f64>()),
        );
        let selection_bytes = node_count.saturating_mul(2).saturating_mul(
            std::mem::size_of::<nodeset::Node<'_>>().saturating_add(std::mem::size_of::<u64>()),
        );
        context.reserve_string_allocation(vector_bytes.saturating_add(selection_bytes))?;
        let ordered = nodes.document_order_with_context(context)?;
        let numbers = ordered
            .iter()
            .map(|node| {
                node.string_value_with_extension_context(context)
                    .and_then(|value| SxdValue::String(value).number(context))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if numbers.is_empty() || numbers.iter().any(|value| value.is_nan()) {
            return Ok(match self {
                Self::Max | Self::Min => SxdValue::Number(f64::NAN),
                Self::Highest | Self::Lowest => SxdValue::Nodeset(nodeset::Nodeset::new()),
                Self::Power => unreachable!(),
            });
        }
        let target = match self {
            Self::Max | Self::Highest => numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            Self::Min | Self::Lowest => numbers.iter().copied().fold(f64::INFINITY, f64::min),
            Self::Power => unreachable!(),
        };
        Ok(match self {
            Self::Max | Self::Min => SxdValue::Number(target),
            Self::Highest | Self::Lowest => {
                let mut selected = nodeset::Nodeset::new();
                for (node, value) in ordered.into_iter().zip(numbers) {
                    if super::number::equal(value, target) {
                        selected.add_metered(context, node)?;
                    }
                }
                SxdValue::Nodeset(selected)
            }
            Self::Power => unreachable!(),
        })
    }
}

enum ExsltSetFunction {
    Difference,
    Intersection,
    Distinct,
    HasSameNode,
    Leading,
    Trailing,
}

impl function::Function for ExsltSetFunction {
    #[expect(
        clippy::expect_used,
        reason = "this branch runs after the arity was checked to be one"
    )]
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if matches!(self, Self::Distinct) {
            let [SxdValue::Nodeset(nodes)] = args.as_slice() else {
                return extension_argument_error("set:distinct() requires one node-set");
            };
            let ordered = nodes.document_order_with_context(context)?;
            // Reserve conservatively for hash buckets at the standard maximum load. Each string
            // is then traversed, reserved, and materialized exactly once by the extension-aware
            // helper before it can enter the set.
            let bucket_bytes = ordered.len().saturating_mul(2).saturating_mul(
                std::mem::size_of::<String>().saturating_add(std::mem::size_of::<usize>()),
            );
            context.reserve_string_allocation(bucket_bytes)?;
            let mut seen = std::collections::HashSet::with_capacity(ordered.len());
            let mut result = nodeset::Nodeset::new();
            for node in ordered {
                let value = node.string_value_with_extension_context(context)?;
                if seen.insert(value) {
                    result.add_metered(context, node)?;
                }
            }
            return Ok(SxdValue::Nodeset(result));
        }
        let [SxdValue::Nodeset(left), SxdValue::Nodeset(right)] = args.as_slice() else {
            return extension_argument_error("EXSLT set function requires two node-sets");
        };
        if matches!(self, Self::HasSameNode) {
            for node in left.iter_ref() {
                context.charge_extension_work(1)?;
                if right.contains_ref(node) {
                    return Ok(SxdValue::Boolean(true));
                }
            }
            return Ok(SxdValue::Boolean(false));
        }
        let mut result = nodeset::Nodeset::new();
        match self {
            Self::Difference => {
                for node in left.iter_ref() {
                    context.charge_extension_work(1)?;
                    if !right.contains_ref(node) {
                        result.add_metered(context, node.clone_with_context(context)?)?;
                    }
                }
            }
            Self::Intersection => {
                for node in left.iter_ref() {
                    context.charge_extension_work(1)?;
                    if right.contains_ref(node) {
                        result.add_metered(context, node.clone_with_context(context)?)?;
                    }
                }
            }
            Self::Leading | Self::Trailing => {
                let Some(boundary) = right.document_order_first_with_context(context)? else {
                    // The caller already transferred ownership; identity needs no new hash table.
                    return Ok(args.into_iter().next().expect("arity checked above"));
                };
                // EXSLT Sets defines a non-member boundary as an empty result, even when nodes
                // from the first set precede it in document order. This membership condition is
                // intentionally stricter than a plain document-order partition.
                context.charge_extension_work(1)?;
                if !left.contains_ref(&boundary) {
                    return Ok(SxdValue::Nodeset(nodeset::Nodeset::new()));
                }
                // Only the first right node matters, and it belongs to left. Ordering the
                // union adds no information but used to allocate another unmetered hash table.
                let mut after_boundary = false;
                for node in left.document_order_with_context(context)? {
                    context.charge_extension_work(1)?;
                    if node == boundary {
                        after_boundary = true;
                        continue;
                    }
                    if matches!(self, Self::Trailing) == after_boundary {
                        result.add_metered(context, node)?;
                    }
                }
            }
            Self::Distinct | Self::HasSameNode => unreachable!(),
        }
        Ok(SxdValue::Nodeset(result))
    }
}

fn utf8_prefix_bytes(value: &str, characters: usize) -> usize {
    value
        .char_indices()
        .nth(characters)
        .map_or(value.len(), |(offset, _)| offset)
}

enum ExsltStringFunction {
    Align,
    Padding,
    EncodeUri,
    DecodeUri,
}

impl function::Function for ExsltStringFunction {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        match self {
            Self::Align => Self::align(context, &args),
            Self::Padding => Self::padding(context, &args),
            Self::EncodeUri => Self::encode_uri(context, &args),
            Self::DecodeUri => Self::decode_uri(context, &args),
        }
    }
}

impl ExsltStringFunction {
    fn align<'d>(
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: &[SxdValue<'d>],
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(2..=3).contains(&args.len()) {
            return extension_argument_error("str:align() requires two or three arguments");
        }
        let value = extension_string(context, &args[0])?;
        let padding = extension_string(context, &args[1])?;
        let alignment = args
            .get(2)
            .map(|value| extension_string(context, value))
            .transpose()?
            .unwrap_or(Cow::Borrowed(""));
        let width = padding.chars().count();
        let value_width = value.chars().count();
        if value_width >= width {
            context.charge_extension_work(value.len())?;
            let output_bytes = utf8_prefix_bytes(&value, width);
            context.charge_extension_work(output_bytes)?;
            context.reserve_string_allocation(output_bytes)?;
            return Ok(SxdValue::String(value[..output_bytes].to_owned()));
        }
        let missing = width - value_width;
        let left = match alignment.as_ref() {
            "right" => missing,
            "center" => missing / 2,
            _ => 0,
        };
        // EXSLT overlays the value on the padding string by character position. Retain
        // borrowed UTF-8 slices and meter the exact output before its sole allocation:
        // https://exslt.github.io/str/functions/align/index.html
        context.charge_extension_work(padding.len())?;
        let left_end = utf8_prefix_bytes(&padding, left);
        let right_start = left_end + utf8_prefix_bytes(&padding[left_end..], value_width);
        let output_bytes = left_end
            .checked_add(value.len())
            .and_then(|bytes| bytes.checked_add(padding.len() - right_start))
            .unwrap_or(usize::MAX);
        context.reserve_string_allocation(output_bytes)?;
        context.charge_extension_work(output_bytes)?;
        let mut result = String::with_capacity(output_bytes);
        result.push_str(&padding[..left_end]);
        result.push_str(&value);
        result.push_str(&padding[right_start..]);
        Ok(SxdValue::String(result))
    }

    fn padding<'d>(
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: &[SxdValue<'d>],
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(1..=2).contains(&args.len()) {
            return extension_argument_error("str:padding() requires one or two arguments");
        }
        let requested = args[0].number(context)?.floor().max(0.0);
        let length = if requested.is_finite() && requested <= super::number::size(usize::MAX) {
            super::number::truncating_size(requested)
        } else {
            usize::MAX
        };
        let pattern = match args.get(1) {
            Some(value) => extension_string(context, value)?,
            None => Cow::Borrowed(" "),
        };
        context.charge_extension_work(pattern.len())?;
        let pattern_characters = pattern.chars().count();
        if pattern_characters == 0 || length == 0 {
            return Ok(SxdValue::String(String::new()));
        }
        let complete = length / pattern_characters;
        let remainder = length % pattern_characters;
        context.charge_extension_work(pattern.len())?;
        let suffix_bytes = utf8_prefix_bytes(&pattern, remainder);
        let bytes = pattern
            .len()
            .checked_mul(complete)
            .and_then(|bytes| bytes.checked_add(suffix_bytes))
            .unwrap_or(usize::MAX);
        context.charge_extension_work(bytes)?;
        context.reserve_string_allocation(bytes)?;
        let mut output = String::with_capacity(bytes);
        for _ in 0..complete {
            output.push_str(&pattern);
        }
        output.push_str(&pattern[..suffix_bytes]);
        Ok(SxdValue::String(output))
    }

    fn encode_uri<'d>(
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: &[SxdValue<'d>],
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(2..=3).contains(&args.len()) {
            return extension_argument_error("str:encode-uri() requires two or three arguments");
        }
        let value = extension_string(context, &args[0])?;
        let escape_reserved = args[1].boolean();
        let encoding_label = args
            .get(2)
            .map(|value| extension_string(context, value))
            .transpose()?;
        context.charge_extension_work(value.len())?;
        let Some(encoding) = uri_encoding(encoding_label.as_deref(), UriEncodingCapability::Encode)
        else {
            // EXSLT str:encode-uri requires an empty string for an unsupported encoding.
            // https://exslt.github.io/str/functions/encode-uri/str.encode-uri.html
            return Ok(SxdValue::String(String::new()));
        };
        let Some(encoded_len) = percent_encoded_uri_len(&value, escape_reserved, encoding)? else {
            // EXSLT defines characters outside the requested encoding repertoire as a
            // successful empty result, not a dynamic XPath error.
            // https://exslt.github.io/str/functions/encode-uri/index.html
            return Ok(SxdValue::String(String::new()));
        };
        context.reserve_string_allocation(encoded_len)?;
        Ok(SxdValue::String(percent_encode_uri(
            &value,
            escape_reserved,
            encoded_len,
            encoding,
        )?))
    }

    fn decode_uri<'d>(
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: &[SxdValue<'d>],
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(1..=2).contains(&args.len()) {
            return extension_argument_error("str:decode-uri() requires one or two arguments");
        }
        let value = extension_string(context, &args[0])?;
        let encoding_label = args
            .get(1)
            .map(|value| extension_string(context, value))
            .transpose()?;
        context.charge_extension_work(value.len().saturating_mul(2))?;
        let Some(encoding) = uri_encoding(encoding_label.as_deref(), UriEncodingCapability::Decode)
        else {
            // EXSLT str:decode-uri requires an empty string when the encoding is empty or
            // unsupported.
            // https://exslt.github.io/str/functions/decode-uri/str.decode-uri.html
            return Ok(SxdValue::String(String::new()));
        };
        let Some(decoded_len) = percent_decoded_uri_len(&value)? else {
            // EXSLT defines malformed percent triplets as a successful empty result,
            // rather than a dynamic XPath error or literal passthrough.
            // https://exslt.github.io/str/functions/decode-uri/index.html
            return Ok(SxdValue::String(String::new()));
        };
        let (transcoded_len, workspace_len) = match encoding {
            UriEncoding::Standard(encoding) => {
                let transcoded_len = encoding
                    .new_decoder()
                    .max_utf8_buffer_length_without_replacement(decoded_len)
                    .ok_or_else(|| function::Error::Other {
                        what: "str:decode-uri() result length overflow".into(),
                    })?;
                let workspace_len = decoded_len.checked_add(transcoded_len).ok_or_else(|| {
                    function::Error::Other {
                        what: "str:decode-uri() allocation length overflow".into(),
                    }
                })?;
                (transcoded_len, workspace_len)
            }
            UriEncoding::Registered(encoding) => {
                let transcoded_len = registered_uri_decoded_len(&value, encoding)?;
                // Registered single-byte repertoires stream directly into UTF-8 and do
                // not require the intermediate decoded-octet vector used by encoding_rs.
                (transcoded_len, transcoded_len)
            }
        };
        context.reserve_string_allocation(workspace_len)?;
        Ok(SxdValue::String(percent_decode_uri(
            &value,
            encoding,
            decoded_len,
            transcoded_len,
        )?))
    }
}

fn extension_argument_error<T>(message: &str) -> std::result::Result<T, function::Error> {
    Err(function::Error::Other {
        what: message.into(),
    })
}

fn dynamic_expression_error_is_recoverable(error: &Error) -> bool {
    !matches!(
        error.kind(),
        ErrorKind::Budget | ErrorKind::Resource | ErrorKind::Resolver
    )
}

fn percent_encode_uri(
    value: &str,
    escape_reserved: bool,
    encoded_len: usize,
    encoding: UriEncoding,
) -> std::result::Result<String, function::Error> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(encoded_len);
    let outcome = visit_uri_encoded_bytes(value, encoding, |byte| {
        let character = char::from(byte);
        if uri_byte_is_unescaped(character, escape_reserved) {
            output.push(character);
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(())
    })?;
    debug_assert_eq!(outcome, UriEncodingOutcome::Complete);
    Ok(output)
}

fn percent_encoded_uri_len(
    value: &str,
    escape_reserved: bool,
    encoding: UriEncoding,
) -> std::result::Result<Option<usize>, function::Error> {
    let mut length = 0usize;
    let outcome = visit_uri_encoded_bytes(value, encoding, |byte| {
        let character = char::from(byte);
        let encoded = !uri_byte_is_unescaped(character, escape_reserved);
        length = length
            .checked_add(if encoded { 3 } else { 1 })
            .ok_or_else(|| function::Error::Other {
                what: "str:encode-uri() result length overflow".into(),
            })?;
        Ok(())
    })?;
    Ok(outcome.is_complete().then_some(length))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UriEncodingOutcome {
    Complete,
    Unrepresentable,
}

impl UriEncodingOutcome {
    fn is_complete(self) -> bool {
        self == Self::Complete
    }
}

fn visit_uri_encoded_bytes(
    value: &str,
    encoding: UriEncoding,
    mut visit: impl FnMut(u8) -> std::result::Result<(), function::Error>,
) -> std::result::Result<UriEncodingOutcome, function::Error> {
    match encoding {
        UriEncoding::Registered(encoding) => {
            for character in value.chars() {
                let Some(byte) = encoding.encode_char(character) else {
                    return Ok(UriEncodingOutcome::Unrepresentable);
                };
                visit(byte)?;
            }
        }
        UriEncoding::Standard(encoding) if encoding == encoding_rs::UTF_8 => {
            for &byte in value.as_bytes() {
                visit(byte)?;
            }
        }
        UriEncoding::Standard(encoding) => {
            let mut encoder = encoding.new_encoder();
            let mut source = value;
            let mut buffer = [0_u8; 1024];
            loop {
                let (result, read, written) =
                    encoder.encode_from_utf8_without_replacement(source, &mut buffer, true);
                for &byte in &buffer[..written] {
                    visit(byte)?;
                }
                source = &source[read..];
                match result {
                    encoding_rs::EncoderResult::InputEmpty => break,
                    encoding_rs::EncoderResult::OutputFull => {}
                    encoding_rs::EncoderResult::Unmappable(_) => {
                        return Ok(UriEncodingOutcome::Unrepresentable);
                    }
                }
            }
        }
    }
    Ok(UriEncodingOutcome::Complete)
}

fn uri_byte_is_unescaped(character: char, escape_reserved: bool) -> bool {
    // EXSLT inherits the reserved delimiters from RFC 2396 section 2.2. `#` is outside that
    // production and must remain encoded even when reserved delimiters are preserved.
    // https://www.rfc-editor.org/rfc/rfc2396#section-2.2
    const RESERVED: &str = ";/?:@&=+$,";
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')'
        )
        || (!escape_reserved && RESERVED.contains(character))
}

fn percent_decode_uri(
    value: &str,
    encoding: UriEncoding,
    decoded_len: usize,
    transcoded_len: usize,
) -> std::result::Result<String, function::Error> {
    if let UriEncoding::Registered(encoding) = encoding {
        let mut output = String::with_capacity(transcoded_len);
        visit_percent_decoded_bytes(value, |byte| {
            let character = encoding
                .decode_byte(byte)
                .ok_or_else(|| function::Error::Other {
                    what: format!("str:decode-uri() input is not valid {}", encoding.name()),
                })?;
            output.push(character);
            Ok(())
        })?;
        return Ok(output);
    }
    let UriEncoding::Standard(encoding) = encoding else {
        unreachable!("registered encodings return above")
    };
    let mut decoded = Vec::with_capacity(decoded_len);
    visit_percent_decoded_bytes(value, |byte| {
        decoded.push(byte);
        Ok(())
    })?;
    let (value, _, had_errors) = encoding.decode(&decoded);
    if had_errors {
        return extension_argument_error(&format!(
            "str:decode-uri() input is not valid {}",
            encoding.name()
        ));
    }
    Ok(value.into_owned())
}

#[derive(Clone, Copy)]
enum UriEncoding {
    Standard(&'static encoding_rs::Encoding),
    Registered(xml_sec_xml_input::IanaSingleByteEncoding),
}

#[derive(Clone, Copy)]
enum UriEncodingCapability {
    Encode,
    Decode,
}

fn uri_encoding(label: Option<&str>, capability: UriEncodingCapability) -> Option<UriEncoding> {
    label.map_or(Some(UriEncoding::Standard(encoding_rs::UTF_8)), |label| {
        if label.is_empty() {
            return None;
        }
        if let Some(encoding) = xml_sec_xml_input::registered_single_byte_encoding(label) {
            return Some(UriEncoding::Registered(encoding));
        }
        let encoding = match capability {
            UriEncodingCapability::Encode => {
                encoding_rs::Encoding::for_label_no_replacement(label.as_bytes())
            }
            UriEncodingCapability::Decode => encoding_rs::Encoding::for_label(label.as_bytes()),
        };
        encoding
            .filter(|encoding| xml_sec_xml_input::legacy_label_matches_encoding(label, encoding))
            .map(UriEncoding::Standard)
    })
}

fn registered_uri_decoded_len(
    value: &str,
    encoding: xml_sec_xml_input::IanaSingleByteEncoding,
) -> std::result::Result<usize, function::Error> {
    let mut length = 0usize;
    visit_percent_decoded_bytes(value, |byte| {
        let character = encoding
            .decode_byte(byte)
            .ok_or_else(|| function::Error::Other {
                what: format!("str:decode-uri() input is not valid {}", encoding.name()),
            })?;
        length =
            length
                .checked_add(character.len_utf8())
                .ok_or_else(|| function::Error::Other {
                    what: "str:decode-uri() result length overflow".into(),
                })?;
        Ok(())
    })?;
    Ok(length)
}

fn visit_percent_decoded_bytes(
    value: &str,
    mut visit: impl FnMut(u8) -> std::result::Result<(), function::Error>,
) -> std::result::Result<(), function::Error> {
    let bytes = value.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] == b'%' {
            let encoded = bytes
                .get(cursor + 1..cursor + 3)
                .and_then(|encoded| std::str::from_utf8(encoded).ok())
                .and_then(|encoded| u8::from_str_radix(encoded, 16).ok())
                .ok_or_else(|| function::Error::Other {
                    what: "str:decode-uri() contains a malformed percent escape".into(),
                })?;
            visit(encoded)?;
            cursor += 3;
        } else {
            visit(bytes[cursor])?;
            cursor += 1;
        }
    }
    Ok(())
}

fn percent_decoded_uri_len(value: &str) -> std::result::Result<Option<usize>, function::Error> {
    let bytes = value.as_bytes();
    let mut cursor = 0;
    let mut decoded_len = 0usize;
    while cursor < bytes.len() {
        if bytes[cursor] == b'%' {
            let Some(encoded) = bytes.get(cursor + 1..cursor + 3) else {
                return Ok(None);
            };
            if !encoded.iter().all(u8::is_ascii_hexdigit) {
                return Ok(None);
            }
            cursor += 3;
        } else {
            cursor += 1;
        }
        decoded_len = decoded_len
            .checked_add(1)
            .ok_or_else(|| function::Error::Other {
                what: "str:decode-uri() result length overflow".into(),
            })?;
    }
    Ok(Some(decoded_len))
}

impl<R: Resolver + ?Sized> function::Function for DocumentFunction<'_, R> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(1..=2).contains(&args.len()) {
            return Err(function::Error::Other {
                what: "document() requires one or two arguments".into(),
            });
        }
        let base_selection = if let Some(base) = args.get(1) {
            let SxdValue::Nodeset(nodes) = base else {
                return Err(function::Error::Other {
                    what: "document() second argument must be a node-set".into(),
                });
            };
            let Some(node) = nodes
                .document_order_with_context(context)?
                .into_iter()
                .next()
            else {
                return Ok(SxdValue::Nodeset(nodeset::Nodeset::new()));
            };
            let path = self.paths.path(&node, context)?;
            let base_uris = self.node_base_uris.borrow();
            DocumentBaseSelection::Explicit {
                base_uri: clone_metered_optional_string(
                    context,
                    node_base_uri_at(&base_uris, &path),
                )?,
                logical_document: path.ordinary().get(1).copied(),
            }
        } else {
            DocumentBaseSelection::Omitted
        };
        let mut result = nodeset::Nodeset::new();
        let roots = self.roots.borrow();

        match &args[0] {
            SxdValue::Nodeset(nodes) => {
                self.process_nodeset(context, &roots, &base_selection, nodes, &mut result)?;
            }
            value => {
                let (base_uri, logical_document) = match &base_selection {
                    DocumentBaseSelection::Explicit {
                        base_uri,
                        logical_document,
                    } => (
                        clone_metered_optional_string(context, base_uri.as_deref())?,
                        logical_document.map(EmptyDocumentId::Logical),
                    ),
                    DocumentBaseSelection::Omitted => (
                        clone_metered_optional_string(context, self.static_base_uri)?,
                        Some(EmptyDocumentId::Stylesheet(self.static_document)),
                    ),
                };
                let href_len = value.string_len();
                context.charge_work(href_len)?;
                context.reserve_temporary_allocation(href_len)?;
                let href = value.string();
                context.charge_work(href.len())?;
                context.reserve_temporary_allocation(std::mem::size_of::<DocumentRequest>())?;
                if !self.process_request(
                    context,
                    &roots,
                    Some(&mut result),
                    DocumentRequest::relative_to(href, base_uri, logical_document),
                )? {
                    return Err(self.read_pending());
                }
            }
        }
        Ok(SxdValue::Nodeset(result))
    }
}

impl<R: Resolver + ?Sized> DocumentFunction<'_, R> {
    /// Adds the documents a node-set argument names to `result`. Its hrefs are
    /// already selected, so every unloaded one is queued before the evaluation
    /// stops.
    fn process_nodeset<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        roots: &HashMap<DocumentRequest, CachedDocumentRoots>,
        base_selection: &DocumentBaseSelection,
        nodes: &nodeset::Nodeset<'d>,
        result: &mut nodeset::Nodeset<'d>,
    ) -> std::result::Result<(), function::Error> {
        let mut pending = false;
        // In the set's own order: every cached member is authorized, a miss
        // queued before it or not, so whichever order the set takes, a
        // revocation is reported before any member is read.
        for node in nodes {
            let path = self.paths.path(&node, context)?;
            let (base_uri, logical_document) = match base_selection {
                DocumentBaseSelection::Explicit {
                    base_uri,
                    logical_document,
                } => (
                    clone_metered_optional_string(context, base_uri.as_deref())?,
                    *logical_document,
                ),
                DocumentBaseSelection::Omitted => {
                    let base_uris = self.node_base_uris.borrow();
                    (
                        clone_metered_optional_string(
                            context,
                            node_base_uri_at(&base_uris, &path),
                        )?,
                        path.ordinary().get(1).copied(),
                    )
                }
            };
            let href = node.string_value_with_context(context)?;
            context.charge_work(href.len())?;
            context.reserve_temporary_allocation(std::mem::size_of::<DocumentRequest>())?;
            let loaded = self.process_request(
                context,
                roots,
                (!pending).then_some(&mut *result),
                DocumentRequest::relative_to(
                    href,
                    base_uri,
                    logical_document.map(EmptyDocumentId::Logical),
                ),
            )?;
            pending |= !loaded;
        }
        if pending {
            return Err(self.read_pending());
        }
        Ok(())
    }

    /// Stops the evaluation at the requests queued, to have them read.
    fn read_pending(&self) -> function::Error {
        self.pending.borrow_mut().stopped = true;
        document_read_pending()
    }

    /// Adds the nodes of a loaded request to `result`, or queues an unloaded
    /// one and answers `false`. With no `result` (a read of this call is
    /// already pending) loaded requests are skipped.
    fn process_request<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        roots: &HashMap<DocumentRequest, CachedDocumentRoots>,
        result: Option<&mut nodeset::Nodeset<'d>>,
        request: DocumentRequest,
    ) -> std::result::Result<bool, function::Error> {
        // A resolver's cached resource is authorized only for a use the
        // evaluation reaches: inside an extension call it is not known to
        // reach, or in an attempt a pending variable, index or function made
        // provisional, a hit waits as a miss does, which defers the call or
        // is dropped when the expression is evaluated again.
        let cached = roots.get(&request).filter(|_| {
            request.empty_document.is_some()
                || (self.unreached.get() == 0 && !self.provisional.now())
        });
        let Some(cached) = cached else {
            let mut pending = self.pending.borrow_mut();
            if !pending.items.contains_key(&request) {
                let capacity = pending.items.capacity();
                let next_capacity = if pending.items.len() < capacity {
                    capacity
                } else if capacity == 0 {
                    3
                } else {
                    capacity.saturating_mul(2).saturating_add(1)
                };
                let index_growth = retained_hash_storage::<(DocumentRequest, usize)>(next_capacity)
                    .saturating_sub(retained_hash_storage::<(DocumentRequest, usize)>(capacity));
                context.reserve_temporary_allocation(
                    index_growth.saturating_add(request.payload_owned_bytes()),
                )?;
                pending.payload_bytes = pending
                    .payload_bytes
                    .saturating_add(request.payload_owned_bytes());
                let place = pending.items.len();
                pending.items.insert(request, place);
            }
            return Ok(false);
        };
        // Every cached hit is authorized, a pending read in the same call or
        // not, so a revocation is reported before any later read.
        if let Err(error) =
            authorize_document_request(self.resolver, &request, cached.identity.as_deref())
        {
            // Preserve the typed refusal across the XPath callback's private error enum.
            // No cached node is exposed after revocation, including negative cache hits.
            *self.access_error.borrow_mut() = Some(error);
            return Err(function::Error::Other {
                what: "document resource access denied".into(),
            });
        }
        let Some(result) = result else {
            return Ok(true);
        };
        // A use of a resolver resource, which a later use must authorize again;
        // the stylesheet's own document is no such resource. Counted per use,
        // far below the address space.
        if request.empty_document.is_none() {
            self.uses.set(self.uses.get() + 1);
        }
        for path in &cached.paths {
            let node = resolve_node_path(context, path)?.ok_or_else(|| function::Error::Other {
                what: format!("document resource `{}` is stale", request.href),
            })?;
            result.add_metered(context, node)?;
        }
        Ok(true)
    }
}

/// What an evaluation inside an unreached extension call stops with at a read.
fn document_read_stopped() -> Error {
    Error::Dynamic("document() read pending".into())
}

/// The rest of an evaluation may depend on a `document()` call's result, so it
/// stops at a call with unloaded reads: they load together and the expression
/// is evaluated again, and no later read it would skip is asked for. Only the
/// other candidates of the same predicate, which the evaluation reaches
/// whatever this call returns, go on to queue their reads in the same pass.
fn document_read_pending() -> function::Error {
    function::Error::Pending {
        what: "document() read",
    }
}

struct SystemProperty<'a> {
    namespaces: &'a NamespaceBindings,
}
impl function::Function for SystemProperty<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        let name = one_qname_argument(context, &args, self.namespaces, "system-property")?;
        if name.namespace.as_deref() == Some(super::compiler::XSLT_NS) && name.local == "version" {
            // XSLT 1.0 section 12.4 defines xsl:version as the number 1.0.
            return Ok(SxdValue::Number(1.0));
        }
        let value = if name.namespace.as_deref() == Some(super::compiler::XSLT_NS) {
            match name.local.as_str() {
                "vendor" => "structured-world xml-sec-xslt",
                "vendor-url" => "https://github.com/structured-world/xml-sec",
                _ => "",
            }
        } else {
            ""
        };
        Ok(SxdValue::String(value.into()))
    }
}

struct ElementAvailable<'a> {
    namespaces: &'a NamespaceBindings,
}
impl function::Function for ElementAvailable<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        let name = one_qname_argument(context, &args, self.namespaces, "element-available")?;
        let available = (name.namespace.as_deref() == Some(super::compiler::XSLT_NS)
            && matches!(
                name.local.as_str(),
                "apply-imports"
                    | "apply-templates"
                    | "attribute"
                    | "call-template"
                    | "choose"
                    | "comment"
                    | "copy"
                    | "copy-of"
                    | "element"
                    | "for-each"
                    | "fallback"
                    | "if"
                    | "message"
                    | "number"
                    | "processing-instruction"
                    // XSLT 1.0 section 15 returns true only for instructions. Structural
                    // children such as sort, with-param, when, and otherwise are excluded.
                    // https://www.w3.org/TR/1999/REC-xslt-19991116#element-available
                    | "text"
                    | "value-of"
                    | "variable"
            ))
            || (name.namespace.as_deref() == Some(super::compiler::EXSLT_FUNCTIONS_NS)
                && name.local == "result")
            || matches!(
                (name.namespace.as_deref(), name.local.as_str()),
                (Some(SAXON_NS), "output")
                    | (Some(XALAN_REDIRECT_NS), "write")
                    | (Some(XT_NS), "document")
            );
        Ok(SxdValue::Boolean(available))
    }
}

#[expect(
    clippy::expect_used,
    reason = "a character is read only while the cursor is in bounds"
)]
fn hide_projection_elements_from_axes(source: &str) -> std::borrow::Cow<'_, str> {
    const AXES: &[&str] = &[
        "ancestor-or-self",
        "ancestor",
        "following",
        "following-sibling",
        "preceding",
        "preceding-sibling",
        "parent",
        "self",
    ];
    if !source.contains("..")
        && !AXES
            .iter()
            .any(|axis| source.split("::").any(|prefix| prefix.ends_with(axis)))
    {
        return std::borrow::Cow::Borrowed(source);
    }
    let mut output = String::with_capacity(source.len());
    let mut quote = None;
    let mut cursor = 0;
    while cursor < source.len() {
        let character = source[cursor..]
            .chars()
            .next()
            .expect("cursor is in bounds");
        if let Some(active) = quote {
            output.push(character);
            cursor += character.len_utf8();
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            output.push(character);
            cursor += character.len_utf8();
            continue;
        }
        if source[cursor..].starts_with("..")
            && source[..cursor]
                .chars()
                .next_back()
                .is_none_or(|previous| previous != '.' && !is_xpath_name_character(previous))
            && source[cursor + 2..]
                .chars()
                .next()
                .is_none_or(|next| next != '.' && !next.is_ascii_digit())
        {
            output
                .push_str("..[parent::node()][not(self::__xml_sec_documents and not(parent::*))]");
            cursor += 2;
            continue;
        }
        let axis = AXES.iter().find(|axis| {
            source[cursor..].starts_with(**axis) && source[cursor + axis.len()..].starts_with("::")
        });
        if let Some(axis) = axis
            && let Some(end) = xpath_axis_node_test_end(source, cursor + axis.len() + 2)
        {
            let node_test = trim_xml_whitespace(&source[cursor + axis.len() + 2..end]);
            output.push_str(&source[cursor..end]);
            // The package root and its `documents` container are implementation nodes.
            // A per-document wrapper represents the XPath root node and remains visible only
            // to node(), never to element principal-node tests.
            output.push_str("[not(self::__xml_sec_documents and not(parent::*))]");
            if matches!(*axis, "following-sibling" | "preceding-sibling") {
                output.push_str("[not(self::__xml_sec_document and parent::__xml_sec_documents[not(parent::*)])]");
            } else if xpath_test_matches_root(node_test) {
                output.push_str("[parent::node()]");
            } else {
                output.push_str("[not(self::__xml_sec_document and parent::__xml_sec_documents[not(parent::*)])]");
            }
            cursor = end;
            continue;
        }
        output.push(character);
        cursor += character.len_utf8();
    }
    if output == source {
        std::borrow::Cow::Borrowed(source)
    } else {
        std::borrow::Cow::Owned(output)
    }
}

fn xpath_axis_node_test_end(source: &str, mut cursor: usize) -> Option<usize> {
    while source[cursor..]
        .chars()
        .next()
        .is_some_and(is_xml_whitespace)
    {
        cursor += source[cursor..].chars().next()?.len_utf8();
    }
    if source[cursor..].starts_with('*') {
        return Some(cursor + 1);
    }
    let start = cursor;
    while let Some(character) = source[cursor..].chars().next() {
        if !is_xpath_name_character(character) && character != ':' && character != '*' {
            break;
        }
        cursor += character.len_utf8();
    }
    if cursor == start {
        return None;
    }
    while source[cursor..]
        .chars()
        .next()
        .is_some_and(is_xml_whitespace)
    {
        cursor += source[cursor..].chars().next()?.len_utf8();
    }
    if !source[cursor..].starts_with('(') {
        return Some(cursor);
    }
    let mut depth = 0usize;
    let mut quote = None;
    for (offset, character) in source[cursor..].char_indices() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '(' {
            depth += 1;
        } else if character == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(cursor + offset + 1);
            }
        }
    }
    None
}

fn xpath_test_matches_root(node_test: &str) -> bool {
    let Some(arguments) = node_test
        .strip_prefix("node")
        .map(|value| value.trim_start_matches(is_xml_whitespace))
        .and_then(|value| value.strip_prefix('('))
        .and_then(|value| value.strip_suffix(')'))
    else {
        return false;
    };
    trim_xml_whitespace(arguments).is_empty()
}

struct FunctionAvailable<'a> {
    namespaces: &'a NamespaceBindings,
    stylesheet_functions: &'a HashSet<ExpandedName>,
}
impl function::Function for FunctionAvailable<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        let name = one_qname_argument(context, &args, self.namespaces, "function-available")?;
        let available = if name.namespace.is_some() {
            self.stylesheet_functions.contains(&name) || is_builtin_extension_function(&name)
        } else {
            matches!(
                name.local.as_str(),
                "boolean"
                    | "ceiling"
                    | "concat"
                    | "contains"
                    | "count"
                    | "current"
                    | "document"
                    | "false"
                    | "floor"
                    | "format-number"
                    | "generate-id"
                    | "id"
                    | "key"
                    | "lang"
                    | "last"
                    | "local-name"
                    | "name"
                    | "namespace-uri"
                    | "normalize-space"
                    | "not"
                    | "number"
                    | "position"
                    | "round"
                    | "starts-with"
                    | "string"
                    | "string-length"
                    | "substring"
                    | "substring-after"
                    | "substring-before"
                    | "sum"
                    | "system-property"
                    | "translate"
                    | "true"
                    | "unparsed-entity-uri"
                    | "element-available"
                    | "function-available"
            )
        };
        Ok(SxdValue::Boolean(available))
    }
}

fn is_builtin_extension_function(name: &ExpandedName) -> bool {
    match name.namespace.as_deref() {
        Some(EXSLT_COMMON_NS) => matches!(name.local.as_str(), "node-set" | "object-type"),
        Some(EXSLT_STRINGS_NS) => matches!(
            name.local.as_str(),
            "split" | "tokenize" | "replace" | "align" | "padding" | "encode-uri" | "decode-uri"
        ),
        Some(EXSLT_DYNAMIC_NS) => matches!(name.local.as_str(), "evaluate" | "map"),
        Some(EXSLT_MATH_NS) => matches!(
            name.local.as_str(),
            "max" | "min" | "highest" | "lowest" | "power"
        ),
        Some(EXSLT_SETS_NS) => matches!(
            name.local.as_str(),
            "difference" | "intersection" | "distinct" | "has-same-node" | "leading" | "trailing"
        ),
        Some(EXSLT_CRYPTO_NS) => {
            matches!(
                name.local.as_str(),
                "md5" | "sha1" | "rc4_encrypt" | "rc4_decrypt"
            )
        }
        Some(super::exslt_date::NAMESPACE) => {
            super::exslt_date::function_names().any(|candidate| candidate == name.local)
        }
        Some(SAXON_NS) => matches!(
            name.local.as_str(),
            "expression" | "eval" | "evaluate" | "line-number" | "node-set"
        ),
        Some(XT_NS | LIBXSLT_NS) => name.local == "node-set",
        Some(LIBXSLT_TEST_NS) => name.local == "test",
        Some(LIBXSLT_TEST_PLUGIN_NS) => name.local == "testplugin",
        _ => false,
    }
}

fn one_qname_argument(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    args: &[SxdValue<'_>],
    namespaces: &NamespaceBindings,
    function: &str,
) -> std::result::Result<ExpandedName, function::Error> {
    if args.len() != 1 {
        return Err(function::Error::Other {
            what: format!("{function}() requires one argument"),
        });
    }
    qname_argument(context, &args[0], namespaces)
}

fn qname_argument(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
    value: &SxdValue<'_>,
    namespaces: &NamespaceBindings,
) -> std::result::Result<ExpandedName, function::Error> {
    let lexical = function::string_argument_view(value, context)?;
    context.charge_work(lexical.len())?;
    let retained_bytes = lexical.len().saturating_add(
        lexical
            .split_once(':')
            .and_then(|(prefix, _)| namespaces.lookup(prefix))
            .map_or(0, str::len),
    );
    context.reserve_string_allocation(retained_bytes)?;
    resolve_lexical_name(&lexical, namespaces)
}
struct CurrentNode {
    path: NodePath,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NodePath {
    Ordinary(Vec<usize>),
    Attribute {
        parent: Vec<usize>,
        namespace: Option<String>,
        local: String,
    },
    Namespace {
        parent: Vec<usize>,
        prefix: String,
        uri: String,
    },
}

impl NodePath {
    fn ordinary(&self) -> &[usize] {
        match self {
            Self::Ordinary(path)
            | Self::Attribute { parent: path, .. }
            | Self::Namespace { parent: path, .. } => path,
        }
    }

    fn owned_bytes(&self) -> usize {
        let payload = self
            .ordinary()
            .len()
            .saturating_mul(std::mem::size_of::<usize>());
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::Ordinary(_) => payload,
            Self::Attribute {
                namespace, local, ..
            } => payload
                .saturating_add(namespace.as_deref().map_or(0, str::len))
                .saturating_add(local.len()),
            Self::Namespace { prefix, uri, .. } => payload
                .saturating_add(prefix.len())
                .saturating_add(uri.len()),
        })
    }
}

// Compiled key slots already identify expanded names. Grouping by slot/document lets
// lookups borrow scalar values instead of cloning a QName/string tuple per candidate.
type KeyIndex = HashMap<(usize, usize), HashMap<String, Vec<NodePath>>>;

struct KeyFunction<'a> {
    paths: ProjectedPaths<'a>,
    index: &'a RefCell<KeyIndex>,
    namespaces: &'a NamespaceBindings,
    declarations: &'a [KeyDeclaration],
    name_indices: &'a [usize],
    ready: &'a RefCell<HashSet<(usize, usize)>>,
    pending: &'a RefCell<Option<(usize, usize)>>,
}
impl function::Function for KeyFunction<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if args.len() != 2 {
            return Err(function::Error::Other {
                what: "key() requires exactly two arguments".into(),
            });
        }
        let name = qname_argument(context, &args[0], self.namespaces)?;
        let document_index = self
            .paths
            .document_index(&context.node, context)?
            .ok_or_else(|| function::Error::Other {
                what: "key() context has no logical document".into(),
            })?;
        let key_slot = self
            .name_indices
            .iter()
            .position(|index| self.declarations[*index].name == name);
        if let Some(key_slot) = key_slot
            && !self.ready.borrow().contains(&(key_slot, document_index))
        {
            let mut pending = self.pending.borrow_mut();
            if pending.is_none() {
                *pending = Some((key_slot, document_index));
            }
            return Ok(SxdValue::Nodeset(nodeset::Nodeset::new()));
        }
        let mut result = nodeset::Nodeset::new();
        let index = self.index.borrow();
        let values = key_slot.and_then(|slot| index.get(&(slot, document_index)));
        let mut lookup = |value: &str| -> std::result::Result<(), function::Error> {
            context.charge_work(value.len())?;
            if let Some(paths) = values.and_then(|values| values.get(value)) {
                for path in paths {
                    if let Some(node) = resolve_node_path(context, path)? {
                        result.add_metered(context, node)?;
                    }
                }
            }
            Ok(())
        };
        match &args[1] {
            SxdValue::Nodeset(nodes) => {
                for node in nodes {
                    lookup(&node.string_value_with_context(context)?)?;
                }
            }
            value => {
                lookup(&function::string_argument_view(value, context)?)?;
            }
        }
        Ok(SxdValue::Nodeset(result))
    }
}

struct FormatNumberFunction<'a> {
    formats: &'a [DecimalFormat],
    namespaces: &'a NamespaceBindings,
}
impl function::Function for FormatNumberFunction<'_> {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !(2..=3).contains(&args.len()) {
            return Err(function::Error::Other {
                what: "format-number() requires two or three arguments".into(),
            });
        }
        let has_name = args.len() == 3;
        let mut args = function::Args::new(args);
        let name = if has_name {
            let lexical = args.pop_string(context)?;
            Some(resolve_lexical_name(&lexical, self.namespaces)?)
        } else {
            None
        };
        let default_format;
        let format =
            if let Some(format) = self.formats.iter().rev().find(|format| format.name == name) {
                format
            } else if name.is_none() {
                default_format = default_decimal_format();
                &default_format
            } else {
                return Err(function::Error::Other {
                    what: "unknown decimal-format".into(),
                });
            };
        let pattern = args.pop_string(context)?;
        // Bound all linear picture passes and digit rendering before either scans or allocation.
        // Work is a product limit, not an additional XSLT picture-syntax restriction.
        context.charge_work(pattern.len().saturating_mul(32).saturating_add(2_048))?;
        context.reserve_string_allocation(decimal_render_workspace_bytes(&pattern))?;
        Ok(SxdValue::String(render_decimal(
            args.pop_number(context)?,
            &pattern,
            format,
            context,
        )?))
    }
}

fn decimal_render_workspace_bytes(pattern: &str) -> usize {
    let characters = pattern.chars().count();
    let token_storage = characters.saturating_mul(
        std::mem::size_of::<DecimalPatternToken>()
            .saturating_add(std::mem::size_of::<Vec<DecimalPatternToken>>()),
    );
    // Rendering can retain formatted, localized, grouped, and final strings concurrently.
    token_storage
        .saturating_add(pattern.len().saturating_mul(8))
        .saturating_add(2_048)
}

fn resolve_lexical_name(
    lexical: &str,
    namespaces: &NamespaceBindings,
) -> std::result::Result<ExpandedName, function::Error> {
    if let Some((prefix, local)) = lexical.split_once(':') {
        if !is_ncname(prefix) || !is_ncname(local) || local.contains(':') {
            return Err(function::Error::Other {
                what: format!("invalid QName {lexical}"),
            });
        }
        let namespace = namespaces
            .lookup(prefix)
            .map(str::to_owned)
            .ok_or_else(|| function::Error::Other {
                what: format!("unbound QName prefix {prefix}"),
            })?;
        Ok(ExpandedName::new(Some(namespace), local))
    } else if is_ncname(lexical) {
        Ok(ExpandedName::new(None::<String>, lexical))
    } else {
        Err(function::Error::Other {
            what: format!("invalid QName {lexical}"),
        })
    }
}

fn follow_path<'d>(mut node: nodeset::Node<'d>, path: &[usize]) -> Option<nodeset::Node<'d>> {
    for index in path {
        node = node.child_at(*index)?;
    }
    Some(node)
}

#[expect(
    clippy::expect_used,
    reason = "a recorded attribute index was taken from the element's attributes"
)]
fn resolve_node_path<'d>(
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
    path: &NodePath,
) -> std::result::Result<Option<nodeset::Node<'d>>, function::Error> {
    // Cached identity is not cached execution: each replay resolves its path
    // under the current evaluation's remaining work and allocation allowance.
    context.charge_work(path.ordinary().len().max(1))?;
    let Some(node) = follow_path(context.node.document().root().into(), path.ordinary()) else {
        return Ok(None);
    };
    match path {
        NodePath::Ordinary(_) => Ok(Some(node)),
        NodePath::Attribute {
            namespace, local, ..
        } => {
            let Some(element) = node.element() else {
                return Ok(None);
            };
            for index in 0..element.attributes_len() {
                context.charge_work(1)?;
                let attribute = element
                    .attribute_at(index)
                    .expect("attribute index is in range");
                let name = attribute.name();
                let name = name.get();
                context.charge_work(
                    local
                        .len()
                        .saturating_add(namespace.as_deref().map_or(0, str::len)),
                )?;
                if name.local_part() == local && name.namespace_uri() == namespace.as_deref() {
                    return Ok(Some(nodeset::Node::Attribute(attribute)));
                }
            }
            Ok(None)
        }
        NodePath::Namespace { prefix, uri, .. } => {
            let Some(element) = node.element() else {
                return Ok(None);
            };
            // A single-prefix lookup avoids allocating the complete inherited
            // namespace axis. Charge its ancestor/hash probes before lookup.
            context.charge_work(
                path.ordinary()
                    .len()
                    .saturating_add(1)
                    .saturating_mul(prefix.len().max(1))
                    .saturating_add(uri.len()),
            )?;
            let matches = if prefix == "xml" {
                uri == "http://www.w3.org/XML/1998/namespace"
            } else if prefix.is_empty() {
                element.recursive_default_namespace_uri().as_deref() == Some(uri.as_str())
            } else {
                element.namespace_uri_for_prefix(prefix).as_deref() == Some(uri.as_str())
            };
            if !matches {
                return Ok(None);
            }
            context.reserve_temporary_allocation(prefix.len().saturating_add(uri.len()))?;
            Ok(Some(nodeset::Node::Namespace(nodeset::Namespace {
                parent: element,
                prefix: sxd_document_no_unsafe::to_ns_str!(prefix.as_str()),
                uri: sxd_document_no_unsafe::to_ns_str!(uri.as_str()),
            })))
        }
    }
}

fn resolve_namespace_node<'d>(
    node: &nodeset::Node<'d>,
    prefix: &str,
    uri: &str,
) -> Option<nodeset::Node<'d>> {
    let element = node.element()?;
    // Resolving a known identity needs one binding, not a materialized namespace axis.
    let matches = if prefix == "xml" {
        uri == "http://www.w3.org/XML/1998/namespace"
    } else {
        (prefix.is_empty() && element.recursive_default_namespace_uri().as_deref() == Some(uri))
            || element.namespace_uri_for_prefix(prefix).as_deref() == Some(uri)
    };
    if !matches {
        return None;
    }
    Some(nodeset::Node::Namespace(nodeset::Namespace {
        parent: element,
        prefix: sxd_document_no_unsafe::to_ns_str!(prefix),
        uri: sxd_document_no_unsafe::to_ns_str!(uri),
    }))
}

fn default_decimal_format() -> DecimalFormat {
    DecimalFormat {
        name: None,
        decimal_separator: '.',
        grouping_separator: ',',
        infinity: "Infinity".into(),
        minus_sign: '-',
        nan: "NaN".into(),
        percent: '%',
        per_mille: '‰',
        zero_digit: '0',
        digit: '#',
        pattern_separator: ';',
    }
}

fn render_decimal(
    value: f64,
    pattern: &str,
    format: &DecimalFormat,
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
) -> std::result::Result<String, function::Error> {
    if value.is_nan() {
        // Symbols belong to the decimal format, not the picture-based workspace bound.
        context.charge_work(format.nan.len())?;
        context.reserve_string_allocation(format.nan.len())?;
        return Ok(format.nan.clone());
    }
    let alternatives = tokenize_decimal_pattern(pattern, format)?;
    let negative = value.is_sign_negative();
    // java.text.DecimalFormat defines the negative subpattern as an affix override only;
    // digit counts, grouping, and all other numeric shape come from the positive subpattern.
    // https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/text/DecimalFormat.html
    let negative_subpattern = negative && alternatives.len() > 1;
    let affix_pattern = if negative_subpattern {
        &alternatives[1]
    } else {
        &alternatives[0]
    };
    let number_pattern = &alternatives[0];
    let multiplier = if number_pattern
        .iter()
        .any(|token| token.syntax && token.value == format.percent)
    {
        100.0
    } else if number_pattern
        .iter()
        .any(|token| token.syntax && token.value == format.per_mille)
    {
        1000.0
    } else {
        1.0
    };
    let (number_first, number_last) = decimal_pattern_bounds(number_pattern, format)?;
    let (affix_first, affix_last) = decimal_pattern_bounds(affix_pattern, format)?;
    let scaled = value.abs() * multiplier;
    if scaled.is_infinite() {
        return render_infinite_decimal(
            negative,
            negative_subpattern,
            pattern,
            format,
            affix_pattern,
            (affix_first, affix_last),
            context,
        );
    }
    let number = &number_pattern[number_first..number_last];
    let decimal = number
        .iter()
        .position(|token| token.syntax && token.value == format.decimal_separator);
    let (integer_pattern, fraction_pattern) = decimal.map_or((number, &[][..]), |index| {
        (&number[..index], &number[index + 1..])
    });
    let (minimum_integer, minimum_fraction, maximum_fraction) =
        decimal_precision(integer_pattern, fraction_pattern, number, format);
    let rounded = round_decimal(scaled, maximum_fraction);
    let mut rendered = format!("{rounded:.maximum_fraction$}");
    if maximum_fraction > minimum_fraction
        && let Some(decimal) = rendered.find('.')
    {
        let minimum_len = decimal + 1 + minimum_fraction;
        while rendered.len() > minimum_len && rendered.ends_with('0') {
            rendered.pop();
        }
        if rendered.ends_with('.') {
            rendered.pop();
        }
    }
    let (integer, fraction) = rendered.split_once('.').unwrap_or((&rendered, ""));
    let mut integer = format!("{integer:0>minimum_integer$}");
    if minimum_integer == 0 && minimum_fraction > 0 && integer == "0" {
        integer.clear();
    }
    if format.zero_digit != '0' {
        integer = localize_generated_decimal_digits(&integer, format.zero_digit);
    }
    let localized_fraction = (format.zero_digit != '0')
        .then(|| localize_generated_decimal_digits(fraction, format.zero_digit));
    let fraction = localized_fraction.as_deref().unwrap_or(fraction);
    integer = group_decimal_integer(integer, integer_pattern, format);
    let mut output = String::new();
    if negative && !negative_subpattern {
        output.push(format.minus_sign);
    }
    output.extend(affix_pattern[..affix_first].iter().map(|token| token.value));
    output.push_str(&integer);
    if !fraction.is_empty()
        || number
            .last()
            .is_some_and(|token| token.syntax && token.value == format.decimal_separator)
    {
        output.push(format.decimal_separator);
        if !fraction.is_empty() {
            output.push_str(fraction);
        }
    }
    output.extend(affix_pattern[affix_last..].iter().map(|token| token.value));
    Ok(output)
}
fn render_infinite_decimal(
    negative: bool,
    negative_subpattern: bool,
    pattern: &str,
    format: &DecimalFormat,
    affix_pattern: &[DecimalPatternToken],
    affix_bounds: (usize, usize),
    context: &sxd_xpath_no_unsafe::context::Evaluation<'_, '_>,
) -> std::result::Result<String, function::Error> {
    let (affix_first, affix_last) = affix_bounds;
    context.charge_work(format.infinity.len())?;
    context.reserve_string_allocation(format.infinity.len())?;
    let mut output = String::with_capacity(
        format
            .infinity
            .len()
            .checked_add(pattern.len())
            .and_then(|length| length.checked_add(format.minus_sign.len_utf8()))
            .ok_or_else(|| function::Error::Other {
                what: "decimal output size overflow".into(),
            })?,
    );
    if negative && !negative_subpattern {
        output.push(format.minus_sign);
    }
    output.extend(affix_pattern[..affix_first].iter().map(|token| token.value));
    output.push_str(&format.infinity);
    output.extend(affix_pattern[affix_last..].iter().map(|token| token.value));
    Ok(output)
}

fn decimal_precision(
    integer_pattern: &[DecimalPatternToken],
    fraction_pattern: &[DecimalPatternToken],
    number: &[DecimalPatternToken],
    format: &DecimalFormat,
) -> (usize, usize, usize) {
    let minimum_integer = integer_pattern
        .iter()
        .filter(|token| token.syntax && token.value == format.zero_digit)
        .count();
    let minimum_fraction = fraction_pattern
        .iter()
        .filter(|token| token.syntax && token.value == format.zero_digit)
        .count();
    let mut maximum_fraction = fraction_pattern
        .iter()
        .filter(|token| {
            token.syntax && matches!(token.value, value if value == format.zero_digit || value == format.digit)
        })
        .count();
    let mut minimum_fraction = minimum_fraction;
    if integer_pattern.is_empty()
        && number
            .first()
            .is_some_and(|token| token.syntax && token.value == format.decimal_separator)
        && maximum_fraction > 0
    {
        minimum_fraction = minimum_fraction.max(1);
        maximum_fraction = maximum_fraction.max(1);
    }
    (minimum_integer, minimum_fraction, maximum_fraction)
}

fn round_decimal(scaled: f64, maximum_fraction: usize) -> f64 {
    let factor = 10_f64.powi(i32::try_from(maximum_fraction).unwrap_or(i32::MAX));
    let shifted = scaled * factor;
    if factor.is_finite() && shifted.is_finite() {
        // XSLT 1.0 section 12.3 adopts the JDK 1.1 picture syntax but does not mandate a
        // rounding mode. Match libxslt 1.1.45's `floor(scale * fraction + 0.5)` behavior so
        // midpoint formatting remains interoperable with the pinned oracle.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#format-number
        (shifted + 0.5).floor() / factor
    } else {
        // XSLT 1.0 section 12.3 delegates picture precision to DecimalFormat. Once the decimal
        // scale exceeds finite f64 powers, fixed-precision rendering performs the remaining
        // rounding without turning a finite input into NaN through `infinity / infinity`.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#format-number
        scaled
    }
}

fn group_decimal_integer(
    mut integer: String,
    integer_pattern: &[DecimalPatternToken],
    format: &DecimalFormat,
) -> String {
    if let Some(group) = integer_pattern
        .iter()
        .rposition(|token| token.syntax && token.value == format.grouping_separator)
    {
        let size = integer_pattern[group + 1..]
            .iter()
            .filter(|token| {
                token.syntax
                    && matches!(token.value, value if value == format.zero_digit || value == format.digit)
            })
            .count();
        if let Some(size) = std::num::NonZeroUsize::new(size) {
            let digits = integer.chars().count();
            let separators = digits.saturating_sub(1) / size;
            let mut grouped = String::with_capacity(
                integer.len() + separators * format.grouping_separator.len_utf8(),
            );
            for (index, digit) in integer.chars().enumerate() {
                if index != 0 && (digits - index).is_multiple_of(size.get()) {
                    grouped.push(format.grouping_separator);
                }
                grouped.push(digit);
            }
            integer = grouped;
        }
    }
    integer
}

fn localize_generated_decimal_digits(value: &str, zero_digit: char) -> String {
    value
        .chars()
        .map(|character| {
            character
                .to_digit(10)
                .filter(|_| character.is_ascii_digit())
                .and_then(|digit| char::from_u32(u32::from(zero_digit) + digit))
                .unwrap_or(character)
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecimalPatternToken {
    value: char,
    syntax: bool,
}

#[expect(
    clippy::expect_used,
    reason = "a decimal pattern always has at least one subpattern"
)]
fn tokenize_decimal_pattern(
    pattern: &str,
    format: &DecimalFormat,
) -> std::result::Result<Vec<Vec<DecimalPatternToken>>, function::Error> {
    let mut alternatives = vec![Vec::new()];
    let mut quoted = false;
    let mut characters = pattern.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\'' {
            if characters.peek() == Some(&'\'') {
                characters.next();
                alternatives
                    .last_mut()
                    .expect("decimal pattern has one subpattern")
                    .push(DecimalPatternToken {
                        value: '\'',
                        syntax: false,
                    });
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if !quoted && character == format.pattern_separator {
            alternatives.push(Vec::new());
            continue;
        }
        alternatives
            .last_mut()
            .expect("decimal pattern has one subpattern")
            .push(DecimalPatternToken {
                value: character,
                syntax: !quoted,
            });
    }
    if quoted {
        return Err(function::Error::Other {
            what: "format-number pattern has an unterminated quoted literal".into(),
        });
    }
    if alternatives.len() > 2 {
        return Err(invalid_decimal_pattern("more than two subpatterns"));
    }
    for alternative in &alternatives {
        validate_decimal_subpattern(alternative, format)?;
    }
    Ok(alternatives)
}

fn validate_decimal_subpattern(
    pattern: &[DecimalPatternToken],
    format: &DecimalFormat,
) -> std::result::Result<(), function::Error> {
    let mut first = None;
    let mut last = None;
    let mut scaling_symbols = 0usize;
    for (index, token) in pattern.iter().enumerate().filter(|(_, token)| token.syntax) {
        if is_decimal_number_marker(token.value, format) {
            first.get_or_insert(index);
            last = Some(index);
        }
        if token.value == format.percent || token.value == format.per_mille {
            scaling_symbols = scaling_symbols.saturating_add(1);
        }
    }
    if scaling_symbols > 1 {
        return Err(invalid_decimal_pattern(
            "subpattern has more than one percent or per-mille symbol",
        ));
    }
    let (first, last) = first
        .zip(last)
        .ok_or_else(|| invalid_decimal_pattern("subpattern has no digit"))?;
    let number = &pattern[first..=last];
    let mut has_digit = false;
    let mut saw_decimal = false;
    let mut saw_required_integer = false;
    let mut saw_optional_fraction = false;
    for token in number {
        if !token.syntax {
            return Err(invalid_decimal_pattern(
                "numeric portion contains a quoted literal",
            ));
        }
        if token.value == format.zero_digit {
            has_digit = true;
            if saw_decimal {
                if saw_optional_fraction {
                    return Err(invalid_decimal_pattern(
                        "required fractional digit follows an optional digit",
                    ));
                }
            } else {
                saw_required_integer = true;
            }
        } else if token.value == format.digit {
            has_digit = true;
            if saw_decimal {
                saw_optional_fraction = true;
            } else if saw_required_integer {
                return Err(invalid_decimal_pattern(
                    "optional integer digit follows a required digit",
                ));
            }
        } else if token.value == format.decimal_separator {
            if saw_decimal {
                return Err(invalid_decimal_pattern(
                    "subpattern has more than one decimal separator",
                ));
            }
            saw_decimal = true;
        } else if token.value == format.grouping_separator {
            if saw_decimal {
                return Err(invalid_decimal_pattern(
                    "grouping separator appears in the fractional portion",
                ));
            }
        } else {
            return Err(invalid_decimal_pattern(
                "numeric portion contains an affix symbol",
            ));
        }
    }
    if !(has_digit || number.len() == 1 && saw_decimal) {
        return Err(invalid_decimal_pattern("subpattern has no digit"));
    }
    Ok(())
}

fn is_decimal_digit_symbol(value: char, format: &DecimalFormat) -> bool {
    value == format.zero_digit || value == format.digit
}

fn is_decimal_number_marker(value: char, format: &DecimalFormat) -> bool {
    is_decimal_digit_symbol(value, format) || value == format.decimal_separator
}

fn invalid_decimal_pattern(reason: &str) -> function::Error {
    function::Error::Other {
        what: format!("invalid format-number pattern: {reason}"),
    }
}

fn decimal_pattern_bounds(
    pattern: &[DecimalPatternToken],
    format: &DecimalFormat,
) -> std::result::Result<(usize, usize), function::Error> {
    let first = pattern.iter().position(|token| {
        token.syntax
            && matches!(token.value, value if value == format.digit || value == format.zero_digit || value == format.decimal_separator)
    });
    let last = pattern.iter().rposition(|token| {
        token.syntax
            && matches!(token.value, value if value == format.digit || value == format.zero_digit || value == format.decimal_separator)
    });
    first
        .zip(last)
        .map(|(first, last)| (first, last + 1))
        .ok_or_else(|| invalid_decimal_pattern("subpattern has no digit"))
}
impl function::Function for CurrentNode {
    fn evaluate<'d>(
        &self,
        context: &sxd_xpath_no_unsafe::context::Evaluation<'_, 'd>,
        args: Vec<SxdValue<'d>>,
    ) -> std::result::Result<SxdValue<'d>, function::Error> {
        if !args.is_empty() {
            return Err(function::Error::TooManyArguments {
                expected: 0,
                actual: args.len(),
            });
        }
        let node =
            resolve_node_path(context, &self.path)?.ok_or_else(|| function::Error::Other {
                what: "current() context identity is stale".into(),
            })?;
        let mut set = nodeset::Nodeset::new();
        set.add_metered(context, node)?;
        Ok(SxdValue::Nodeset(set))
    }
}

#[cfg(all(test, not(feature = "embedded")))]
mod tests;

#[cfg(all(test, not(feature = "embedded")))]
mod namespace_projection_tests;
