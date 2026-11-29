//! The caller's registered transform klasses, run by the core as caller
//! transforms of one operation.
//!
//! The core reads each `Reference` chain from the document and runs it; a
//! `Transform` whose algorithm it does not implement is resolved here, by its
//! element, to the klass the reference context read for it. Each run drives a
//! fresh object of that klass through the donor push protocol, from data this
//! adapter supplies into a memory-buffer sink it owns, so the klass sees the
//! protocol it was written for while the core keeps the plan, the policy and
//! the budgets.

use std::cell::RefCell;
use std::ffi::c_int;

use xml_sec::document::external::ExternalNode;
use xml_sec::xmldsig::caller::{
    CallerAllowance, CallerData, CallerDataKind, CallerElement, CallerInput, CallerNodeSet,
    CallerTransform, CallerTransformError, CallerTransformShape, CallerTransforms,
};
use xml_sec_libxml2::ffi::tree::xsNodeGetDoc;

use super::super::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize};
use super::super::nodeset::{
    NORMAL, XmlSecNodeSet, xmlSecNodeSetContains, xmlSecNodeSetCreate, xmlSecNodeSetDestroy,
};
use super::super::tree::{XmlNode, nodes};
use super::builtin;
use super::ctx::{XmlSecTransformCtx, xmlSecTransformNodeRead};
use super::{
    DATA_BIN, DATA_XML, MODE_POP, MODE_PUSH, USAGE_DSIG_TRANSFORM, XmlSecTransform, valid,
    xmlSecTransformCreate, xmlSecTransformDestroy, xmlSecTransformGetDataType,
    xmlSecTransformPushBin, xmlSecTransformPushXml,
};

/// The caller transforms of one operation: every `Transform` of its
/// reference contexts that a registered klass of the caller read.
pub(crate) struct KlassTransforms {
    steps: Vec<KlassStep>,
}

/// One `Transform` element and the klass read for it.
struct KlassStep {
    /// The element, as the core's documents of its tree name it.
    element: ExternalNode,
    algorithm: String,
    shape: CallerTransformShape,
    /// The element in the caller's tree, which a fresh object reads.
    node: *mut XmlNode,
    /// The chain context of the reference the element belongs to, which the
    /// klass reads and runs within, as it would in libxmlsec1.
    ctx: *mut XmlSecTransformCtx,
    operation: c_int,
    /// Objects read before the operation lent the tree away, used in turn
    /// while the tree cannot be read; `None` while it can, each run then
    /// reading a fresh object from the element.
    prepared: Option<RefCell<Vec<*mut XmlSecTransform>>>,
    /// The last run's input and output: the core may run a chain again over
    /// the same input (signing proves a digest final before it fills the
    /// template), which libxmlsec1 runs once.
    last: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
}

/// Objects read ahead for each step while the tree is lent: a signing runs a
/// reference's chain once to find what it depends on and at most once more
/// over the filled template.
const PREPARED_RUNS: usize = 2;

impl KlassTransforms {
    /// The caller klasses of the chains of `contexts`, each object a run
    /// reads fresh from its element; empty when no chain holds one.
    ///
    /// # Safety
    /// Each context is a live chain context whose transforms are live, with
    /// their `here` nodes in the operation's tree.
    pub(crate) unsafe fn reading(contexts: impl Iterator<Item = *mut XmlSecTransformCtx>) -> Self {
        // SAFETY: by the caller's contract.
        unsafe { Self::collect(contexts, false) }
    }

    /// As [`Self::reading`], with the objects of every run read now, for an
    /// operation that lends the tree away while it runs.
    ///
    /// # Safety
    /// As for [`Self::reading`]; the tree is readable now.
    pub(crate) unsafe fn prepared(contexts: impl Iterator<Item = *mut XmlSecTransformCtx>) -> Self {
        // SAFETY: by the caller's contract.
        unsafe { Self::collect(contexts, true) }
    }

    /// Whether no chain holds a caller klass.
    pub(crate) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// # Safety
    /// As for [`Self::reading`].
    unsafe fn collect(
        contexts: impl Iterator<Item = *mut XmlSecTransformCtx>,
        prepare: bool,
    ) -> Self {
        let own = builtin::defaults();
        let mut steps = Vec::new();
        for ctx in contexts {
            // SAFETY: a live chain context.
            let mut current = unsafe { (*ctx).first };
            // SAFETY: the chain's transforms are live.
            while let Some((object, klass)) = unsafe { valid(current) } {
                current = object.next;
                let id = std::ptr::from_ref(klass);
                if own.contains(&id)
                    || klass.usage & USAGE_DSIG_TRANSFORM == 0
                    || object.here_node.is_null()
                {
                    continue;
                }
                let node = object.here_node;
                // SAFETY: a klass's href is null or NUL-terminated.
                let Some(algorithm) = (unsafe { super::super::tree::c_text(klass.href) }) else {
                    continue;
                };
                let Some(element) =
                    nodes::tree_node(node).map(|(_, node)| ExternalNode::from(node))
                else {
                    continue;
                };
                // SAFETY: a valid transform and its chain context.
                let Some(shape) = (unsafe { shape_of(current_of(object), ctx) }) else {
                    continue;
                };
                let prepared = prepare.then(|| {
                    RefCell::new(
                        (0..PREPARED_RUNS)
                            // SAFETY: a live element of a readable tree.
                            .map(|_| unsafe { read_object(node, ctx, object.operation) })
                            .take_while(|object| !object.is_null())
                            .collect(),
                    )
                });
                steps.push(KlassStep {
                    element,
                    algorithm: algorithm.to_owned(),
                    shape,
                    node,
                    ctx,
                    operation: object.operation,
                    prepared,
                    last: RefCell::new(None),
                });
            }
        }
        Self { steps }
    }
}

impl Drop for KlassTransforms {
    fn drop(&mut self) {
        for step in &self.steps {
            if let Some(prepared) = &step.prepared {
                for object in prepared.borrow_mut().drain(..) {
                    // SAFETY: an object this adapter created and no chain holds.
                    unsafe { xmlSecTransformDestroy(object) };
                }
            }
        }
    }
}

/// The transform `object` is, as a pointer.
fn current_of(object: &mut XmlSecTransform) -> *mut XmlSecTransform {
    std::ptr::from_mut(object)
}

/// What the klass of `transform` takes and gives, as libxmlsec1's push
/// protocol decides it: octets wherever the klass takes them, the node set
/// otherwise. A klass taking both receives octets, as libxmlsec1 pushes them
/// to it after a step that gives octets.
///
/// # Safety
/// `transform` is a valid transform; `ctx` its chain context.
unsafe fn shape_of(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> Option<CallerTransformShape> {
    let kind = |types: u8| {
        if types & DATA_BIN != 0 {
            Some(CallerDataKind::Octets)
        } else if types & DATA_XML != 0 {
            Some(CallerDataKind::NodeSet)
        } else {
            None
        }
    };
    // SAFETY: by the caller's contract.
    unsafe {
        Some(CallerTransformShape {
            input: kind(xmlSecTransformGetDataType(transform, MODE_PUSH, ctx))?,
            output: kind(xmlSecTransformGetDataType(transform, MODE_POP, ctx))?,
        })
    }
}

/// A fresh object of the klass `node` names, which read its parameters from
/// `node` within `ctx` for `operation`; null after the read's report.
///
/// # Safety
/// `node` is a live element of a readable tree; `ctx` a live chain context.
unsafe fn read_object(
    node: *mut XmlNode,
    ctx: *mut XmlSecTransformCtx,
    operation: c_int,
) -> *mut XmlSecTransform {
    // SAFETY: by the caller's contract.
    unsafe {
        let object = xmlSecTransformNodeRead(node, USAGE_DSIG_TRANSFORM, ctx);
        if let Some(object) = object.as_mut() {
            object.operation = operation;
        }
        object
    }
}

impl CallerTransforms for KlassTransforms {
    fn algorithms(&self) -> Vec<(String, CallerTransformShape)> {
        let mut algorithms: Vec<(String, CallerTransformShape)> = Vec::new();
        for step in &self.steps {
            if !algorithms
                .iter()
                .any(|(algorithm, _)| *algorithm == step.algorithm)
            {
                algorithms.push((step.algorithm.clone(), step.shape));
            }
        }
        algorithms
    }

    fn resolve(
        &self,
        algorithm: &str,
        transform: &CallerElement<'_>,
    ) -> Option<&dyn CallerTransform> {
        let element = transform.external()?;
        self.steps
            .iter()
            .find(|step| step.element == element && step.algorithm == algorithm)
            .map(|step| step as &dyn CallerTransform)
    }
}

impl KlassStep {
    fn failure(&self, reason: impl Into<String>) -> CallerTransformError {
        CallerTransformError {
            algorithm: self.algorithm.clone(),
            reason: reason.into(),
        }
    }

    /// The object of the next run: read now from the element, or the next
    /// one read before the tree was lent.
    fn object(&self) -> Result<*mut XmlSecTransform, CallerTransformError> {
        let object = match &self.prepared {
            Some(prepared) => prepared.borrow_mut().pop().ok_or_else(|| {
                self.failure("the transform ran more often than the operation prepared it for")
            })?,
            // SAFETY: the tree is readable while nothing was prepared.
            None => unsafe { read_object(self.node, self.ctx, self.operation) },
        };
        if object.is_null() {
            return Err(self.failure("the klass did not read its Transform element"));
        }
        Ok(object)
    }

    /// The octets `object` gives for `input`, pushed through it into a
    /// memory-buffer sink; the object is destroyed.
    ///
    /// # Safety
    /// `object` is a valid object this adapter owns, in no chain.
    unsafe fn push_octets(
        &self,
        object: *mut XmlSecTransform,
        input: &[u8],
    ) -> Result<Vec<u8>, CallerTransformError> {
        // SAFETY: the adapter's own objects; the sink is linked after the
        // object and both are destroyed on every path.
        unsafe {
            let sink = xmlSecTransformCreate(builtin::mem_buf());
            if sink.is_null() {
                xmlSecTransformDestroy(object);
                return Err(self.failure("the memory-buffer sink was not created"));
            }
            (*object).next = sink;
            (*sink).prev = object;
            let pushed = xmlSecTransformPushBin(object, input.as_ptr(), input.len(), 1, self.ctx);
            let output = if pushed < 0 {
                Err(self.failure("the klass failed to process its input"))
            } else {
                Ok(sink_octets(sink))
            };
            xmlSecTransformDestroy(sink);
            xmlSecTransformDestroy(object);
            output
        }
    }
}

impl KlassStep {
    /// What `object` gives for the node set `selected`, pushed into it as
    /// libxmlsec1 pushes a node set: octets through a memory-buffer sink, or
    /// the node set it leaves, read through its membership test.
    ///
    /// # Safety
    /// `object` is a valid object this adapter owns, in no chain; the tree
    /// is readable.
    unsafe fn push_nodes(
        &self,
        object: *mut XmlSecTransform,
        selected: &[xml_sec::xmldsig::select::SelectedNode<'_>],
    ) -> Result<CallerData<'static>, CallerTransformError> {
        let unreadable = || self.failure("the node set is not in a readable tree");
        let Some((slot, _)) = nodes::tree_node(self.node) else {
            // SAFETY: an object this adapter owns.
            unsafe { xmlSecTransformDestroy(object) };
            return Err(unreadable());
        };
        // SAFETY: a live element; the set takes the XPath node set.
        let input = unsafe {
            super::xpath::node_set(slot, selected).map_or(std::ptr::null_mut(), |set| {
                xmlSecNodeSetCreate(xsNodeGetDoc(self.node), set, NORMAL)
            })
        };
        if input.is_null() {
            // SAFETY: an object this adapter owns.
            unsafe { xmlSecTransformDestroy(object) };
            return Err(unreadable());
        }
        let set = KlassNodeSet {
            object,
            input,
            slot,
        };
        if self.shape.output == CallerDataKind::Octets {
            // SAFETY: the adapter's own objects; the sink is destroyed here
            // and the object with `set`.
            unsafe {
                let sink = xmlSecTransformCreate(builtin::mem_buf());
                if sink.is_null() {
                    return Err(self.failure("the memory-buffer sink was not created"));
                }
                (*object).next = sink;
                (*sink).prev = object;
                let pushed = xmlSecTransformPushXml(object, input, self.ctx);
                let output = (pushed >= 0).then(|| sink_octets(sink));
                xmlSecTransformDestroy(sink);
                return output
                    .map(CallerData::Octets)
                    .ok_or_else(|| self.failure("the klass failed to process its input"));
            }
        }
        // SAFETY: the adapter's own object, without a next transform: the
        // output nodes stay in it, owned by `set`.
        if unsafe { xmlSecTransformPushXml(object, input, self.ctx) } < 0 {
            return Err(self.failure("the klass failed to process its input"));
        }
        Ok(CallerData::NodeSet(Box::new(set)))
    }
}

/// The octets a memory-buffer sink kept.
///
/// # Safety
/// `sink` is a memory-buffer transform.
unsafe fn sink_octets(sink: *mut XmlSecTransform) -> Vec<u8> {
    // SAFETY: by the caller's contract.
    unsafe {
        let buffer = builtin::xmlSecTransformMemBufGetBuffer(sink);
        let data = xmlSecBufferGetData(buffer);
        let size = xmlSecBufferGetSize(buffer);
        if data.is_null() || size == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(data, size).to_vec()
        }
    }
}

/// A klass object's output node set, read through libxmlsec1's membership
/// test; it owns the object and the input set the object was pushed.
struct KlassNodeSet {
    object: *mut XmlSecTransform,
    input: *mut XmlSecNodeSet,
    slot: usize,
}

impl Drop for KlassNodeSet {
    fn drop(&mut self) {
        // SAFETY: the adapter's own object and set; the object releases its
        // output nodes, never its input nodes.
        unsafe {
            xmlSecTransformDestroy(self.object);
            xmlSecNodeSetDestroy(self.input);
        }
    }
}

impl KlassNodeSet {
    /// libxmlsec1's visibility test of `node` under `parent`; a failing
    /// check (-1) counts as visible, as the C truth test does.
    fn contains(&self, node: *mut XmlNode, parent: *mut XmlNode) -> bool {
        // SAFETY: the object is live, and so its output nodes.
        let output = unsafe { (*self.object).out_nodes };
        // SAFETY: a live node set or null, which holds every node.
        output.is_null() || unsafe { xmlSecNodeSetContains(output, node, parent) } != 0
    }

    fn element(&self, owner: ExternalNode) -> Option<*mut XmlNode> {
        let element = super::xpath::node_of(self.slot, owner);
        (!element.is_null()).then_some(element)
    }
}

impl CallerNodeSet for KlassNodeSet {
    fn contains_node(&self, node: ExternalNode) -> bool {
        self.element(node)
            .is_some_and(|node| self.contains(node, nodes::parent(node)))
    }

    fn contains_attribute(
        &self,
        owner: ExternalNode,
        namespace: Option<&str>,
        local_name: &str,
    ) -> bool {
        self.element(owner).is_some_and(|element| {
            let attribute = nodes::attribute(element, local_name, namespace);
            !attribute.is_null() && self.contains(attribute.cast(), element)
        })
    }

    fn contains_namespace(&self, owner: ExternalNode, prefix: Option<&str>, _uri: &str) -> bool {
        self.element(owner).is_some_and(|element| {
            // The binding in scope at the element is the namespace node the
            // set is asked about; an undeclared default namespace has none,
            // and goes with its element.
            let prefix = prefix.filter(|prefix| !prefix.is_empty());
            let namespace = nodes::namespace_node(element, prefix);
            if namespace.is_null() {
                self.contains(element, nodes::parent(element))
            } else {
                self.contains(namespace, element)
            }
        })
    }
}

impl CallerTransform for KlassStep {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        let bytes = match input {
            CallerInput::Octets(bytes) => bytes,
            CallerInput::NodeSet(selected) => {
                if self.prepared.is_some() {
                    // The core holds the tree while it signs, and a node
                    // set is read and tested in the tree.
                    return Err(self.failure("a node-set klass cannot run while signing"));
                }
                let object = self.object()?;
                // SAFETY: an object this adapter owns; nothing was prepared,
                // so the tree is readable.
                return unsafe { self.push_nodes(object, selected) };
            }
        };
        if self.shape.output != CallerDataKind::Octets {
            return Err(self.failure("a klass taking octets gives no node set of the document"));
        }
        if let Some((last_input, last_output)) = self.last.borrow().as_ref()
            && last_input.as_slice() == bytes
        {
            return Ok(CallerData::Octets(last_output.clone()));
        }
        let object = self.object()?;
        // SAFETY: an object this adapter owns, in no chain.
        let output = unsafe { self.push_octets(object, bytes) }?;
        if output.len() > allowance.octets {
            return Err(self.failure("the klass produced more octets than the operation allows"));
        }
        *self.last.borrow_mut() = Some((bytes.to_vec(), output.clone()));
        Ok(CallerData::Octets(output))
    }
}
