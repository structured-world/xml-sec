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

use std::cell::{Cell, RefCell};
use std::ffi::c_int;

use xml_sec::document::external::ExternalNode;
use xml_sec::xmldsig::caller::{
    CallerAllowance, CallerData, CallerDataKind, CallerElement, CallerInput, CallerLimit,
    CallerTransform, CallerTransformError, CallerTransformShape, CallerTransforms,
};
use xml_sec_libxml2::ffi::tree::xsNodeGetDoc;

use super::super::nodeset::{NORMAL, xmlSecNodeSetCreate, xmlSecNodeSetDestroy};
use super::super::tree::{XmlNode, nodes};
use super::builtin;
use super::ctx::{XmlSecTransformCtx, xmlSecTransformNodeRead};
use super::{
    DATA_BIN, DATA_XML, MODE_POP, MODE_PUSH, USAGE_DSIG_TRANSFORM, XmlSecTransform, valid,
    xmlSecTransformDestroy, xmlSecTransformGetDataType, xmlSecTransformPushBin,
    xmlSecTransformPushXml,
};

mod sink;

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
    /// The object the reference context read, as its pre-execute callbacks
    /// left it: the first run drives it, as libxmlsec1 runs a chain once.
    object: *mut XmlSecTransform,
    /// Whether the object ran; a later run reads a fresh object from the
    /// element, which only a readable tree allows.
    ran: Cell<bool>,
    /// Whether the operation holds the tree, so nothing can be read from it.
    lent: bool,
    /// The last run's input and output: the core may run a chain again over
    /// the same input, which libxmlsec1 runs once.
    last: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
}

impl KlassTransforms {
    /// The caller klasses of the chains of `contexts`; empty when no chain
    /// holds one.
    ///
    /// # Safety
    /// Each context is a live chain context whose transforms are live, with
    /// their `here` nodes in the operation's tree, and outlives the result.
    pub(crate) unsafe fn reading(contexts: impl Iterator<Item = *mut XmlSecTransformCtx>) -> Self {
        // SAFETY: by the caller's contract.
        unsafe { Self::collect(contexts, false) }
    }

    /// As [`Self::reading`], for an operation that holds the tree while it
    /// runs: each klass runs on the object its reference context read.
    ///
    /// # Safety
    /// As for [`Self::reading`].
    pub(crate) unsafe fn lent(contexts: impl Iterator<Item = *mut XmlSecTransformCtx>) -> Self {
        // SAFETY: by the caller's contract.
        unsafe { Self::collect(contexts, true) }
    }

    /// Whether no chain holds a caller klass.
    pub(crate) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// # Safety
    /// As for [`Self::reading`].
    unsafe fn collect(contexts: impl Iterator<Item = *mut XmlSecTransformCtx>, lent: bool) -> Self {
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
                steps.push(KlassStep {
                    element,
                    algorithm: algorithm.to_owned(),
                    shape,
                    node,
                    ctx,
                    operation: object.operation,
                    object: current_of(object),
                    ran: Cell::new(false),
                    lent,
                    last: RefCell::new(None),
                });
            }
        }
        Self { steps }
    }
}

/// The transform `object` is, as a pointer.
fn current_of(object: &mut XmlSecTransform) -> *mut XmlSecTransform {
    std::ptr::from_mut(object)
}

/// What the klass of `transform` takes and gives, as libxmlsec1's push
/// protocol decides it. A klass taking both receives what the preceding
/// step gives, as libxmlsec1 connects it to its predecessor. A klass giving
/// both passes on the kind it is pushed, as libxmlsec1 connects it to its
/// successor directly (`xmlSecTransformConnect`): the core resolves that
/// kind where it reads the chain.
///
/// # Safety
/// `transform` is a valid transform; `ctx` its chain context.
unsafe fn shape_of(
    transform: *mut XmlSecTransform,
    ctx: *mut XmlSecTransformCtx,
) -> Option<CallerTransformShape> {
    // SAFETY: by the caller's contract.
    let (input, output) = unsafe {
        (
            xmlSecTransformGetDataType(transform, MODE_PUSH, ctx),
            xmlSecTransformGetDataType(transform, MODE_POP, ctx),
        )
    };
    let input = match (input & DATA_BIN != 0, input & DATA_XML != 0) {
        (true, true) => CallerDataKind::Either,
        (true, false) => CallerDataKind::Octets,
        (false, true) => CallerDataKind::NodeSet,
        (false, false) => return None,
    };
    let output = match (output & DATA_BIN != 0, output & DATA_XML != 0) {
        (true, true) => CallerDataKind::Either,
        (true, false) => CallerDataKind::Octets,
        (false, true) => CallerDataKind::NodeSet,
        (false, false) => return None,
    };
    Some(CallerTransformShape { input, output })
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

    /// Objects of one klass may take or give other data than its first
    /// object, as their parameters decide: each element keeps its own.
    fn element_shapes(&self) -> Vec<(ExternalNode, CallerTransformShape)> {
        self.steps
            .iter()
            .map(|step| (step.element, step.shape))
            .collect()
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
            exceeded: None,
        }
    }

    /// The failure of a run that needed more of its allowance's `limit`.
    fn exceeded(&self, limit: CallerLimit) -> CallerTransformError {
        CallerTransformError {
            exceeded: Some(limit),
            ..self.failure("the klass produced more than the operation allows")
        }
    }

    /// The object of the next run: the one the reference context read, which
    /// its pre-execute callbacks configured, for the first run; a fresh one
    /// read from the element for a later run, while the tree is readable.
    fn object(&self) -> Result<RunObject, CallerTransformError> {
        if !self.ran.replace(true) {
            return Ok(RunObject::Chain(self.object));
        }
        if self.lent {
            return Err(self.failure("the klass object already ran in this operation"));
        }
        // SAFETY: the tree is readable while it is not lent.
        let object = unsafe { read_object(self.node, self.ctx, self.operation) };
        if object.is_null() {
            return Err(self.failure("the klass did not read its Transform element"));
        }
        Ok(RunObject::Fresh(object))
    }

    /// The kind the klass gives for input of kind `received`: a klass giving
    /// both passes on the kind it is pushed.
    fn gives(&self, received: CallerDataKind) -> CallerDataKind {
        match self.shape.output {
            CallerDataKind::Either => received,
            output => output,
        }
    }

    /// What the next object gives when `push` pushes input of kind
    /// `received` into it, through a sink within `allowance`, which keeps
    /// the membership tests the sink did not spend. A chain's object is lent
    /// from its chain and given back linked as it was; a fresh one is
    /// destroyed.
    ///
    /// # Safety
    /// `push` pushes into the object within its chain context.
    unsafe fn run(
        &self,
        allowance: &mut CallerAllowance,
        received: CallerDataKind,
        push: impl FnOnce(*mut XmlSecTransform) -> c_int,
    ) -> Result<CallerData<'static>, CallerTransformError> {
        let run = self.object()?;
        let object = run.pointer();
        // SAFETY: a live element of the operation's tree.
        let mut state = sink::SinkState::new(*allowance, unsafe { xsNodeGetDoc(self.node) });
        // SAFETY: a live object, linked to the adapter's sink for the push
        // only; the sink is destroyed before the state.
        let pushed = unsafe {
            let sink = sink::create(&mut state);
            if sink.is_null() {
                run.release();
                return Err(self.failure("the sink was not created"));
            }
            let (prev, next) = ((*object).prev, (*object).next);
            (*object).prev = std::ptr::null_mut();
            (*object).next = sink;
            (*sink).prev = object;
            let pushed = push(object);
            (*object).next = std::ptr::null_mut();
            (*sink).prev = std::ptr::null_mut();
            xmlSecTransformDestroy(sink);
            (*object).prev = prev;
            (*object).next = next;
            run.release();
            pushed
        };
        // Reading the pushed sets spent the operation's tests, whatever the
        // run's outcome.
        allowance.node_tests = state.node_tests_left();
        if let Some(limit) = state.exceeded {
            return Err(self.exceeded(limit));
        }
        if state.foreign {
            return Err(self.failure("the klass gave nodes of another document"));
        }
        if pushed < 0 {
            return Err(self.failure("the klass failed to process its input"));
        }
        match (self.gives(received), state.nodes) {
            (CallerDataKind::Octets, None) => Ok(CallerData::Octets(state.bytes)),
            (CallerDataKind::NodeSet, Some(nodes)) if state.bytes.is_empty() => {
                Ok(CallerData::NodeSet(Box::new(nodes)))
            }
            _ => Err(self.failure("the klass gave other data than its klass declares")),
        }
    }

    /// The octets the klass gives for `input`, within `allowance`.
    fn push_octets(
        &self,
        input: &[u8],
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'static>, CallerTransformError> {
        let ctx = self.ctx;
        // SAFETY: the push stays within the object's chain context.
        unsafe {
            self.run(allowance, CallerDataKind::Octets, |object| {
                xmlSecTransformPushBin(object, input.as_ptr(), input.len(), 1, ctx)
            })
        }
    }

    /// What the klass gives for the node set `selected`, pushed into it as
    /// libxmlsec1 pushes a node set, within `allowance`.
    ///
    /// # Safety
    /// The tree is readable.
    unsafe fn push_nodes(
        &self,
        selected: &[xml_sec::xmldsig::select::SelectedNode<'_>],
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'static>, CallerTransformError> {
        // SAFETY: a live element; the set takes the XPath node set.
        let input = nodes::tree_node(self.node).map_or(std::ptr::null_mut(), |(slot, _)| unsafe {
            super::xpath::node_set(slot, selected).map_or(std::ptr::null_mut(), |set| {
                let wrapper = xmlSecNodeSetCreate(xsNodeGetDoc(self.node), set, NORMAL);
                if wrapper.is_null() {
                    // The wrapper takes the set only when it is created.
                    nodes::node_set_free(set);
                }
                wrapper
            })
        });
        if input.is_null() {
            return Err(self.failure("the node set is not in a readable tree"));
        }
        let ctx = self.ctx;
        // SAFETY: the push stays within the object's chain context; an
        // object never releases its input nodes, so the set is released here
        // after the run, and its object no longer refers to it.
        unsafe {
            let output = self.run(allowance, CallerDataKind::NodeSet, |object| {
                let pushed = xmlSecTransformPushXml(object, input, ctx);
                // A klass may give its input on (`outNodes = inNodes`), or
                // extend it in place; either way the set stays ours.
                if (*object).out_nodes == input {
                    (*object).out_nodes = std::ptr::null_mut();
                }
                if (*object).in_nodes == input {
                    (*object).in_nodes = std::ptr::null_mut();
                }
                pushed
            });
            xmlSecNodeSetDestroy(input);
            output
        }
    }
}

/// The object one run drives.
enum RunObject {
    /// The object of the reference's chain, which stays the chain's.
    Chain(*mut XmlSecTransform),
    /// A fresh object, destroyed after the run.
    Fresh(*mut XmlSecTransform),
}

impl RunObject {
    fn pointer(&self) -> *mut XmlSecTransform {
        match *self {
            Self::Chain(object) | Self::Fresh(object) => object,
        }
    }

    /// Ends the run: a fresh object is destroyed.
    ///
    /// # Safety
    /// A fresh object is unlinked and owned by the run.
    unsafe fn release(self) {
        if let Self::Fresh(object) = self {
            // SAFETY: by the caller's contract.
            unsafe { xmlSecTransformDestroy(object) };
        }
    }
}

impl CallerTransform for KlassStep {
    fn execute<'a>(
        &self,
        input: CallerInput<'_, 'a>,
        allowance: &mut CallerAllowance,
    ) -> Result<CallerData<'a>, CallerTransformError> {
        let bytes = match input {
            CallerInput::Octets(bytes) => bytes,
            CallerInput::NodeSet(selected) => {
                if self.lent {
                    // The core holds the tree while it signs, and a node
                    // set is read and tested in the tree.
                    return Err(self.failure("a node-set klass cannot run while signing"));
                }
                // SAFETY: the tree is readable while it is not lent.
                return unsafe { self.push_nodes(selected, allowance) };
            }
        };
        if self.gives(CallerDataKind::Octets) == CallerDataKind::NodeSet {
            if self.lent {
                // The node set it gives is read and tested in the tree.
                return Err(self.failure("a node-set klass cannot run while signing"));
            }
            // Its node set lands on the tree, so the octet cache, which
            // serves a later run octets, has nothing to keep.
            return self.push_octets(bytes, allowance);
        }
        if let Some((last_input, last_output)) = self.last.borrow().as_ref()
            && last_input.as_slice() == bytes
        {
            // The first run's output, held to the allowance of this one.
            if last_output.len() > allowance.octets {
                return Err(self.exceeded(CallerLimit::Octets));
            }
            return Ok(CallerData::Octets(last_output.clone()));
        }
        let CallerData::Octets(output) = self.push_octets(bytes, allowance)? else {
            return Err(self.failure("the klass gave other data than its klass declares"));
        };
        *self.last.borrow_mut() = Some((bytes.to_vec(), output.clone()));
        Ok(CallerData::Octets(output))
    }
}
