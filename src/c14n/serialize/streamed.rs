//! Canonical form of a part of a document that is read without its tree. The
//! open elements stand in for the ancestors; the renderer is the tree's.

use alloc::vec::Vec;

use super::super::element::{AttributeView, ElementView, NamespaceView, Subset};
use super::super::scratch::NativeNamespaces;
use super::super::sink::ByteSink;
use super::super::xml_base::XmlBaseResolutionBudget;
use super::super::{C14nAlgorithm, C14nError, ModeNsRenderer};
use super::{
    C14nConfig, CanonicalOutput, Native, Place, StartTagAttribute, serialize_start_tag,
    write_comment, write_end_tag, write_processing_instruction, write_text,
};
use crate::parser_xmloxide::tree::Attribute;
use crate::xml::stream::Element;

/// One element whose end has not been read, inside the ones open around it.
pub(crate) struct OpenElement<'e> {
    element: &'e Element,
    parent: Option<&'e OpenElement<'e>>,
    /// The number of elements around this one.
    depth: usize,
    scope: Scope<'e>,
}

type Binding<'e> = (&'e str, &'e str);

/// Every namespace binding in scope. An element that declares none reads the
/// list of the element around it.
enum Scope<'e> {
    Inherited(&'e [Binding<'e>]),
    Declared(Vec<Binding<'e>>),
}

impl<'e> OpenElement<'e> {
    pub(crate) fn new(element: &'e Element, parent: Option<&'e OpenElement<'e>>) -> Self {
        let inherited = parent.map_or(&[][..], OpenElement::bindings);
        let mut declared: Option<Vec<Binding<'e>>> = None;
        for (prefix, uri) in element.declarations() {
            let bindings = declared.get_or_insert_with(|| inherited.to_vec());
            match bindings.iter_mut().find(|binding| binding.0 == prefix) {
                Some(binding) => binding.1 = uri,
                None => bindings.push((prefix, uri)),
            }
        }
        Self {
            element,
            parent,
            depth: parent.map_or(0, |parent| parent.depth + 1),
            scope: declared.map_or(Scope::Inherited(inherited), Scope::Declared),
        }
    }

    pub(crate) fn depth(&self) -> usize {
        self.depth
    }

    pub(crate) fn element(&self) -> &'e Element {
        self.element
    }

    /// This element and the ones around it, from the inside out.
    pub(crate) fn outwards(&self) -> impl Iterator<Item = &Element> {
        core::iter::successors(Some(self), |open| open.parent).map(|open| open.element)
    }

    fn bindings(&self) -> &[Binding<'e>] {
        match &self.scope {
            Scope::Inherited(bindings) => bindings,
            Scope::Declared(bindings) => bindings,
        }
    }
}

impl<'e> AttributeView<'e> for &'e Attribute {
    fn namespace(self) -> Option<&'e str> {
        self.namespace.as_deref()
    }
    fn name(self) -> &'e str {
        &self.name
    }
    fn lexical_prefix(self) -> &'e str {
        self.prefix.as_deref().unwrap_or_default()
    }
    fn value(self) -> &'e str {
        &self.value
    }
}

impl<'e> NamespaceView<'e> for Binding<'e> {
    fn prefix(self) -> &'e str {
        self.0
    }
    fn uri(self) -> &'e str {
        self.1
    }
}

impl<'e> ElementView<'e> for &'e OpenElement<'e> {
    type Attribute = &'e Attribute;
    type Namespace = Binding<'e>;

    fn is_element(self) -> bool {
        true
    }
    fn parent(self) -> Option<Self> {
        self.parent
    }
    fn local_name(self) -> &'e str {
        &self.element.name
    }
    fn prefix(self) -> &'e str {
        self.element.prefix.as_deref().unwrap_or_default()
    }
    fn attributes(self) -> impl Iterator<Item = &'e Attribute> {
        self.element.attributes()
    }
    fn namespaces(self) -> impl Iterator<Item = Binding<'e>> {
        self.bindings().iter().copied()
    }
}

/// The open elements from one depth on: the element at that depth is the apex
/// of the canonicalized part, those around it are left out.
#[derive(Clone, Copy)]
struct FromDepth(usize);

impl<'e> Subset<'e, &'e OpenElement<'e>> for FromDepth {
    fn is_whole_document(self) -> bool {
        false
    }
    fn contains_element(self, element: &'e OpenElement<'e>) -> Result<bool, C14nError> {
        Ok(element.depth >= self.0)
    }
    fn contains_attribute(
        self,
        owner: &'e OpenElement<'e>,
        _: Option<&str>,
        _: &str,
    ) -> Result<bool, C14nError> {
        self.contains_element(owner)
    }
    fn contains_attribute_at(
        self,
        owner: &'e OpenElement<'e>,
        _: usize,
        _: &'e Attribute,
    ) -> Result<bool, C14nError> {
        self.contains_element(owner)
    }
    fn contains_namespace_at(
        self,
        owner: &'e OpenElement<'e>,
        _: usize,
        _: Binding<'e>,
    ) -> Result<bool, C14nError> {
        self.contains_element(owner)
    }
}

/// Where canonical octets go, and how many may still follow.
pub(crate) struct CanonicalSink<'a, W> {
    pub(crate) writer: &'a mut W,
    pub(crate) remaining: usize,
}

/// Writes one canonicalized part, construct by construct.
pub(crate) struct StreamedCanonicalizer<'a> {
    renderer: ModeNsRenderer<'a>,
    config: C14nConfig,
    with_comments: bool,
    /// Capacity of start tags, empty between them.
    declarations: Vec<Binding<'static>>,
    attributes: Vec<StartTagAttribute<'static, Native>>,
}

impl<'a> StreamedCanonicalizer<'a> {
    pub(crate) fn new(algorithm: &'a C14nAlgorithm) -> Self {
        Self {
            renderer: ModeNsRenderer::new(algorithm),
            config: C14nConfig::for_mode(algorithm.mode),
            with_comments: algorithm.with_comments,
            declarations: Vec::new(),
            attributes: Vec::new(),
        }
    }

    /// The start tag of `element`, inside or at the apex, which is the open
    /// element at depth `apex`. Returns the bindings its children see
    /// rendered, `None` when `rendered` stands.
    pub(crate) fn start_tag<'e, W: ByteSink>(
        &mut self,
        element: &'e OpenElement<'e>,
        apex: usize,
        rendered: &NativeNamespaces<'e>,
        xml_base: &XmlBaseResolutionBudget,
        sink: CanonicalSink<'_, W>,
    ) -> Result<Option<NativeNamespaces<'e>>, C14nError> {
        let mut observer = ();
        let mut output = sink.output(&mut observer, xml_base);
        output.declarations = core::mem::take(&mut self.declarations);
        output.attributes = core::mem::take(&mut self.attributes);
        let rendering = serialize_start_tag(
            element,
            FromDepth(apex),
            &self.renderer,
            self.config,
            rendered,
            &mut output,
        )?;
        self.declarations = emptied(output.declarations);
        self.attributes = emptied(output.attributes);
        Ok(rendering)
    }

    pub(crate) fn end_tag<'e, W: ByteSink>(
        element: &'e OpenElement<'e>,
        sink: CanonicalSink<'_, W>,
    ) -> Result<(), C14nError> {
        sink.write(|output| write_end_tag(element, output))
    }

    pub(crate) fn text<W: ByteSink>(
        text: &str,
        sink: CanonicalSink<'_, W>,
    ) -> Result<(), C14nError> {
        sink.write(|output| write_text(text, output))
    }

    pub(crate) fn comment<W: ByteSink>(
        &self,
        text: &str,
        place: Place,
        sink: CanonicalSink<'_, W>,
    ) -> Result<(), C14nError> {
        if !self.with_comments {
            return Ok(());
        }
        sink.write(|output| write_comment(text, place, output))
    }

    pub(crate) fn processing_instruction<W: ByteSink>(
        target: &str,
        value: Option<&str>,
        place: Place,
        sink: CanonicalSink<'_, W>,
    ) -> Result<(), C14nError> {
        sink.write(|output| write_processing_instruction(target, value, place, output))
    }
}

impl<'a, W: ByteSink> CanonicalSink<'a, W> {
    fn output<'n>(
        self,
        observer: &'a mut (),
        xml_base_resolution: &'a XmlBaseResolutionBudget,
    ) -> CanonicalOutput<'a, 'n, W> {
        CanonicalOutput {
            writer: self.writer,
            observer,
            position: 0,
            max_len: self.remaining,
            max_output_bytes: self.remaining,
            tracked_element: None,
            tracked_position: None,
            tracked_elements: None,
            tracked_positions: Vec::new(),
            xml_base_resolution,
            scratch: &Native,
            declarations: Vec::new(),
            attributes: Vec::new(),
        }
    }

    /// A construct other than a start tag, which resolves no `xml:base`.
    fn write<'n>(
        self,
        construct: impl FnOnce(&mut CanonicalOutput<'_, 'n, W>) -> Result<(), C14nError>,
    ) -> Result<(), C14nError> {
        let xml_base = XmlBaseResolutionBudget::default();
        let mut observer = ();
        // Shorter-lived borrows than `'a` serve the one construct.
        let sink = CanonicalSink {
            writer: &mut *self.writer,
            remaining: self.remaining,
        };
        construct(&mut sink.output(&mut observer, &xml_base))
    }
}

/// The capacity of an empty list, for items that live for another lifetime.
fn emptied<T, U>(list: Vec<T>) -> Vec<U> {
    debug_assert!(list.is_empty(), "a start tag leaves its lists empty");
    // Collecting in place keeps the allocation.
    list.into_iter().filter_map(|_| None).collect()
}
