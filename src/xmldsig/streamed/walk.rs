//! Passes the content of several parts of one document on while it is read.

use alloc::{boxed::Box, vec, vec::Vec};
use core::ops::Range;

#[cfg(feature = "xmldsig-sign")]
use super::insertion::Insertion;
use super::{StreamedElement, StreamedPathStep};
use crate::c14n::C14nError;
use crate::c14n::scratch::NativeNamespaces;
use crate::c14n::serialize::streamed::{CanonicalSink, OpenElement, StreamedCanonicalizer};
use crate::c14n::serialize::{Place, refuse_relative_namespace};
use crate::c14n::sink::ByteSink;
use crate::c14n::xml_base::XmlBaseResolutionBudget;
use crate::policy::PolicyViolation;
use crate::xml::stream::{Characters, Element, Event, EventReader, Failure, Item};
use crate::xml::{IdAttributeRegistration, Name, names_id};
use crate::xmldsig::parse::XMLDSIG_NS;

/// Takes the content of one part of the document.
pub(crate) trait Content: ByteSink {
    type Error;

    /// Nothing more of the content follows because of `error`, which this
    /// sink or the canonical form raised. An error returned ends the reading
    /// for every part; otherwise the others go on.
    fn refuse(&mut self, error: C14nError) -> Result<(), Self::Error>;
}

/// The form in which content is passed on.
pub(crate) enum Form<'a> {
    Canonical(StreamedCanonicalizer<'a>),
    /// The text nodes alone, in document order.
    Text,
}

/// What a part of the document is passed on to, and how.
pub(crate) struct Passing<'a, S> {
    pub(crate) form: Form<'a>,
    /// Leaves out the signature, if it lies inside.
    pub(crate) enveloped: bool,
    pub(crate) sink: S,
}

/// How often an ID was met on different elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Occurrence {
    None,
    One,
    Several,
}

impl Occurrence {
    pub(crate) fn next(self) -> Self {
        match self {
            Self::None => Self::One,
            Self::One | Self::Several => Self::Several,
        }
    }
}

/// A part of the document: all of it, or the element with an ID.
pub(crate) struct Target<'a, S> {
    /// `None` for the whole document.
    pub(crate) id: Option<&'a str>,
    /// How often the ID was met, in what was read earlier as well.
    pub(crate) met: Occurrence,
    /// `None` when only the occurrences of the ID are counted.
    pub(crate) passing: Option<Passing<'a, S>>,
    /// The last element met with the ID.
    pub(crate) element: Option<StreamedElement>,
    refused: bool,
}

impl<'a, S: Content> Target<'a, S> {
    pub(crate) fn new(id: Option<&'a str>, passing: Option<Passing<'a, S>>) -> Self {
        Self {
            id,
            met: Occurrence::None,
            passing,
            element: None,
            refused: false,
        }
    }

    /// Whether content is still wanted.
    fn is_open(&self) -> bool {
        self.passing.is_some() && !self.refused
    }

    fn leaves_out_signature(&self) -> bool {
        self.passing
            .as_ref()
            .is_some_and(|passing| passing.enveloped)
    }

    /// Lets `write` pass content on, unless none is wanted any more.
    fn pass<T: Default>(
        &mut self,
        write: impl FnOnce(&mut Form<'a>, &mut S) -> Result<T, C14nError>,
    ) -> Result<T, S::Error> {
        let Some(passing) = self.passing.as_mut().filter(|_| !self.refused) else {
            return Ok(T::default());
        };
        write(&mut passing.form, &mut passing.sink).or_else(|error| {
            self.refused = true;
            passing.sink.refuse(error)?;
            Ok(T::default())
        })
    }
}

/// Canonical octets are bounded by the sink that takes them.
fn unbounded<S>(writer: &mut S) -> CanonicalSink<'_, S> {
    CanonicalSink {
        writer,
        remaining: usize::MAX,
    }
}

/// Why reading a document stopped before its end.
#[derive(Debug)]
pub(crate) enum Stop<E> {
    Reading(Failure<E>),
    /// A namespace name that has no canonical form.
    Namespace(C14nError),
    /// A signature other than the selected one, which must be the only one.
    AnotherSignature,
    /// A `Manifest`, whose References may have to be validated.
    Manifest,
    /// More would have to be held than a limit allows. Boxed, since every
    /// element open during the reading has room for a stop on the stack.
    Limit(Box<PolicyViolation>),
}

impl<E> From<PolicyViolation> for Stop<E> {
    fn from(error: PolicyViolation) -> Self {
        Self::Limit(error.into())
    }
}

impl<E> From<Failure<E>> for Stop<E> {
    fn from(failure: Failure<E>) -> Self {
        Self::Reading(failure)
    }
}

fn from_sink<E>(error: E) -> Stop<E> {
    Stop::Reading(Failure::Characters(error))
}

/// The selected signature, as an earlier reading found it.
#[derive(Clone, Copy)]
pub(crate) struct Selected {
    /// Where its start tag begins in the decoded text.
    pub(crate) start: u64,
    /// Whether the document may hold no other one.
    pub(crate) only: bool,
}

pub(crate) fn is_signature(element: &Element) -> bool {
    element.name == "Signature" && element.namespace.as_deref() == Some(XMLDSIG_NS)
}

pub(crate) fn is_manifest(element: &Element) -> bool {
    element.name == "Manifest" && element.namespace.as_deref() == Some(XMLDSIG_NS)
}

/// The values of the ID attributes of `element`.
pub(crate) fn ids<'e>(
    element: &'e Element,
    registrations: &'e [IdAttributeRegistration],
) -> impl Iterator<Item = &'e str> {
    let name = Name {
        namespace: element.namespace.as_deref(),
        local: &element.name,
    };
    element
        .attributes()
        .filter(move |attribute| {
            let names = || {
                let attribute = Name {
                    namespace: attribute.namespace.as_deref(),
                    local: &attribute.name,
                };
                (name, attribute)
            };
            names_id(&attribute.name, names, registrations)
        })
        .map(|attribute| attribute.value.as_str())
}

/// Refuses a declaration without canonical form (C14N 1.0 section 2.3).
pub(crate) fn check_declarations(element: &Element) -> Result<(), C14nError> {
    element
        .declarations()
        .try_for_each(|(_, uri)| refuse_relative_namespace(uri))
}

/// Which child element of its parent each open element is, and how many child
/// elements the innermost one has had so far.
pub(crate) struct Positions(Vec<u64>);

impl Positions {
    pub(crate) fn new() -> Self {
        Self(vec![0])
    }

    pub(crate) fn enter(&mut self) {
        *self.0.last_mut().expect("the document is never left") += 1;
        self.0.push(0);
    }

    pub(crate) fn leave(&mut self) {
        self.0.pop();
        debug_assert!(!self.0.is_empty(), "the document is never left");
    }

    /// The path of the innermost of the elements `open`, given from the
    /// document element inwards.
    pub(crate) fn path<'e>(
        &self,
        open: impl Iterator<Item = &'e Element>,
    ) -> Vec<StreamedPathStep> {
        open.zip(&self.0)
            .map(|(element, &position)| StreamedPathStep {
                namespace: element.namespace.as_deref().map(Into::into),
                local_name: element.name.clone(),
                position,
            })
            .collect()
    }
}

/// A target that takes the content of the innermost open element.
#[derive(Clone, Copy)]
struct Active<'n> {
    target: usize,
    /// The number of elements around the target.
    apex: usize,
    /// The namespace bindings its canonical form has rendered here.
    rendered: &'n NativeNamespaces<'n>,
}

/// What the start tag of an element changed.
struct Start<'n> {
    /// The element is the selected signature.
    selected: bool,
    /// The targets whose rendered bindings change here, then from `inherited`
    /// on those that start here.
    changed: Vec<(usize, NativeNamespaces<'n>)>,
    inherited: usize,
    /// The targets that name the element.
    met: Vec<usize>,
}

/// Reads a document, or what is left of it, to its end.
pub(crate) struct Walk<'w, 'a, C: Characters, S> {
    pub(crate) reader: EventReader<C>,
    pub(crate) targets: &'w mut [Target<'a, S>],
    pub(crate) registrations: &'w [IdAttributeRegistration],
    pub(crate) selected: Option<Selected>,
    /// Whether a `Manifest` ends the reading.
    pub(crate) refuses_manifests: bool,
    pub(crate) xml_base: &'w XmlBaseResolutionBudget,
    pub(crate) positions: Positions,
    /// Where a signature is to be added.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) insertion: Option<&'w mut Insertion<'a>>,
}

impl<C: Characters, S: Content<Error = C::Error>> Walk<'_, '_, C, S> {
    /// Reads the whole document.
    pub(crate) fn whole(&mut self) -> Result<(), Stop<C::Error>> {
        self.document(Place::Before)
    }

    /// Reads on inside the elements `open`, given from the document element
    /// inwards, none of which is part of a target. A target of the whole
    /// document would miss what was read before.
    pub(crate) fn rest(&mut self, open: &[Element]) -> Result<(), Stop<C::Error>> {
        debug_assert!(self.targets.iter().all(|target| target.id.is_some()));
        self.inside(open, None)?;
        self.document(Place::After)
    }

    fn inside(
        &mut self,
        open: &[Element],
        parent: Option<&OpenElement<'_>>,
    ) -> Result<(), Stop<C::Error>> {
        let Some((outermost, inner)) = open.split_first() else {
            return Ok(());
        };
        let element = OpenElement::new(outermost, parent);
        self.inside(inner, Some(&element))?;
        self.children(&element, &[])?;
        self.positions.leave();
        Ok(())
    }

    fn document(&mut self, mut place: Place) -> Result<(), Stop<C::Error>> {
        let rendered = NativeNamespaces::default();
        let active: Vec<_> = (0..self.targets.len())
            .filter(|&target| self.targets[target].id.is_none())
            .map(|target| Active {
                target,
                apex: 0,
                rendered: &rendered,
            })
            .collect();
        while let Some(item) = self.reader.next()? {
            if let Event::Start(element) = &item.event {
                self.element(element, &item, None, &active)?;
                place = Place::After;
            } else {
                self.leaf(&item.event, place, &active)?;
            }
        }
        Ok(())
    }

    /// Reads up to the end of `parent` and returns the bytes of its end tag,
    /// which are none for an empty-element tag.
    fn children(
        &mut self,
        parent: &OpenElement<'_>,
        active: &[Active<'_>],
    ) -> Result<Range<u64>, Stop<C::Error>> {
        loop {
            let item = self
                .reader
                .next()?
                .expect("a document ends after its elements do");
            match &item.event {
                Event::Start(element) => self.element(element, &item, Some(parent), active)?,
                Event::End => return Ok(item.bytes),
                event => self.leaf(event, Place::Inside, active)?,
            }
        }
    }

    /// Passes on a construct that holds no others.
    fn leaf(
        &mut self,
        event: &Event,
        place: Place,
        active: &[Active<'_>],
    ) -> Result<(), Stop<C::Error>> {
        for active in active {
            self.targets[active.target]
                .pass(|form, sink| match (form, event) {
                    (Form::Canonical(_), Event::Text(text)) => {
                        StreamedCanonicalizer::text(text, unbounded(sink))
                    }
                    (Form::Text, Event::Text(text)) => sink.write_bytes(text.as_bytes()),
                    (Form::Canonical(form), Event::Comment(text)) => {
                        form.comment(text, place, unbounded(sink))
                    }
                    (Form::Canonical(_), Event::ProcessingInstruction { target, value }) => {
                        StreamedCanonicalizer::processing_instruction(
                            target,
                            value.as_deref(),
                            place,
                            unbounded(sink),
                        )
                    }
                    _ => Ok(()),
                })
                .map_err(from_sink)?;
        }
        Ok(())
    }

    /// Reads the element that `item` starts.
    fn element(
        &mut self,
        element: &Element,
        item: &Item,
        parent: Option<&OpenElement<'_>>,
        active: &[Active<'_>],
    ) -> Result<(), Stop<C::Error>> {
        check_declarations(element).map_err(Stop::Namespace)?;
        let selected = self.is_selected(element, item)?;
        if self.refuses_manifests && is_manifest(element) {
            return Err(Stop::Manifest);
        }
        #[cfg(feature = "xmldsig-sign")]
        self.enter(item)?;
        let open = OpenElement::new(element, parent);
        self.positions.enter();

        // This function is on the stack once for every open element, so what
        // needs room only before or after the children has its own functions.
        let start = self.start(&open, item, selected, active)?;
        let differing = self.active_inside(&start, active, open.depth());
        let active = differing.as_deref().unwrap_or(active);
        let end = self.children(&open, active)?;
        #[cfg(feature = "xmldsig-sign")]
        self.insert(&open, item, &end, active)?;
        self.end_tag(&open, active)?;
        for target in start.met {
            if let Some(element) = &mut self.targets[target].element {
                element.bytes.end = end.end;
            }
        }
        self.positions.leave();
        Ok(())
    }

    /// Passes the start tag `item` of `open` on, which is the selected
    /// signature if `selected`.
    fn start<'e>(
        &mut self,
        open: &'e OpenElement<'e>,
        item: &Item,
        selected: bool,
        active: &[Active<'e>],
    ) -> Result<Start<'e>, Stop<C::Error>> {
        let mut changed = Vec::new();
        for active in active {
            if selected && self.targets[active.target].leaves_out_signature() {
                continue;
            }
            if let Some(rendered) =
                self.start_tag(active.target, open, active.apex, active.rendered)?
            {
                changed.push((active.target, rendered));
            }
        }
        let inherited = changed.len();
        let met = self.met(open, item);
        for &target in &met {
            if !self.targets[target].is_open() {
                continue;
            }
            let rendered = self
                .start_tag(target, open, open.depth(), &NativeNamespaces::default())?
                .unwrap_or_default();
            changed.push((target, rendered));
        }
        Ok(Start {
            selected,
            changed,
            inherited,
            met,
        })
    }

    /// The targets that take the content of the element `start` starts, inside
    /// `depth` others, or `None` if they are `active` unchanged.
    fn active_inside<'n>(
        &self,
        start: &'n Start<'n>,
        active: &[Active<'n>],
        depth: usize,
    ) -> Option<Vec<Active<'n>>> {
        let leaves = |active: &Active<'_>| {
            start.selected && self.targets[active.target].leaves_out_signature()
        };
        if start.changed.is_empty() && !active.iter().any(leaves) {
            return None;
        }
        let (inherited, started) = start.changed.split_at(start.inherited);
        let remaining = active
            .iter()
            .filter(|active| !leaves(active))
            .map(|active| Active {
                rendered: inherited
                    .iter()
                    .find(|(target, _)| *target == active.target)
                    .map_or(active.rendered, |(_, rendered)| rendered),
                ..*active
            });
        let started = started.iter().map(|(target, rendered)| Active {
            target: *target,
            apex: depth,
            rendered,
        });
        Some(remaining.chain(started).collect())
    }

    /// Passes the end tag of `open` on.
    fn end_tag(
        &mut self,
        open: &OpenElement<'_>,
        active: &[Active<'_>],
    ) -> Result<(), Stop<C::Error>> {
        for active in active {
            self.targets[active.target]
                .pass(|form, sink| match form {
                    Form::Canonical(_) => StreamedCanonicalizer::end_tag(open, unbounded(sink)),
                    Form::Text => Ok(()),
                })
                .map_err(from_sink)?;
        }
        Ok(())
    }

    /// Holds the start tag `item` for a signature that may follow inside.
    #[cfg(feature = "xmldsig-sign")]
    fn enter(&mut self, item: &Item) -> Result<(), Stop<C::Error>> {
        let Some(insertion) = &mut self.insertion else {
            return Ok(());
        };
        Ok(insertion.enter(self.reader.text_of(item))?)
    }

    /// Takes note of the place for the signature, if that is at the end of
    /// `open`, which `item` starts and the bytes `end` end. Leaves `open`.
    #[cfg(feature = "xmldsig-sign")]
    fn insert(
        &mut self,
        open: &OpenElement<'_>,
        item: &Item,
        end: &Range<u64>,
        active: &[Active<'_>],
    ) -> Result<(), Stop<C::Error>> {
        let Some(insertion) = &mut self.insertion else {
            return Ok(());
        };
        if !insertion.is_parent(open, self.registrations) {
            insertion.leave();
            return Ok(());
        }
        let covered = active
            .iter()
            .any(|active| !self.targets[active.target].leaves_out_signature());
        let characters = self.reader.characters_mut();
        let (_, units) = characters
            .layout()
            .expect("the encoding is known once an element was read");
        let place = insertion.at_end(open, item, end, units, covered);
        characters.replaced_from(place.start).map_err(from_sink)?;
        characters.replaced_to(place.end).map_err(from_sink)
    }

    /// Whether `item` starts the selected signature.
    fn is_selected(&self, element: &Element, item: &Item) -> Result<bool, Stop<C::Error>> {
        let Some(selected) = self.selected.filter(|_| is_signature(element)) else {
            return Ok(false);
        };
        if selected.start == item.text.start {
            return Ok(true);
        }
        if selected.only {
            return Err(Stop::AnotherSignature);
        }
        Ok(false)
    }

    /// Counts the IDs of the innermost element, and returns the targets that
    /// name it.
    fn met(&mut self, open: &OpenElement<'_>, item: &Item) -> Vec<usize> {
        let element = open.element();
        let mut met = Vec::new();
        for id in ids(element, self.registrations) {
            for (index, target) in self.targets.iter_mut().enumerate() {
                // An element may repeat its own ID in several attributes.
                let met_here = target
                    .element
                    .as_ref()
                    .is_some_and(|element| element.bytes.start == item.bytes.start);
                if target.id != Some(id) || met_here {
                    continue;
                }
                target.met = target.met.next();
                if target.met == Occurrence::Several {
                    // An ambiguous ID selects nothing.
                    target.refused = true;
                }
                met.push(index);
                let mut path: Vec<_> = open.outwards().collect();
                path.reverse();
                target.element = Some(StreamedElement {
                    path: self.positions.path(path.into_iter()),
                    bytes: item.bytes.clone(),
                });
            }
        }
        met
    }

    fn start_tag<'e>(
        &mut self,
        target: usize,
        open: &'e OpenElement<'e>,
        apex: usize,
        rendered: &NativeNamespaces<'e>,
    ) -> Result<Option<NativeNamespaces<'e>>, Stop<C::Error>> {
        let xml_base = self.xml_base;
        self.targets[target]
            .pass(|form, sink| match form {
                Form::Canonical(form) => {
                    form.start_tag(open, apex, rendered, xml_base, unbounded(sink))
                }
                Form::Text => Ok(None),
            })
            .map_err(from_sink)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
