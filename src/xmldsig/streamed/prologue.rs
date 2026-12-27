//! Reads a document up to the end of the signature to verify.

use alloc::{string::String, vec::Vec};

use super::StreamedElement;
use super::characters::StreamedText;
use super::error::StreamingError;
use super::walk::{
    Occurrence, Positions, Selected, Stop, check_declarations, ids, is_manifest, is_signature,
};
use crate::collections::Map;
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::xml::IdAttributeRegistration;
use crate::xml::stream::{Characters as _, Element, Event, EventReader, Failure, Item, Units};

/// Which signature of the document is wanted.
#[derive(Clone, Copy)]
pub(crate) enum Wanted<'a> {
    /// The only one.
    Only,
    First,
    /// The first one that is, or is inside, the element with this ID.
    FirstUnder(&'a str),
}

/// Where the elements with one ID were met.
#[derive(Clone, Copy)]
pub(crate) struct Met {
    pub(crate) times: Occurrence,
    /// The last one is the signature or lies inside it.
    pub(crate) inside: bool,
}

/// The IDs met so far, within a bound on their bytes.
pub(crate) struct MetIds {
    ids: Map<String, Met>,
    remaining: usize,
    /// Some ID did not fit.
    incomplete: bool,
}

impl MetIds {
    /// How often `id` was met, or `None` if that is not known.
    pub(crate) fn get(&self, id: &str) -> Option<Met> {
        self.ids.get(id).copied().or_else(|| {
            (!self.incomplete).then_some(Met {
                times: Occurrence::None,
                inside: false,
            })
        })
    }

    /// An account in which it is always known how often `wanted` was met.
    fn new(maximum: usize, wanted: Option<&str>) -> Self {
        let met = Met {
            times: Occurrence::None,
            inside: false,
        };
        Self {
            ids: wanted.map(|id| (id.into(), met)).into_iter().collect(),
            remaining: maximum,
            incomplete: false,
        }
    }

    fn add(&mut self, id: &str, inside: bool) {
        if let Some(met) = self.ids.get_mut(id) {
            met.times = met.times.next();
            met.inside = inside;
            return;
        }
        let size = id.len() + core::mem::size_of::<(String, Met)>();
        if size > self.remaining {
            self.incomplete = true;
            return;
        }
        self.remaining -= size;
        let met = Met {
            times: Occurrence::One,
            inside,
        };
        self.ids.insert(id.into(), met);
    }
}

/// A document read up to the end of a signature, which is held whole.
pub(crate) struct Prologue<'s> {
    pub(crate) reader: EventReader<StreamedText<'s>>,
    /// The elements around the signature, from the document element inwards.
    pub(crate) open: Vec<Element>,
    pub(crate) positions: Positions,
    /// The signature inside the tags of the elements around it.
    pub(crate) document: String,
    /// Where the signature starts in `document`.
    pub(crate) offset: usize,
    pub(crate) element: StreamedElement,
    pub(crate) selected: Selected,
    pub(crate) units: Units,
    pub(crate) ids: MetIds,
    /// A `Manifest` was met.
    pub(crate) manifest: bool,
}

/// The signature while it is read.
struct Signature {
    offset: usize,
    /// How many elements are around it.
    depth: usize,
    element: StreamedElement,
    start: u64,
}

struct Scan<'a> {
    wanted: Wanted<'a>,
    registrations: &'a [IdAttributeRegistration],
    max_prefix: usize,
    max_element: usize,
    open: Vec<Element>,
    /// Where the start tag of each open element around the signature starts
    /// in `document`.
    tags: Vec<usize>,
    positions: Positions,
    document: String,
    /// How many elements are around the one with the wanted ID, while it is
    /// open.
    under: Option<usize>,
    signature: Option<Signature>,
    ids: MetIds,
    /// The occurrences of the wanted ID.
    met: Occurrence,
    manifest: bool,
}

impl<'s> Prologue<'s> {
    pub(crate) fn read(
        mut reader: EventReader<StreamedText<'s>>,
        wanted: Wanted<'_>,
        registrations: &[IdAttributeRegistration],
        resources: &ResourcePolicy,
    ) -> Result<Self, Stop<StreamingError>> {
        let mut scan = Scan {
            wanted,
            registrations,
            max_prefix: resources.max_streamed_prefix_bytes,
            max_element: resources.max_streamed_element_bytes,
            open: Vec::new(),
            tags: Vec::new(),
            positions: Positions::new(),
            document: String::new(),
            under: None,
            signature: None,
            ids: MetIds::new(
                resources.max_streamed_prefix_bytes,
                match wanted {
                    Wanted::FirstUnder(id) => Some(id),
                    Wanted::Only | Wanted::First => None,
                },
            ),
            met: Occurrence::None,
            manifest: false,
        };
        let mut held = true;
        while let Some(item) = reader.next()? {
            if held && item.text.end > scan.max_prefix as u64 {
                held = false;
                reader.characters_mut().drop_held();
            }
            let Some(signature) = scan.item(&reader, item)? else {
                continue;
            };
            let units = reader
                .characters_mut()
                .layout()
                .map_or(Units::Utf8, |(_, units)| units);
            let mut closing = String::new();
            for element in scan.open.iter().rev() {
                closing.push_str("</");
                if let Some(prefix) = &element.prefix {
                    closing.push_str(prefix);
                    closing.push(':');
                }
                closing.push_str(&element.name);
                closing.push('>');
            }
            // Signing counts these too, so one limit admits the same documents
            // in both directions.
            scan.hold(&closing)?;
            return Ok(Self {
                reader,
                open: scan.open,
                positions: scan.positions,
                document: scan.document,
                offset: signature.offset,
                element: signature.element,
                selected: Selected {
                    start: signature.start,
                    only: matches!(wanted, Wanted::Only),
                },
                units,
                ids: scan.ids,
                manifest: scan.manifest,
            });
        }
        Err(from_scan(scan.missing()))
    }
}

fn from_scan(error: StreamingError) -> Stop<StreamingError> {
    Stop::Reading(Failure::Characters(error))
}

impl Scan<'_> {
    /// Takes `item`, and returns the signature that it ends.
    fn item(
        &mut self,
        reader: &EventReader<StreamedText<'_>>,
        item: Item,
    ) -> Result<Option<Signature>, Stop<StreamingError>> {
        match item.event {
            Event::Start(ref element) => {
                check_declarations(element).map_err(Stop::Namespace)?;
                self.manifest |= is_manifest(element);
                self.start(element, &item)?;
                self.hold(reader.text_of(&item))?;
                self.positions.enter();
                let Event::Start(element) = item.event else {
                    unreachable!("the item is a start tag");
                };
                self.open.push(element);
                if let Some(signature) = &mut self.signature
                    && signature.depth + 1 == self.open.len()
                {
                    signature.element.path = self.positions.path(self.open.iter());
                }
            }
            Event::End => {
                if self.signature.is_some() {
                    self.hold(reader.text_of(&item))?;
                }
                self.positions.leave();
                self.open.pop();
                let depth = self.open.len();
                if let Some(signature) =
                    self.signature.take_if(|signature| signature.depth == depth)
                {
                    let mut signature = signature;
                    signature.element.bytes.end = item.bytes.end;
                    return Ok(Some(signature));
                }
                if self.signature.is_none()
                    && let Some(start) = self.tags.pop()
                {
                    self.document.truncate(start);
                }
                self.under.take_if(|under| *under == depth);
            }
            _ if self.signature.is_some() => self.hold(reader.text_of(&item))?,
            _ => {}
        }
        Ok(None)
    }

    /// Takes note of an element whose start tag `item` is.
    fn start(&mut self, element: &Element, item: &Item) -> Result<(), Stop<StreamingError>> {
        let depth = self.open.len();
        let is_signature = is_signature(element);
        if is_signature && self.signature.is_some() && matches!(self.wanted, Wanted::Only) {
            return Err(Stop::AnotherSignature);
        }
        if let Wanted::FirstUnder(id) = self.wanted
            && ids(element, self.registrations).any(|met| met == id)
        {
            self.met = self.met.next();
            self.under = (self.met == Occurrence::One).then_some(depth);
        }
        let wanted = match self.wanted {
            Wanted::Only | Wanted::First => true,
            Wanted::FirstUnder(_) => self.under.is_some(),
        };
        if self.signature.is_none() {
            if is_signature && wanted {
                self.signature = Some(Signature {
                    offset: self.document.len(),
                    depth,
                    element: StreamedElement {
                        path: Vec::new(),
                        bytes: item.bytes.clone(),
                    },
                    start: item.text.start,
                });
            } else {
                self.tags.push(self.document.len());
            }
        }
        let inside = self.signature.is_some();
        let mut earlier: Vec<&str> = Vec::new();
        for id in ids(element, self.registrations) {
            // An element may repeat its own ID in several attributes.
            if !earlier.contains(&id) {
                self.ids.add(id, inside);
                earlier.push(id);
            }
        }
        Ok(())
    }

    /// Adds `text` to the small document.
    fn hold(&mut self, text: &str) -> Result<(), Stop<StreamingError>> {
        if text.len() > self.max_element - self.document.len() {
            return Err(from_scan(
                PolicyViolation::ResourceLimit {
                    resource: resource_name::STREAMED_ELEMENT_BYTES,
                    maximum: self.max_element,
                    actual: self.document.len() + text.len(),
                }
                .into(),
            ));
        }
        self.document.push_str(text);
        Ok(())
    }

    /// Why a whole document held no signature to verify.
    fn missing(&self) -> StreamingError {
        match self.wanted {
            Wanted::FirstUnder(id) if self.met != Occurrence::One => {
                StreamingError::SelectedNodeUnavailable { id: id.into() }
            }
            _ => StreamingError::MissingSignature,
        }
    }
}
