//! Reads a document up to the end of the signature to verify.

use alloc::{string::String, vec::Vec};

use super::StreamedElement;
use super::characters::StreamedText;
use super::enclosed::{Enclosed, end_tags};
use super::error::StreamingError;
use super::walk::{
    Occurrence, Positions, Selected, Stop, check_declarations, ids, is_manifest, is_signature,
};
use crate::collections::Map;
use crate::policy::ResourcePolicy;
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
    pub(crate) fn new(maximum: usize, wanted: Option<&str>) -> Self {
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

    /// Takes the IDs of one more element, which may repeat its own ID in
    /// several attributes.
    pub(crate) fn add<'e>(&mut self, mut ids: impl Iterator<Item = &'e str>, inside: bool) {
        let Some(first) = ids.next() else {
            return;
        };
        let Some(second) = ids.next() else {
            return self.add_one(first, inside);
        };
        let mut several: Vec<&str> = [first, second].into_iter().chain(ids).collect();
        several.sort_unstable();
        several.dedup();
        for id in several {
            self.add_one(id, inside);
        }
    }

    fn add_one(&mut self, id: &str, inside: bool) {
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
    open: Vec<Element>,
    positions: Positions,
    /// The start tags open, then the signature.
    document: Enclosed,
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
            open: Vec::new(),
            positions: Positions::new(),
            document: Enclosed::new(resources),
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
            scan.document.hold(&end_tags(scan.open.iter().rev()))?;
            return Ok(Self {
                reader,
                open: scan.open,
                positions: scan.positions,
                document: scan.document.take_text(),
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
        Err(Stop::Reading(Failure::Characters(scan.missing())))
    }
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
                let tag = reader.text_of(&item);
                if self.signature.is_some() {
                    self.document.hold(tag)?;
                } else {
                    self.document.enter(tag)?;
                }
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
                    self.document.hold(reader.text_of(&item))?;
                } else {
                    self.document.leave();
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
                self.under.take_if(|under| *under == depth);
            }
            _ if self.signature.is_some() => self.document.hold(reader.text_of(&item))?,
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
        if self.signature.is_none() && is_signature && wanted {
            self.signature = Some(Signature {
                offset: self.document.len(),
                depth,
                element: StreamedElement {
                    path: Vec::new(),
                    bytes: item.bytes.clone(),
                },
                start: item.text.start,
            });
        }
        let inside = self.signature.is_some();
        self.ids.add(ids(element, self.registrations), inside);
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
