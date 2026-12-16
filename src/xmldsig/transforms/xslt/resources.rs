//! The engine's resolver over a caller's [`StylesheetResources`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::super::stylesheet::{
    StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
};
use structured_asn1::memory::{Memory, MemoryAccount};

use crate::document::{DocumentParseSettings, XmlDocumentError, XmlParseWorkBudget};
use crate::xmldsig::{ExternalUriLocation, TransformError, UriClass, UriTypeSet};
use crate::xslt::{
    AccessDenialReason, Error, ParseUsage, Reported, ResolvePurpose, ResolveRequest,
    ResolvedResource, Resolver, ResourceAccess, ResourceIdentity, XmlAdmissionLimits,
};

#[cfg(test)]
mod tests;

/// No refusal recorded yet.
const NONE: u8 = 0;
/// The policy does not admit the resource's location.
const LOCATION: u8 = 1;
/// The caller refused the read.
const CALLER: u8 = 2;
/// The resource is longer than the operation can take.
const OVERSIZE: u8 = 3;
/// An earlier refusal ended the operation's reading.
const CLOSED: u8 = 4;
/// The resource is XML input the operation's XML policy refuses.
const XML: u8 = 5;

/// Why a stylesheet's read was refused, as the operation reports it.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The policy does not admit the resource's location.
    Location,
    /// The caller refused the read.
    Caller,
    /// A resource of this many octets is longer than the operation can take.
    Oversize(usize),
    /// An earlier refusal ended the operation's reading.
    Closed,
    /// The resource is XML input the operation's XML policy, parse work or
    /// workspace refuses.
    Xml(TransformError),
}

/// How the operation reads a resource as XML: its parse settings, and its
/// whole parse work, which its refusals report.
#[derive(Clone, Copy)]
pub(crate) struct XmlInput {
    pub(crate) settings: DocumentParseSettings,
    pub(crate) maximum: usize,
}

/// The engine's resolver over a caller's source for one stylesheet's
/// compilation and execution: it admits the locations the policy grants,
/// tells the source what the operation can still take, and counts the octets
/// it takes. The engine requires a shared resolver, so the counts are atomic;
/// the operation settles them into its own budget when the run ends.
pub(crate) struct Access {
    source: Arc<dyn StylesheetResources>,
    locations: UriTypeSet,
    per_resource: usize,
    /// What remains of the operation's total.
    remaining: AtomicUsize,
    /// The octets supplied up front that the operation has not read yet,
    /// which the total holds for them.
    reserved: AtomicUsize,
    /// Those resources by key, with their length; a read of one releases it.
    // no-std: the xslt feature requires std; a spin::Mutex would do.
    pending: Mutex<BTreeMap<String, usize>>,
    /// The supplied resources the stylesheet's reads released, for the
    /// operation's budget when it settles.
    released: Mutex<Vec<String>>,
    /// The octets taken, settled into the operation's budget.
    taken: AtomicUsize,
    /// The first refusal: one of the constants above.
    refusal: AtomicU8,
    /// The length of an oversized resource.
    oversize: AtomicUsize,
    /// The XML refusal of a resource, taken when the operation settles.
    // no-std: the xslt feature requires std; a spin::Mutex would do.
    xml_refusal: Mutex<Option<TransformError>>,
    /// The operation's XML parse settings.
    xml: DocumentParseSettings,
    /// The operation's whole parse work, for its refusals.
    parse_maximum: usize,
    /// An earlier refusal of the operation ended its reading.
    closed: bool,
}

impl Access {
    /// A resolver reading from `source` at `locations`, for an operation
    /// that can take `per_resource` octets of one resource and has
    /// `remaining` of its total, of which `pending` resources supplied up
    /// front hold their length, and reads each as XML input as `xml` says.
    pub(crate) fn new(
        source: Arc<dyn StylesheetResources>,
        locations: UriTypeSet,
        (per_resource, remaining): (usize, usize),
        (reserved, pending): (usize, BTreeMap<String, usize>),
        xml: XmlInput,
    ) -> Self {
        Self {
            source,
            locations,
            per_resource,
            remaining: AtomicUsize::new(remaining),
            reserved: AtomicUsize::new(reserved),
            pending: Mutex::new(pending),
            released: Mutex::new(Vec::new()),
            taken: AtomicUsize::new(0),
            refusal: AtomicU8::new(NONE),
            oversize: AtomicUsize::new(0),
            xml_refusal: Mutex::new(None),
            xml: xml.settings,
            parse_maximum: xml.maximum,
            closed: false,
        }
    }

    /// A resolver for an operation whose reading an earlier refusal ended:
    /// it reads nothing, and a read reports that refusal.
    pub(crate) fn closed(source: Arc<dyn StylesheetResources>, xml: XmlInput) -> Self {
        Self {
            closed: true,
            ..Self::new(source, UriTypeSet::NONE, (0, 0), (0, BTreeMap::new()), xml)
        }
    }

    /// The octets the stylesheet's reads took.
    pub(crate) fn taken(&self) -> usize {
        self.taken.load(Ordering::Acquire)
    }

    /// The supplied resources the stylesheet's reads released.
    pub(crate) fn released(&self) -> Vec<String> {
        self.released
            .lock()
            .map(|mut released| std::mem::take(&mut *released))
            .unwrap_or_default()
    }

    /// Releases the reservation of the supplied resource `uri` for its read,
    /// the first time it is read.
    fn release(&self, uri: &str) {
        let length = self
            .pending
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(uri));
        if let Some(length) = length {
            // The reservation holds each pending resource once; it stops at
            // the largest value as the operation's does. The engine reads on
            // the calling thread, one resource at a time.
            let held = self.reserved.load(Ordering::Acquire);
            self.reserved
                .store(held.saturating_sub(length), Ordering::Release);
            if let Ok(mut released) = self.released.lock() {
                released.push(uri.to_owned());
            }
        }
    }

    /// The first refusal of a read, if any; an XML refusal is taken, so it is
    /// reported once.
    pub(crate) fn refusal(&self) -> Option<Refusal> {
        match self.refusal.load(Ordering::Acquire) {
            LOCATION => Some(Refusal::Location),
            CALLER => Some(Refusal::Caller),
            OVERSIZE => Some(Refusal::Oversize(self.oversize.load(Ordering::Acquire))),
            CLOSED => Some(Refusal::Closed),
            XML => self
                .xml_refusal
                .lock()
                .map_or(None, |mut held| held.take())
                .map(Refusal::Xml),
            _ => None,
        }
    }

    /// The lexical checks of the operation's XML input policy over a
    /// resource's decoded `text`: its allowance for internal DTDs, then its
    /// node, depth and namespace limits through the entities the document
    /// expands, charged to `budget` and held in `memory`.
    fn check_xml(
        &self,
        text: &str,
        budget: &XmlParseWorkBudget,
        memory: &Memory,
    ) -> Result<(), TransformError> {
        let settings = self.xml;
        let xml_error = |error| super::super::map_transform_xml_parse_error(error, settings);
        // The engine expands an internal DTD's entities and applies its
        // attribute defaults, so a declaration follows the operation's XML
        // input policy, as in the transform's input: the charged check refuses
        // it where the policy does, before the engine parses the resource.
        crate::document::preflight_xml_limits(
            text,
            settings,
            budget,
            crate::xml::dom::storage::Accounted(memory),
        )
        .map_err(xml_error)
    }

    /// Records the XML refusal `error` of a resource for the operation.
    fn refuse_xml(&self, error: TransformError) {
        if let Ok(mut held) = self.xml_refusal.lock() {
            held.get_or_insert(error);
        }
        self.refuse(XML);
    }

    /// Records `kind` unless an earlier refusal is recorded: the first one is
    /// the cause, and the engine reads on the calling thread, so no other
    /// read records one in between.
    fn refuse(&self, kind: u8) {
        if self.refusal.load(Ordering::Acquire) == NONE {
            self.refusal.store(kind, Ordering::Release);
        }
    }

    /// Whether the policy admits reading `uri`, resolved: only an external
    /// location can be read, at a location the policy lists.
    fn admits(&self, uri: &str) -> bool {
        UriClass::of(uri) == UriClass::External
            && self.locations.allows_location(ExternalUriLocation::of(uri))
    }

    /// The resolved URI of `request`, as the engine resolves it.
    fn resolved(request: ResolveRequest<'_>) -> String {
        crate::xslt::resolve_uri_reference(request.base_uri, request.uri)
    }
}

impl Resolver for Access {
    /// The operation's XML input rules over a resource's decoded text, run
    /// within what the engine still has: its parser work, which the engine
    /// charges to the operation and the query together, and its live
    /// workspace, which holds what the check stores.
    fn admit_xml(&self, xml: &str, limits: XmlAdmissionLimits) -> Reported<(), ParseUsage> {
        // The engine offers at most what the operation still has.
        let offered = limits.parse_work_bytes.min(self.parse_maximum);
        // The check's storage passes over the text are parser work too: the
        // parser's charges and the passes take one count of the offer, so
        // each is refused before it runs past what the other left.
        let memory = Memory::new(Arc::new(MemoryAccount::new(limits.owned_bytes, offered)));
        let budget = XmlParseWorkBudget::within_shared(self.parse_maximum, offered, memory.clone());
        let checked = self.check_xml(xml, &budget, &memory);
        // Only admitted work is spent: a refused charge takes nothing. The
        // lexical check resolves no xml:base; the engine's parse does.
        let usage = ParseUsage {
            parse_work_bytes: memory.work_used(),
            xml_base_bytes: 0,
        };
        // A refused charge is past the offer by at least one.
        let past = || Error::Budget {
            kind: crate::xslt::BudgetKind::ParseWorkBytes,
            limit: offered,
            actual: offered.saturating_add(1),
        };
        let checked = match checked {
            Err(TransformError::C14n(crate::c14n::C14nError::SharedExecution(
                structured_asn1::memory::MemoryError::WorkExceeded,
            ))) => {
                return Reported {
                    outcome: Err(past()),
                    usage,
                };
            }
            checked => checked,
        };
        let outcome = checked.map_err(|error| match error {
            // Parser work past what was offered is the engine's refusal, as its
            // own parse reports it: relative to the remainder it offered, which
            // the operation or the query set.
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_PARSE_WORK_BYTES,
                actual,
                ..
            }) => Error::Budget {
                kind: crate::xslt::BudgetKind::ParseWorkBytes,
                limit: offered,
                // `within` counts the operation's earlier work, which is
                // what its maximum exceeds the offered remainder by; a
                // charge the passes' share refused is past the offer too.
                actual: (actual - (self.parse_maximum - offered)).max(offered.saturating_add(1)),
            },
            error => {
                self.refuse_xml(error);
                Error::Resolver {
                    uri: String::new(),
                    message: "the resource is XML input the operation refuses".into(),
                }
            }
        });
        Reported { outcome, usage }
    }

    fn authorize(&self, access: ResourceAccess<'_>) -> crate::xslt::Result<()> {
        if self.closed {
            self.refuse(CLOSED);
            return Err(access.denied(AccessDenialReason::NotGranted));
        }
        let uri = match access {
            ResourceAccess::Request(request) | ResourceAccess::Retained { request, .. } => {
                Self::resolved(request)
            }
            // The identity is the resolved URI the read below gave it.
            ResourceAccess::Dependency(identity) => identity.0.clone(),
        };
        if self.admits(&uri) {
            return Ok(());
        }
        self.refuse(LOCATION);
        Err(access.denied(AccessDenialReason::NotGranted))
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> crate::xslt::Result<ResolvedResource> {
        let denied = || ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted);
        if self.closed {
            self.refuse(CLOSED);
            return Err(denied());
        }
        if self.refusal.load(Ordering::Acquire) != NONE {
            // A refusal ends the operation's reading: nothing is read after it.
            return Err(denied());
        }
        let uri = Self::resolved(request);
        if !self.admits(&uri) {
            self.refuse(LOCATION);
            return Err(denied());
        }
        let purpose = match request.purpose {
            ResolvePurpose::Import => StylesheetResourcePurpose::Import,
            ResolvePurpose::Include => StylesheetResourcePurpose::Include,
            ResolvePurpose::Document => StylesheetResourcePurpose::Document,
            // The operation grants no XInclude processing.
            _ => {
                self.refuse(LOCATION);
                return Err(denied());
            }
        };
        // The total holds the octets supplied up front for their reads, so a
        // read gets what they leave, and the resource itself when it is one
        // of them: its octets are charged once, whoever reads them first.
        let own = self
            .pending
            .lock()
            .ok()
            .and_then(|pending| pending.get(&uri).copied())
            .unwrap_or(0);
        // The reservation holds this resource unless it stopped at the
        // largest value, for a map no total admits.
        let held = self.reserved.load(Ordering::Acquire).saturating_sub(own);
        let remaining = self.remaining.load(Ordering::Acquire).saturating_sub(held);
        if remaining == 0 {
            // Nothing remains of the total: the source is not asked, and the
            // resource is refused for the total as one more octet would be,
            // which stands in for its own reservation.
            self.release(&uri);
            self.oversize.store(1, Ordering::Release);
            self.refuse(OVERSIZE);
            return Err(Error::Resolver {
                uri,
                message: "the resource is longer than the operation can take".into(),
            });
        }
        let most = self.per_resource.min(remaining);
        // A resource is XML input, so the source is offered no more than the
        // document size admits either; a longer one is refused for its size
        // below, with the octets it transferred spent.
        let offered = most.min(self.xml.max_bytes);
        let (bytes, read) = match self.source.read(&uri, purpose, offered) {
            Ok(StylesheetResource::Found(bytes)) => {
                let read = bytes.len();
                (Some(bytes), read)
            }
            // The octets a failed read transferred are spent as a found
            // resource's are, so failing reads stay within the limits.
            Ok(StylesheetResource::Missing { read }) => (None, read),
            Err(StylesheetResourceRefused) => {
                self.refuse(CALLER);
                return Err(denied());
            }
        };
        if read > most {
            // Not taken here: `settle` refuses the resource for its size,
            // and the refusal spends the rest of the operation's total,
            // which holds the octets it transferred. Those octets stand in
            // for the resource's own reservation, which the refusal does not
            // count beside them.
            self.release(&uri);
            self.oversize.store(read, Ordering::Release);
            self.refuse(OVERSIZE);
            return Err(Error::Resolver {
                uri,
                message: "the resource is longer than the operation can take".into(),
            });
        }
        // The engine reads on the calling thread, one resource at a time, so
        // the remainder read above is still the remainder here.
        self.remaining.fetch_sub(read, Ordering::AcqRel);
        self.taken.fetch_add(read, Ordering::AcqRel);
        if bytes.is_some() {
            self.release(&uri);
        }
        // The document size bounds the octets before the engine decodes them,
        // a failed read's as a found one's, as it was offered both;
        // the other XML input rules run on the decoded text ([`Self::admit_xml`]).
        let settings = self.xml;
        if read > settings.max_bytes {
            self.refuse_xml(super::super::map_transform_xml_parse_error(
                XmlDocumentError::DocumentTooLarge {
                    maximum: settings.max_bytes,
                    actual: read,
                },
                settings,
            ));
            return Err(denied());
        }
        let Some(bytes) = bytes else {
            return Err(Error::ResourceNotFound { uri });
        };
        Ok(ResolvedResource {
            canonical_uri: uri.clone(),
            identity: ResourceIdentity(uri),
            bytes,
            media_type: None,
            encoding: None,
        })
    }
}
