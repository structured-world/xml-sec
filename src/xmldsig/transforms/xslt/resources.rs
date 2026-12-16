//! The engine's resolver over a caller's [`StylesheetResources`].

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
    /// What the operation can still take of every resource together.
    remaining: AtomicUsize,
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
    /// that can take `per_resource` octets of one resource and `remaining`
    /// of all of them, and reads each as XML input as `xml` says.
    pub(crate) fn new(
        source: Arc<dyn StylesheetResources>,
        locations: UriTypeSet,
        (per_resource, remaining): (usize, usize),
        xml: XmlInput,
    ) -> Self {
        Self {
            source,
            locations,
            per_resource,
            remaining: AtomicUsize::new(remaining),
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
            ..Self::new(source, UriTypeSet::NONE, (0, 0), xml)
        }
    }

    /// The octets the stylesheet's reads took.
    pub(crate) fn taken(&self) -> usize {
        self.taken.load(Ordering::Acquire)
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
        let budget = XmlParseWorkBudget::within(self.parse_maximum, offered);
        // The check's storage passes over the text are parser work too. The
        // parser charge comes first and takes the text's length, so the passes
        // get what that leaves; a text longer than the offer is refused by
        // that charge before any pass runs, so nothing left is the bound.
        let passes = offered.saturating_sub(xml.len());
        let memory = Memory::new(Arc::new(MemoryAccount::new(limits.owned_bytes, passes)));
        let checked = self.check_xml(xml, &budget, &memory);
        // Only admitted work is spent: a refused charge ends the local
        // allowance but takes nothing. The lexical check resolves no xml:base;
        // the engine's parse does. A sum past the largest count stops there,
        // which is past any remainder and refused as such.
        let spent = budget.admitted().saturating_add(memory.work_used());
        let usage = ParseUsage {
            parse_work_bytes: spent.min(offered),
            xml_base_bytes: 0,
        };
        // Parser charges made while the passes ran can take the sum past the
        // offer, as can a pass refused for what the charge left it.
        let past = || Error::Budget {
            kind: crate::xslt::BudgetKind::ParseWorkBytes,
            limit: offered,
            // At least one past the offer, the most a count can say at the top.
            actual: spent.max(offered.saturating_add(1)),
        };
        let checked = match checked {
            Ok(()) if spent > offered => {
                return Reported {
                    outcome: Err(past()),
                    usage,
                };
            }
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
                // what its maximum exceeds the offered remainder by.
                actual: actual - (self.parse_maximum - offered),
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
        let most = self
            .per_resource
            .min(self.remaining.load(Ordering::Acquire));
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
            // which holds the octets it transferred.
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
