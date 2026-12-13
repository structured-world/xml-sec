//! The engine's resolver over a caller's [`StylesheetResources`].

use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::super::stylesheet::{
    StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
};
use structured_asn1::memory::{Memory, MemoryAccount};

use super::super::TransformScratch;
use crate::document::{DocumentParseSettings, XmlDocumentError, XmlParseWorkBudget};
use crate::xmldsig::{ExternalUriLocation, TransformError, UriClass, UriTypeSet};
use crate::xslt::{
    AccessDenialReason, Error, ResolvePurpose, ResolveRequest, ResolvedResource, Resolver,
    ResourceAccess, ResourceIdentity,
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

/// How the operation reads a resource as XML: its parse settings, what
/// remains of its parse work, of which the reads take what they scan, and
/// the XSLT workspace that bounds what checking one holds.
#[derive(Clone, Copy)]
pub(crate) struct XmlInput {
    pub(crate) settings: DocumentParseSettings,
    pub(crate) maximum: usize,
    pub(crate) remaining: usize,
    pub(crate) workspace: usize,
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
    /// What the stage of the transform reading now has of the workspace.
    workspace: AtomicUsize,
    /// The operation's XML parse settings.
    xml: DocumentParseSettings,
    /// The operation's whole parse work, for its refusals.
    parse_maximum: usize,
    /// What remains of the operation's parse work.
    parse_remaining: AtomicUsize,
    /// The parse work the reads took, settled into the operation's budget.
    parse_taken: AtomicUsize,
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
            workspace: AtomicUsize::new(xml.workspace),
            xml: xml.settings,
            parse_maximum: xml.maximum,
            parse_remaining: AtomicUsize::new(xml.remaining),
            parse_taken: AtomicUsize::new(0),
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

    /// What the operation can still read of every resource together.
    pub(crate) fn remaining(&self) -> usize {
        self.remaining.load(Ordering::Acquire)
    }

    /// The octets the stylesheet's reads took.
    pub(crate) fn taken(&self) -> usize {
        self.taken.load(Ordering::Acquire)
    }

    /// The parse work the stylesheet's reads took.
    pub(crate) fn parse_taken(&self) -> usize {
        self.parse_taken.load(Ordering::Acquire)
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

    /// Bounds what checking a resource may hold to `bytes`, what the stage
    /// of the transform reading it still has of the XSLT workspace.
    pub(crate) fn bound_workspace(&self, bytes: usize) {
        self.workspace.store(bytes, Ordering::Release);
    }

    /// Reads `bytes` as XML input of the operation before the engine parses
    /// them: decoded and scanned under its parse settings, its allowance for
    /// internal DTDs included, with both passes charged to its parse work
    /// and their storage held within the stage's workspace, refused before
    /// it is allocated. The engine reports its own parse of the resource.
    fn check_xml(&self, bytes: &[u8]) -> Result<(), TransformError> {
        let before = self.parse_remaining.load(Ordering::Acquire);
        let budget = XmlParseWorkBudget::within(self.parse_maximum, before);
        let memory = Memory::new(Arc::new(MemoryAccount::new(
            self.workspace.load(Ordering::Acquire),
            usize::MAX,
        )));
        let checked = self.scan(bytes, &budget, &memory);
        // The engine reads on the calling thread, one resource at a time.
        let used = before - budget.remaining();
        self.parse_remaining.fetch_sub(used, Ordering::AcqRel);
        self.parse_taken.fetch_add(used, Ordering::AcqRel);
        checked
    }

    /// The decoding and lexical passes of [`Self::check_xml`].
    fn scan(
        &self,
        bytes: &[u8],
        budget: &XmlParseWorkBudget,
        memory: &Memory,
    ) -> Result<(), TransformError> {
        let settings = self.xml;
        let xml_error = |error| super::super::map_transform_xml_parse_error(error, settings);
        if bytes.len() > settings.max_bytes {
            return Err(xml_error(XmlDocumentError::DocumentTooLarge {
                maximum: settings.max_bytes,
                actual: bytes.len(),
            }));
        }
        // Decoding is a pass over the octets.
        budget.charge_policy(bytes.len())?;
        let decoded = crate::xml_input_shared::decode_xml_in(
            bytes,
            settings.max_bytes,
            |_, _| Ok(()),
            &crate::encoding::AccountedDecoder(memory),
        )
        .map_err(<crate::c14n::scratch::Accounted<'_, Memory> as TransformScratch>::decode_error)?;
        let text: &str = decoded.as_ref();
        // The engine expands an internal DTD's entities and applies its
        // attribute defaults, so a declaration follows the operation's XML
        // input policy, as in the transform's input.
        if !settings.allow_dtd && super::declares_document_type(text) {
            return Err(xml_error(XmlDocumentError::Parse(
                crate::xml::dom::ParseError::DtdDetected,
            )));
        }
        crate::document::preflight_xml_limits(
            text,
            settings,
            budget,
            crate::xml::dom::storage::Accounted(memory),
        )
        .map_err(xml_error)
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
        let (bytes, read) = match self.source.read(&uri, purpose, most) {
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
        let Some(bytes) = bytes else {
            return Err(Error::ResourceNotFound { uri });
        };
        if let Err(error) = self.check_xml(&bytes) {
            if let Ok(mut held) = self.xml_refusal.lock() {
                held.get_or_insert(error);
            }
            self.refuse(XML);
            return Err(denied());
        }
        Ok(ResolvedResource {
            canonical_uri: uri.clone(),
            identity: ResourceIdentity(uri),
            bytes,
            media_type: None,
            encoding: None,
        })
    }
}
