//! The record of a list, read from the document its signature was verified in.

use alloc::boxed::Box;

use structured_asn1::memory::{Memory, MemoryError, OwnedText, OwnedVec, Work};
use structured_xades::binary::OwnedBinaryXml;
use structured_xades::reference::{LexicalSource, VisitError};
use structured_xades::scalar::{TextValue, TextXml};
use structured_xades::trusted_list::qualification::{
    self, Assertion, IdentifierValue, Predicate, ProjectionError, Set,
};
use structured_xades::trusted_list::{self, Attribute, Element, Fact, Value};
use structured_xades::xml::{Access, AccessError, Name, Xml};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::error::account_refusal;
use xml_sec::xmldsig::VerifiedSession;
use xml_sec_xades::Document;

use super::{Condition, Identity, Pointer, Provider, Qualification, Service, State, Takeover};
use crate::Cause;
use crate::temporal::Instant;

/// What the list says, without where it comes from.
#[derive(Debug)]
pub(crate) struct Content {
    pub(crate) edition: u64,
    pub(crate) sequence_number: u64,
    pub(crate) list_type: OwnedText,
    pub(crate) territory: Option<OwnedText>,
    /// Where the scheme informs about itself, in the order of the list.
    pub(crate) information_uris: OwnedVec<OwnedText>,
    pub(crate) issued: Instant,
    pub(crate) next_update: Option<Instant>,
    pub(crate) pointers: OwnedVec<Pointer>,
    pub(crate) providers: OwnedVec<Provider>,
}

/// Why there is no record.
#[derive(Debug)]
pub(crate) enum Fault {
    Resource(MemoryError),
    /// The signature does not cover the whole list.
    Uncovered,
    /// It is no list of TS 119 612.
    Malformed,
    /// A critical extension is not understood.
    Critical,
    /// A value does not read.
    Unreadable(Cause),
}

impl From<MemoryError> for Fault {
    fn from(refusal: MemoryError) -> Self {
        Self::Resource(refusal)
    }
}

impl From<xml_sec_xades::Error> for Fault {
    fn from(error: xml_sec_xades::Error) -> Self {
        match account_refusal(&error) {
            Some(refusal) => Self::Resource(refusal),
            None => Self::Unreadable(Box::new(error)),
        }
    }
}

impl From<AccessError<xml_sec_xades::Error, NodeIdentity>> for Fault {
    fn from(error: AccessError<xml_sec_xades::Error, NodeIdentity>) -> Self {
        match error {
            AccessError::Xml(error) => error.into(),
            AccessError::Resource { cause, .. } => cause.into(),
            AccessError::Changed { .. } => xml_sec_xades::Error::Changed.into(),
        }
    }
}

impl From<ProjectionError> for Fault {
    fn from(error: ProjectionError) -> Self {
        match error {
            ProjectionError::Resource(refusal) => refusal.into(),
            ProjectionError::Identifier(error) => match account_refusal(&error) {
                Some(refusal) => refusal.into(),
                None => Self::Unreadable(Box::new(error)),
            },
            ProjectionError::Structure => Self::Malformed,
        }
    }
}

impl<V: Into<Fault>> From<trusted_list::Error<xml_sec_xades::Error, NodeIdentity, V>> for Fault {
    fn from(error: trusted_list::Error<xml_sec_xades::Error, NodeIdentity, V>) -> Self {
        match error {
            trusted_list::Error::Access(error) => error.into(),
            trusted_list::Error::Uncovered(_) => Self::Uncovered,
            trusted_list::Error::Visitor(error) => error.into(),
            // `Malformed`, `Depth`, and no more is known of what is added.
            _ => Self::Malformed,
        }
    }
}

/// Read the list `signature` covers in the document of `session`. The record
/// is what its signer says, not yet that the signer may say it.
pub(crate) fn read<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<Content, Fault> {
    let document = Document::new(session).with_list_signature(signature);
    let work = session.execution();
    let access = Access::new(&document, document.snapshot(), work);
    let root = session.view().root_element();
    let mut reading = Reading::new(&document, &access);
    trusted_list::read(&access, root, |fact| reading.fact(&fact))?;
    reading.settle_extension()?;
    if reading.qualified {
        reading.qualifications(root)?;
    }
    reading.finish()
}

/// Which part of the list the current element is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Scheme,
    Pointer,
    Service,
}

/// A state whose mandatory fields have not all been read.
struct Draft {
    source: NodeIdentity,
    current: bool,
    service_type: Option<OwnedText>,
    names: OwnedVec<OwnedText>,
    identities: OwnedVec<Identity>,
    status: Option<OwnedText>,
}

/// The extension being read.
struct Extension {
    node: NodeIdentity,
    critical: bool,
    understood: bool,
}

struct Reading<'r, 'a, 's, 'view, 'scope, 'inputs, W: Work> {
    document: &'r Document<'s, 'view, 'scope, 'inputs, W>,
    access: &'r Access<'a, Document<'s, 'view, 'scope, 'inputs, W>, W>,
    memory: &'r Memory,
    edition: Option<u64>,
    sequence_number: Option<u64>,
    list_type: Option<OwnedText>,
    territory: Option<OwnedText>,
    information_uris: OwnedVec<OwnedText>,
    issued: Option<Instant>,
    next_update: Option<Instant>,
    pointers: OwnedVec<Pointer>,
    providers: OwnedVec<Provider>,
    scheme: Option<NodeIdentity>,
    part: Part,
    /// The element the next `Name` or `URI` belongs to.
    container: Element,
    draft: Option<Draft>,
    extension: Option<Extension>,
    qualified: bool,
    /// The element of every state, in the order of the document, with the
    /// positions of its provider, service and state.
    sources: OwnedVec<(NodeIdentity, [usize; 3])>,
}

impl<'r, 'a, 's, 'view, 'scope, 'inputs, W: Work> Reading<'r, 'a, 's, 'view, 'scope, 'inputs, W> {
    fn new(
        document: &'r Document<'s, 'view, 'scope, 'inputs, W>,
        access: &'r Access<'a, Document<'s, 'view, 'scope, 'inputs, W>, W>,
    ) -> Self {
        let memory = document.session().execution().memory();
        Self {
            document,
            access,
            memory,
            edition: None,
            sequence_number: None,
            list_type: None,
            territory: None,
            information_uris: memory.vector(),
            issued: None,
            next_update: None,
            pointers: memory.vector(),
            providers: memory.vector(),
            scheme: None,
            part: Part::Scheme,
            container: Element::TrustServiceStatusList,
            draft: None,
            extension: None,
            qualified: false,
            sources: memory.vector(),
        }
    }

    fn fact(&mut self, fact: &Fact<'_, NodeIdentity, DocumentIdentity, u64>) -> Result<(), Fault> {
        let node = fact.location.node;
        match fact.value {
            Value::Element(element) => self.element(element, node, fact.parent),
            Value::Text { element, lexical } => self.text(element, lexical, node, fact.parent),
            Value::Attribute {
                attribute: Attribute::Critical,
                lexical,
                ..
            } => {
                let critical = matches!(self.trimmed(lexical)?, "true" | "1");
                if let Some(extension) = &mut self.extension {
                    extension.critical = critical;
                }
                Ok(())
            }
            // Within a criterion it is an unknown condition, which the
            // qualification keeps; directly in an extension it is a part that
            // is not understood.
            Value::Opaque(_) => match &self.extension {
                Some(extension) if extension.critical && fact.parent == Some(extension.node) => {
                    Err(Fault::Critical)
                }
                _ => Ok(()),
            },
            // Languages, tags and the attributes the qualifications read.
            _ => Ok(()),
        }
    }

    /// TS 119 612 V2.4.1 §5.3.17: a list with a critical extension that is not
    /// recognized is rejected. One without content says nothing recognized.
    fn settle_extension(&mut self) -> Result<(), Fault> {
        match self.extension.take() {
            Some(extension) if extension.critical && !extension.understood => Err(Fault::Critical),
            _ => Ok(()),
        }
    }

    fn element(
        &mut self,
        element: Element,
        node: NodeIdentity,
        parent: Option<NodeIdentity>,
    ) -> Result<(), Fault> {
        match element {
            Element::Name | Element::Uri => return Ok(()),
            Element::SchemeInformation => self.scheme = Some(node),
            Element::OtherTslPointer => {
                self.part = Part::Pointer;
                self.pointers.try_push(Pointer {
                    location: OwnedText::try_from_str("", self.memory)?,
                    territory: None,
                    list_type: None,
                    media_type: None,
                    certificates: self.memory.vector(),
                })?;
            }
            Element::OtherInformation if self.part == Part::Pointer => {
                self.qualify_pointer(node)?;
            }
            Element::SchemeExtensions => self.part = Part::Scheme,
            Element::TrustServiceProvider => {
                self.part = Part::Scheme;
                self.providers.try_push(Provider {
                    names: self.memory.vector(),
                    trade_names: self.memory.vector(),
                    services: self.memory.vector(),
                })?;
            }
            Element::ServiceInformation | Element::ServiceHistoryInstance => {
                self.part = Part::Service;
                self.draft = Some(Draft {
                    source: node,
                    current: element == Element::ServiceInformation,
                    service_type: None,
                    names: self.memory.vector(),
                    identities: self.memory.vector(),
                    status: None,
                });
            }
            Element::KeyValue | Element::OtherIdentity => self.identity(Identity::Uninterpreted)?,
            Element::Extension => {
                self.settle_extension()?;
                self.extension = Some(Extension {
                    node,
                    critical: false,
                    understood: false,
                });
            }
            Element::Qualifications
            | Element::AdditionalServiceInformation
            | Element::TakenOverBy
            | Element::ExpiredCertsRevocationInfo => {
                // TS 119 612 V2.4.1 §5.5.9 defines them for services alone.
                if let Some(extension) = &mut self.extension
                    && parent == Some(extension.node)
                {
                    extension.understood = self.part == Part::Service;
                }
                // Elsewhere they say nothing, and the projection fails at them,
                // also in a list whose services have some (#666).
                self.qualified |= element == Element::Qualifications && self.part == Part::Service;
                if element == Element::TakenOverBy && self.part == Part::Service {
                    let takeover = Takeover {
                        information: OwnedText::try_from_str("", self.memory)?,
                        provider_names: self.memory.vector(),
                        operator_names: self.memory.vector(),
                        territory: None,
                    };
                    self.last_state()?.taken_over_by = Some(takeover);
                }
            }
            _ => {}
        }
        self.container = element;
        Ok(())
    }

    fn text(
        &mut self,
        element: Element,
        lexical: &str,
        node: NodeIdentity,
        parent: Option<NodeIdentity>,
    ) -> Result<(), Fault> {
        match element {
            Element::Version => self.edition = Some(self.number(lexical)?),
            Element::SequenceNumber => self.sequence_number = Some(self.number(lexical)?),
            Element::ListType => self.list_type = Some(self.owned(lexical)?),
            // A service that was taken over names a territory too.
            Element::SchemeTerritory if parent == self.scheme => {
                self.territory = Some(self.owned(lexical)?);
            }
            Element::ListIssueDateTime => self.issued = Some(self.instant(node)?),
            Element::DateTime => self.next_update = Some(self.instant(node)?),
            Element::TslLocation => {
                let location = self.owned(lexical)?;
                self.pointer()?.location = location;
            }
            Element::X509Certificate => {
                let certificate = self.octets(node)?;
                if self.part == Part::Pointer {
                    self.pointer()?.certificates.try_push(certificate)?;
                } else {
                    self.identity(Identity::Certificate(certificate))?;
                }
            }
            Element::X509SubjectName => {
                let name = self.owned(lexical)?;
                self.identity(Identity::SubjectName(name))?;
            }
            Element::X509Ski => {
                let identifier = self.octets(node)?;
                self.identity(Identity::SubjectKeyIdentifier(identifier))?;
            }
            Element::ServiceTypeIdentifier => {
                let service_type = self.owned(lexical)?;
                self.draft()?.service_type = Some(service_type);
            }
            Element::ServiceStatus => {
                let status = self.owned(lexical)?;
                self.draft()?.status = Some(status);
            }
            Element::StatusStartingTime => self.state(node)?,
            Element::Name => self.name(lexical)?,
            Element::Uri if self.container == Element::SchemeInformationUri => {
                let uri = self.owned(lexical)?;
                self.information_uris.try_push(uri)?;
            }
            Element::Uri
                if self.container == Element::AdditionalServiceInformation
                    && self.part == Part::Service =>
            {
                let uri = self.owned(lexical)?;
                self.last_state()?.additional_information.try_push(uri)?;
            }
            _ if self.part == Part::Service => self.extension_text(element, lexical, node)?,
            _ => {}
        }
        Ok(())
    }

    /// The extensions of a service that are plain values.
    fn extension_text(
        &mut self,
        element: Element,
        lexical: &str,
        node: NodeIdentity,
    ) -> Result<(), Fault> {
        match element {
            Element::ExpiredCertsRevocationInfo => {
                let since = self.instant(node)?;
                self.last_state()?.expired_certificates_since = Some(since);
            }
            Element::TakeoverUri => {
                let information = self.owned(lexical)?;
                self.takeover()?.information = information;
            }
            Element::SchemeTerritory => {
                let territory = self.owned(lexical)?;
                self.takeover()?.territory = Some(territory);
            }
            _ => {}
        }
        Ok(())
    }

    fn name(&mut self, lexical: &str) -> Result<(), Fault> {
        match self.container {
            Element::ProviderName => {
                let name = self.owned(lexical)?;
                self.provider()?.names.try_push(name)?;
            }
            Element::ProviderTradeName => {
                let name = self.owned(lexical)?;
                self.provider()?.trade_names.try_push(name)?;
            }
            Element::ServiceName => {
                let name = self.owned(lexical)?;
                self.draft()?.names.try_push(name)?;
            }
            Element::TakeoverProviderName => {
                let name = self.owned(lexical)?;
                self.takeover()?.provider_names.try_push(name)?;
            }
            Element::SchemeOperatorName if self.part == Part::Service => {
                let name = self.owned(lexical)?;
                self.takeover()?.operator_names.try_push(name)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// An identity of the service being read. Those of a pointer are only its
    /// signers' certificates, whatever else names the same signers.
    fn identity(&mut self, identity: Identity) -> Result<(), Fault> {
        if self.part == Part::Service {
            self.draft()?.identities.try_push(identity)?;
        }
        Ok(())
    }

    /// The mandatory fields end with the start of the state; what follows are
    /// its extensions.
    fn state(&mut self, node: NodeIdentity) -> Result<(), Fault> {
        let since = self.instant(node)?;
        let Some(Draft {
            source,
            current,
            service_type: Some(service_type),
            names,
            identities,
            status: Some(status),
        }) = self.draft.take()
        else {
            return Err(Fault::Malformed);
        };
        let state = State {
            service_type,
            names,
            identities,
            status,
            since,
            additional_information: self.memory.vector(),
            qualifications: self.memory.vector(),
            expired_certificates_since: None,
            taken_over_by: None,
        };
        let memory = self.memory;
        let provider = self.providers.len();
        let services = &mut self.provider()?.services;
        if current {
            services.try_push(Service {
                states: memory.vector(),
            })?;
        }
        let service = services.len();
        let history = &mut services.last_mut().ok_or(Fault::Malformed)?.states;
        history.try_push(state)?;
        let position = [provider - 1, service - 1, history.len() - 1];
        self.sources.try_push((source, position))?;
        Ok(())
    }

    /// The qualifiers of the pointer (TS 119 612 §5.3.13), one or more in each
    /// `OtherInformation`, whose content the list schema leaves open.
    fn qualify_pointer(&mut self, node: NodeIdentity) -> Result<(), Fault> {
        const MEDIA_TYPE: Name<'static> = Name {
            namespace: "http://uri.etsi.org/02231/v2/additionaltypes#",
            local: "MimeType",
        };
        let mut next = self.access.first_child(node)?;
        while let Some(child) = next {
            if self
                .access
                .has_name(child, Element::SchemeTerritory.name())?
            {
                self.pointer()?.territory = self.content(child)?;
            } else if self.access.has_name(child, Element::ListType.name())? {
                self.pointer()?.list_type = self.content(child)?;
            } else if self.access.has_name(child, MEDIA_TYPE)? {
                self.pointer()?.media_type = self.content(child)?;
            }
            next = self.access.next_sibling(node, child)?;
        }
        Ok(())
    }

    /// The simple content of `node`, if that is what it has.
    fn content(&self, node: NodeIdentity) -> Result<Option<OwnedText>, Fault> {
        let read = self.document.with_text(
            self.access.snapshot(),
            node,
            LexicalSource::SimpleContent,
            self.access.execution(),
            |text| match text {
                TextValue::Present(text) => self.owned(text).map(Some),
                TextValue::Absent | TextValue::ComplexContent => Ok(None),
            },
        );
        read.map_err(|error| match error {
            VisitError::Processing(error) => error.into(),
            VisitError::Visitor(fault) => fault,
        })
    }

    /// The qualifications, which the shared reader builds from a second pass
    /// over the same list, each for the state its extension belongs to.
    fn qualifications(&mut self, root: NodeIdentity) -> Result<(), Fault> {
        let work = self.access.execution();
        let mut sources = self.sources.iter();
        let mut at = sources.next();
        for read in qualification::read(self.access, root)? {
            // Both are in the order of the document.
            while at.is_some_and(|(source, _)| *source != read.service.node) {
                work.charge_work(1)?;
                at = sources.next();
            }
            let Some((_, [provider, service, state])) = at else {
                return Err(Fault::Malformed);
            };
            let mut qualifiers = self.memory.vector();
            for qualifier in read.qualifiers {
                qualifiers.try_push(qualifier.uri)?;
            }
            let mut conditions = self.memory.vector();
            for condition in read.conditions {
                conditions.try_push(self.condition(condition.predicate)?)?;
            }
            self.providers[*provider].services[*service].states[*state]
                .qualifications
                .try_push(Qualification {
                    critical: read.critical,
                    qualifiers,
                    conditions,
                })?;
        }
        Ok(())
    }

    fn condition<X: Xml>(&self, predicate: Predicate<X, W>) -> Result<Condition, Fault> {
        Ok(match predicate {
            Predicate::List {
                assertion,
                children,
            } => {
                let children = children.into_owned();
                match assertion {
                    Assertion::All => Condition::All(children),
                    Assertion::AtLeastOne => Condition::AtLeastOne(children),
                    Assertion::None => Condition::None(children),
                }
            }
            Predicate::KeyUsage {
                required,
                forbidden,
            } => Condition::KeyUsage {
                required,
                forbidden,
            },
            Predicate::Identifiers { kind, values } => {
                let mut identifiers = self.memory.vector();
                for identifier in values {
                    match identifier.value {
                        IdentifierValue::Oid(oid) => identifiers.try_push(oid)?,
                        // All of them are required, and this one never is met.
                        IdentifierValue::Unsupported(_) => return Ok(Condition::Unknown),
                    }
                }
                match kind {
                    Set::Policy => Condition::Policies(identifiers),
                    Set::ExtendedKeyUsage => Condition::ExtendedKeyUsage(identifiers),
                    Set::SubjectDnAttribute => Condition::SubjectAttributes(identifiers),
                }
            }
            Predicate::Unknown => Condition::Unknown,
        })
    }

    fn finish(self) -> Result<Content, Fault> {
        let (Some(edition), Some(sequence_number), Some(list_type), Some(issued)) = (
            self.edition,
            self.sequence_number,
            self.list_type,
            self.issued,
        ) else {
            return Err(Fault::Malformed);
        };
        Ok(Content {
            edition,
            sequence_number,
            list_type,
            territory: self.territory,
            information_uris: self.information_uris,
            issued,
            next_update: self.next_update,
            pointers: self.pointers,
            providers: self.providers,
        })
    }

    fn pointer(&mut self) -> Result<&mut Pointer, Fault> {
        self.pointers.last_mut().ok_or(Fault::Malformed)
    }

    fn provider(&mut self) -> Result<&mut Provider, Fault> {
        self.providers.last_mut().ok_or(Fault::Malformed)
    }

    fn draft(&mut self) -> Result<&mut Draft, Fault> {
        self.draft.as_mut().ok_or(Fault::Malformed)
    }

    fn last_state(&mut self) -> Result<&mut State, Fault> {
        let service = self.provider()?.services.last_mut();
        let state = service.and_then(|service| service.states.last_mut());
        state.ok_or(Fault::Malformed)
    }

    fn takeover(&mut self) -> Result<&mut Takeover, Fault> {
        let takeover = self.last_state()?.taken_over_by.as_mut();
        takeover.ok_or(Fault::Malformed)
    }

    /// `text` without the white space around it, which the schema types of the
    /// list collapse.
    fn trimmed<'t>(&self, text: &'t str) -> Result<&'t str, MemoryError> {
        self.access.execution().charge_work(text.len() as u64)?;
        Ok(text.trim_matches([' ', '\t', '\r', '\n']))
    }

    fn owned(&self, text: &str) -> Result<OwnedText, Fault> {
        Ok(OwnedText::try_from_str(self.trimmed(text)?, self.memory)?)
    }

    fn number(&self, text: &str) -> Result<u64, Fault> {
        self.trimmed(text)?.parse().map_err(|_| Fault::Malformed)
    }

    fn octets(&self, node: NodeIdentity) -> Result<OwnedVec<u8>, Fault> {
        let (snapshot, work) = (self.access.snapshot(), self.access.execution());
        Ok(self.document.decode_owned(snapshot, node, work)?)
    }

    /// TS 119 612 §5.1.3 writes every time in UTC; one without a timezone is
    /// no instant.
    fn instant(&self, node: NodeIdentity) -> Result<Instant, Fault> {
        let instant = self.document.instant(node, self.access.execution())?;
        instant.ok_or(Fault::Malformed)
    }
}
