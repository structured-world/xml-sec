//! The qualifying properties a decision rests on, in whichever vocabulary the
//! signature uses and the policy admits.
//!
//! EN 319 102-1 V1.4.1 §5.2.2 checks the base format of a signature; whether
//! it conforms to a baseline profile is another question. So a signature that
//! lacks what only a profile requires, such as `KeyInfo` or a
//! `DataObjectFormat` for every reference, still has its signed certificate
//! references honoured and its timestamps read.

use super::signer::Identified;
use super::unread::Unread;
use crate::basic::ValidationError;
use crate::fault::{is_reference_unusable, is_unreadable};
use crate::ts101903::{Ts101903Error, admits, ts101903_signature};
use crate::{Document, Error};
use alloc::boxed::Box;
use structured_asn1::Reader;
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_ltv::validation::{Element, Elements};
use structured_pkix::Certificate;
use structured_pkix::crl::CertificateList;
use structured_pkix::ocsp::{BasicResponse, Response};
use structured_xades::binary::Located;
use structured_xades::binding::{self, Selected, SignatureXml as _};
use structured_xades::certificate::{self, Agreement};
use structured_xades::container::{self, ContainerError, Syntax};
use structured_xades::counter::Binding;
use structured_xades::extended;
use structured_xades::legacy::{self, CertificateMatch, Profile, SignerCertificate, SignerError};
use structured_xades::material::{self, Entry, Material, Value};
use structured_xades::prepare;
use structured_xades::properties::{self, ClaimedTimeBinding, ClaimedTimeError, DataObjectRole};
use structured_xades::timestamp::XADES_141;
use structured_xades::xml::{Access, ChildError, Name, Node, Xml as _};
use structured_xades::{commitment, format, role};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::xmldsig::VerifiedSession;

pub(super) type Doc<'a, 'v, 's, 'i, W> = Document<'a, 'v, 's, 'i, W>;
pub(super) type DocAccess<'x, 'a, 'v, 's, 'i, W> = Access<'x, Doc<'a, 'v, 's, 'i, W>, W>;

/// The signed properties of one signature, bound to it.
pub(super) enum Signed<'a, 'v, 's, 'i, W: Work> {
    /// EN 319 132-1.
    Current {
        bound: Selected<Doc<'a, 'v, 's, 'i, W>>,
        signed: properties::Reading<Doc<'a, 'v, 's, 'i, W>>,
        references: certificate::Catalogue<Doc<'a, 'v, 's, 'i, W>>,
    },
    /// ETSI TS 101 903 V1.1.1 or V1.2.2, or the TS 103 171 profile of V1.3.2.
    Historical(legacy::Prepared<Doc<'a, 'v, 's, 'i, W>>),
}

pub(super) fn unprepared(error: prepare::Error<Error, NodeIdentity>) -> ValidationError {
    ValidationError::Prepare(Box::new(error))
}

pub(super) fn historical(error: Ts101903Error) -> ValidationError {
    ValidationError::Ts101903(Box::new(error))
}

/// Whether `signature` says in its own `SignedInfo` that it signs properties
/// (EN 319 132-1 V1.3.1 §4.4.2 and ETSI TS 101 903 §6.3.1). The container and
/// its `Target` are not signed, so their absence does not deny it.
pub(super) fn declares_signed_properties<W: Work>(
    document: &Doc<'_, '_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<bool, Error> {
    let (snapshot, work) = (document.snapshot(), document.session().execution());
    for index in 0..document.reference_count(snapshot, signature, work)? {
        let declared = document.reference(snapshot, signature, index, work, |reference| {
            matches!(
                reference.kind,
                Some(
                    binding::SIGNED_PROPERTIES
                        | binding::SIGNED_PROPERTIES_122
                        | binding::SIGNED_PROPERTIES_111
                )
            )
        })?;
        if declared {
            return Ok(true);
        }
    }
    Ok(false)
}

impl<'a, 'v, 's, 'i, W: Work> Signed<'a, 'v, 's, 'i, W> {
    /// The signed properties of `signature`: none for a signature without
    /// them. The policy says which historical vocabularies are read at all;
    /// the properties' own names say which of those they use.
    pub(super) fn read(
        session: &VerifiedSession<'v, 's, 'i, W>,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        signature: NodeIdentity,
    ) -> Result<Option<Self>, ValidationError> {
        if ts101903_signature(session, access, signature)? {
            return Self::historical(access, signature, Profile::V122);
        }
        let admitted = |profile| admits(session.xades_syntax(), profile);
        match Self::current(access, signature) {
            Ok(None) if admitted(Profile::V111) => {
                Self::historical(access, signature, Profile::V111)
            }
            // The TS 103 171 profile has the names of EN 319 132-1's
            // namespace, and its `SigningCertificate` is what the current
            // reader refuses.
            Err(ValidationError::Prepare(error))
                if matches!(*error, prepare::Error::Property(_)) && admitted(Profile::PreEn) =>
            {
                // Out of its box, since another cause can take the place of
                // this one: no more than one is allocated at a time. The block
                // ends the box, which otherwise stays, empty, for the whole arm.
                let error = {
                    let boxed = error;
                    *boxed
                };
                match Self::historical(access, signature, Profile::PreEn) {
                    Err(other) if is_unreadable(&other) => {
                        drop(other);
                        Err(unprepared(error))
                    }
                    read => read,
                }
            }
            read => read,
        }
    }

    fn current(
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        signature: NodeIdentity,
    ) -> Result<Option<Self>, ValidationError> {
        let layout = match container::locate(access, signature) {
            Ok(layout) => layout,
            Err(error) if is_absent(&error) => return Ok(None),
            Err(error) => return Err(unprepared(prepare::Error::Container(error))),
        };
        let bound = binding::bind(access, &layout)
            .map_err(|error| unprepared(prepare::Error::Binding(error)))?;
        let property = |error| unprepared(prepare::Error::Property(error));
        let signed = properties::read(access, &bound).map_err(property)?;
        let references = certificate::read(access, &signed).map_err(property)?;
        Ok(Some(Self::Current {
            bound,
            signed,
            references,
        }))
    }

    fn historical(
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        signature: NodeIdentity,
        profile: Profile,
    ) -> Result<Option<Self>, ValidationError> {
        let layout = match legacy::locate(access, signature, profile) {
            Ok(layout) => layout,
            Err(error) if is_absent(&error) => return Ok(None),
            Err(error) => return Err(historical(Ts101903Error::Container(error))),
        };
        legacy::prepare(access, &layout)
            .map(|prepared| Some(Self::Historical(prepared)))
            .map_err(|error| historical(Ts101903Error::Properties(error)))
    }

    pub(super) fn bound(&self) -> &Selected<Doc<'a, 'v, 's, 'i, W>> {
        match self {
            Self::Current { bound, .. } => bound,
            Self::Historical(prepared) => prepared.binding(),
        }
    }

    /// The syntax they are written in.
    pub(super) fn syntax(&self) -> Syntax {
        self.bound().containers().syntax()
    }

    /// How many signed references name a certificate. A historical signature
    /// that protects its whole `KeyInfo` instead has none.
    pub(super) fn references(&self) -> usize {
        match self {
            Self::Current { references, .. } => references.entries().len(),
            Self::Historical(prepared) => match prepared.signer() {
                SignerCertificate::References(references) => references.entries().len(),
                SignerCertificate::KeyInfo { .. } => 0,
            },
        }
    }

    /// Whether the signed reference `index` names the certificate of `signer`
    /// by its digest. A reference that does not read, or whose digest the
    /// policy refuses, names none.
    pub(super) fn names(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        index: usize,
        Identified { certificate, key }: Identified<'_>,
        memory: &Memory,
    ) -> Result<bool, ValidationError> {
        let failed = match self {
            Self::Current { references, .. } => {
                match certificate::compare(
                    document,
                    references,
                    index,
                    certificate,
                    document,
                    memory,
                ) {
                    Ok(agreement) => return Ok(agreement == Agreement::Matches),
                    Err(error) => error,
                }
            }
            Self::Historical(prepared) => {
                let SignerCertificate::References(references) = prepared.signer() else {
                    return Ok(false);
                };
                match legacy::check_signer(document, prepared, certificate, key, document, memory) {
                    Ok(checked) => {
                        return Ok(matches!(checked.certificate, CertificateMatch::Digest(node)
                            if references.entries()[index].node() == node));
                    }
                    Err(SignerError::Digest(error)) => error,
                    Err(error) => return Err(historical(Ts101903Error::Signer(error))),
                }
            }
        };
        if is_reference_unusable(&failed) {
            return Ok(false);
        }
        Err(ValidationError::Certificate(Box::new(
            certificate::CheckError::Digest(failed),
        )))
    }

    /// The element of the signed claim of the signing time.
    pub(super) fn time(
        &self,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
    ) -> Result<Option<NodeIdentity>, ValidationError> {
        let signed = match self {
            Self::Current { signed, .. } => signed,
            Self::Historical(prepared) => {
                return Ok(prepared
                    .signed()
                    .iter()
                    .find(|property| property.name == "SigningTime")
                    .map(|property| property.node));
            }
        };
        match properties::check_time(signed, access) {
            Ok(ClaimedTimeBinding::Bound(time)) => Ok(Some(time.node())),
            Ok(ClaimedTimeBinding::Unproven { .. }) => Ok(None),
            Err(ClaimedTimeError::Foreign { .. }) => Err(Error::Changed.into()),
            Err(ClaimedTimeError::Access(cause)) => Err(unprepared(prepare::Error::Access(cause))),
        }
    }

    /// The signed elements whose own checks held, for the caller's element
    /// constraints (§5.2.8.4). A signature policy is not among them: nothing
    /// here processes one. The historical grammars give the data objects of a
    /// format or commitment no check, so those attest neither.
    pub(super) fn elements(
        &self,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        enclosing: Option<&Binding<Doc<'a, 'v, 's, 'i, W>>>,
    ) -> Result<Elements, ValidationError> {
        let property = |error| unprepared(prepare::Error::Property(error));
        let mut elements = Elements::NONE;
        let mut add = |held, element| {
            if held {
                elements = elements.with(element);
            }
        };
        // An identified signer is one a reference names, when there is one.
        add(self.references() != 0, Element::SigningCertificate);
        match self {
            Self::Historical(prepared) => {
                let place = "SignatureProductionPlace";
                add(
                    prepared.signed().iter().any(|entry| entry.name == place),
                    Element::SignerLocation,
                );
                let roles = prepared.roles(access).map(|roles| roles.is_some());
                add(held(roles.map_err(property))?, Element::SignerAttributes);
            }
            Self::Current { bound, signed, .. } => {
                add(signed.place().is_some(), Element::SignerLocation);
                let roles = role::read(access, signed).map(|roles| roles.is_some());
                add(held(roles.map_err(property))?, Element::SignerAttributes);
                let formats = format::check_references(access, bound, signed, enclosing)
                    .map(|formats| !formats.is_empty())
                    .map_err(|error| unprepared(prepare::Error::Format(error)));
                add(held(formats)?, Element::ContentType);
                add(
                    held(commits(access, bound, signed))?,
                    Element::CommitmentType,
                );
            }
        }
        Ok(elements)
    }

    /// Add to `sources` the certificates and revocation data the signature's
    /// own unsigned properties embed, decoded and not yet parsed, and to
    /// `unread` each property or value that does not read.
    pub(super) fn embedded(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        reader: &Reader<'_>,
        sources: &mut Sources<'a, 'v, 's, 'i, W>,
        unread: &mut Unread,
    ) -> Result<(), ValidationError> {
        let mut found = Embedded { sources, unread };
        let layout = self.bound().containers();
        let Some(unsigned) = layout.unsigned() else {
            return Ok(());
        };
        let namespace = layout.syntax().namespace();
        let local = "UnsignedSignatureProperties";
        let group = grouped(access, unsigned, Name { namespace, local })?;
        found.leave_out_text(&group)?;
        for node in group.properties {
            let mut values = false;
            for local in VALUES {
                values = values || named(access, node, Name { namespace, local })?;
            }
            if values {
                let catalogue = match self {
                    Self::Current { .. } => material::read(access, node),
                    Self::Historical(prepared) => prepared.values(access, node),
                };
                found.add(document, node, catalogue, reader)?;
                continue;
            }
            let mut container = false;
            for local in CONTAINERS {
                let namespace = XADES_141;
                container = container || named(access, node, Name { namespace, local })?;
            }
            if container {
                let mut group = Group::empty(access);
                group.add_children(access, node)?;
                found.leave_out_text(&group)?;
                for values in group.properties {
                    let catalogue = material::read(access, values);
                    found.add(document, values, catalogue, reader)?;
                }
            }
        }
        Ok(())
    }
}

/// The properties in the groups of one name, or in one container of them.
pub(super) struct Group {
    pub(super) properties: OwnedVec<NodeIdentity>,
    /// The character data between them, which a group does not have.
    texts: OwnedVec<NodeIdentity>,
}

impl Group {
    fn empty<W: Work>(access: &DocAccess<'_, '_, '_, '_, '_, W>) -> Self {
        let memory = access.execution().memory();
        Self {
            properties: memory.vector().into_owned(),
            texts: memory.vector().into_owned(),
        }
    }

    /// Add the children of `parent`. Text among them hides none: nothing signs
    /// an unsigned property, so anyone can put it there.
    fn add_children<W: Work>(
        &mut self,
        access: &DocAccess<'_, '_, '_, '_, '_, W>,
        parent: NodeIdentity,
    ) -> Result<(), ValidationError> {
        let accessed = |cause| unprepared(prepare::Error::Access(cause));
        let mut child = access.first_child(parent).map_err(accessed)?;
        while let Some(node) = child {
            child = access.next_sibling(parent, node).map_err(accessed)?;
            let is_element = access.inspect(node, |node| match node {
                Node::Element(_) => Some(true),
                // XML 1.0 (Fifth Edition) §2.3, production S.
                Node::Text(text) if !text.bytes().all(|byte| b" \t\r\n".contains(&byte)) => {
                    Some(false)
                }
                Node::Text(_) | Node::Other => None,
            });
            match is_element.map_err(accessed)? {
                Some(true) => self.properties.try_push(node).map_err(Error::from)?,
                Some(false) => self.texts.try_push(node).map_err(Error::from)?,
                None => {}
            }
        }
        Ok(())
    }
}

/// The properties in the children of `parent` named `group`.
pub(super) fn grouped<W: Work>(
    access: &DocAccess<'_, '_, '_, '_, '_, W>,
    parent: NodeIdentity,
    group: Name<'_>,
) -> Result<Group, ValidationError> {
    let mut found = Group::empty(access);
    let accessed = |cause| unprepared(prepare::Error::Access(cause));
    let mut next = access.first_child(parent).map_err(accessed)?;
    while let Some(candidate) = next {
        next = access.next_sibling(parent, candidate).map_err(accessed)?;
        if named(access, candidate, group)? {
            found.add_children(access, candidate)?;
        }
    }
    Ok(found)
}

/// The properties that hold encapsulated values (EN 319 132-1 V1.3.1 §5.4).
const VALUES: [&str; 4] = [
    "CertificateValues",
    "RevocationValues",
    "AttrAuthoritiesCertValues",
    "AttributeRevocationValues",
];

/// The properties that hold those properties again (§5.4.6, §5.5.1).
const CONTAINERS: [&str; 2] = ["TimeStampValidationData", "AnyValidationData"];

pub(super) type Sources<'a, 'v, 's, 'i, W> = OwnedVec<Material<Doc<'a, 'v, 's, 'i, W>>>;

struct Embedded<'f, 'a, 'v, 's, 'i, W: Work> {
    sources: &'f mut Sources<'a, 'v, 's, 'i, W>,
    unread: &'f mut Unread,
}

impl<'a, 'v, 's, 'i, W: Work> Embedded<'_, 'a, 'v, 's, 'i, W> {
    fn leave_out_text(&mut self, group: &Group) -> Result<(), ValidationError> {
        for &node in &group.texts {
            let error = child(ChildError::Text { node });
            self.unread.leave_out(node, error)?;
        }
        Ok(())
    }

    /// Add what `catalogue`, the values of the property `parent`, has.
    fn add(
        &mut self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        parent: NodeIdentity,
        catalogue: Result<
            extended::ValuesFor<Doc<'a, 'v, 's, 'i, W>>,
            properties::Error<Error, NodeIdentity>,
        >,
        reader: &Reader<'_>,
    ) -> Result<(), ValidationError> {
        let failed = |error| ValidationError::Material(Box::new(error));
        let catalogue = match catalogue {
            Ok(catalogue) => catalogue,
            Err(error) => {
                let error = failed(material::PipelineError::Property(error));
                return self.unread.leave_out(parent, error);
            }
        };
        for (index, entry) in catalogue.entries().iter().enumerate() {
            // The others are neither an X.509 certificate, a CRL nor an OCSP
            // response.
            let Entry::Encapsulated { node, .. } = *entry else {
                continue;
            };
            match material::retain_entry(document, &catalogue, index, reader) {
                Ok(Some(source)) => self.sources.try_push(source).map_err(Error::from)?,
                Ok(None) => {}
                Err(cause) => {
                    let location = structured_xades::binary::Location {
                        snapshot: catalogue.snapshot(),
                        node,
                    };
                    let error = material::PipelineError::Retain { location, cause };
                    self.unread.leave_out(node, failed(error))?;
                }
            }
        }
        Ok(())
    }
}

/// The embedded certificates and revocation data, each with its element.
pub(super) struct Values<'d> {
    pub(super) certificates: OwnedVec<(NodeIdentity, Certificate<'d>)>,
    pub(super) lists: OwnedVec<(NodeIdentity, CertificateList<'d>)>,
    pub(super) responses: OwnedVec<(NodeIdentity, BasicResponse<'d>)>,
}

impl<'d> Values<'d> {
    /// Parse each of `sources` that holds one value of its kind. An OCSP
    /// answer without a signed basic response states nothing.
    pub(super) fn parse(
        sources: &'d [material::Source<NodeIdentity, DocumentIdentity, u64>],
        reader: &Reader<'d>,
        memory: &Memory,
        unread: &mut Unread,
    ) -> Result<Self, ValidationError> {
        let failed =
            |cause| ValidationError::Material(Box::new(material::PipelineError::Parse(cause)));
        let (mut certificates, mut lists) = (memory.vector(), memory.vector());
        let mut responses = memory.vector();
        for source in sources {
            let Located { location, value } = match source.read_in(reader) {
                Ok(value) => value,
                Err(cause) => {
                    unread.leave_out(cause.location.node, failed(cause))?;
                    continue;
                }
            };
            let node = location.node;
            match value {
                Value::Certificate(value) => certificates.try_push((node, value)),
                Value::Crl(value) => lists.try_push((node, value)),
                Value::Ocsp(Response::Successful(body)) => match body.basic_in(reader) {
                    Ok(Some(value)) => responses.try_push((node, value)),
                    Ok(None) => Ok(()),
                    Err(cause) => {
                        let value = material::Cause::Pki(cause);
                        unread.leave_out(node, failed(Located { location, value }))?;
                        Ok(())
                    }
                },
                Value::Ocsp(_) => Ok(()),
            }
            .map_err(Error::from)?;
        }
        Ok(Self {
            certificates: certificates.into_owned(),
            lists: lists.into_owned(),
            responses: responses.into_owned(),
        })
    }
}

/// Whether the signature has no qualifying properties in the vocabulary the
/// containers were located in.
fn is_absent(error: &ContainerError<Error, NodeIdentity>) -> bool {
    matches!(
        error,
        ContainerError::Missing {
            local: "QualifyingProperties",
            ..
        }
    )
}

/// `result`, or false for a property that is not what its format requires.
fn held(result: Result<bool, ValidationError>) -> Result<bool, ValidationError> {
    match result {
        Err(error) if is_unreadable(&error) => Ok(false),
        result => result,
    }
}

/// Whether the signature states a commitment, each about signed objects.
fn commits<'a, 'v, 's, 'i, W: Work>(
    access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
    bound: &Selected<Doc<'a, 'v, 's, 'i, W>>,
    signed: &properties::Reading<Doc<'a, 'v, 's, 'i, W>>,
) -> Result<bool, ValidationError> {
    let objects = signed.data_objects().map_or(&[][..], |data| data.entries());
    let mut found = false;
    for (index, object) in objects.iter().enumerate() {
        if object.role == DataObjectRole::Commitment {
            commitment::prepare(access, bound, signed, index)
                .map_err(|error| unprepared(prepare::Error::Commitment(error)))?;
            found = true;
        }
    }
    Ok(found)
}

fn child(cause: structured_xades::xml::ChildError<Error, NodeIdentity>) -> ValidationError {
    unprepared(prepare::Error::Property(properties::Error::Child(cause)))
}

pub(super) fn named<W: Work>(
    access: &DocAccess<'_, '_, '_, '_, '_, W>,
    node: NodeIdentity,
    name: Name<'_>,
) -> Result<bool, ValidationError> {
    access
        .has_name(node, name)
        .map_err(|cause| unprepared(prepare::Error::Access(cause)))
}
