//! The qualifying properties a decision rests on, in whichever vocabulary the
//! signature uses and the policy admits.
//!
//! EN 319 102-1 V1.4.1 §5.2.2 checks the base format of a signature; whether
//! it conforms to a baseline profile is another question. So a signature that
//! lacks what only a profile requires, such as `KeyInfo` or a
//! `DataObjectFormat` for every reference, still has its signed certificate
//! references honoured and its timestamps read.

use super::catalogue::sort;
use crate::basic::ValidationError;
use crate::fault::{is_reference_unusable, is_unreadable};
use crate::level::Stamped;
use crate::ts101903::{Ts101903Error, admits, ts101903_signature};
use crate::{Document, Error, Single};
use alloc::boxed::Box;
use core::convert::Infallible;
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_asn1::{Element as DerElement, Encoding, Reader, Tag, universal};
use structured_cms::signed::OtherRevocationInfo;
use structured_cms::timestamp::Token;
use structured_ltv::material::CarriedOrigin;
use structured_ltv::validation::{Element, Elements};
use structured_pkix::Certificate;
use structured_pkix::crl::CertificateList;
use structured_pkix::ocsp::{BasicResponse, Response};
use structured_pkix::path::EffectiveKey;
use structured_xades::binary::{
    self, Error as BinaryError, Located, Location, PkiEncoding, TokenError,
};
use structured_xades::binding::{self, Selected, SignatureXml as _};
use structured_xades::certificate::{self, Agreement};
use structured_xades::container::{self, ContainerError, Syntax};
use structured_xades::counter::Binding;
use structured_xades::extended;
use structured_xades::legacy::timestamp::{HashDataStamp, HashDataUri};
use structured_xades::legacy::{self, CertificateMatch, Profile, SignerCertificate, SignerError};
use structured_xades::material::{self, Material, Value};
use structured_xades::prepare;
use structured_xades::properties::{self, ClaimedTimeBinding, ClaimedTimeError, DataObjectRole};
use structured_xades::timestamp::{
    self, CarriedCause, CarriedError, CoverageFor, Input, ReferenceSyntax, RequirementError, Role,
    TokenPipelineError, TokenProfile, TokenView, XADES_141,
};
use structured_xades::xml::{Access, Name, Node, Xml as _};
use structured_xades::{commitment, format, role};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::xmldsig::VerifiedSession;

type Doc<'a, 'v, 's, 'i, W> = Document<'a, 'v, 's, 'i, W>;
type DocAccess<'x, 'a, 'v, 's, 'i, W> = Access<'x, Doc<'a, 'v, 's, 'i, W>, W>;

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

fn unprepared(error: prepare::Error<Error, NodeIdentity>) -> ValidationError {
    ValidationError::Prepare(Box::new(error))
}

fn historical(error: Ts101903Error) -> ValidationError {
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
                match Self::historical(access, signature, Profile::PreEn) {
                    Err(other) if is_unreadable(&other) => Err(ValidationError::Prepare(error)),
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

    fn bound(&self) -> &Selected<Doc<'a, 'v, 's, 'i, W>> {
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

    /// Whether the signed reference `index` names `certificate` by its
    /// digest. A reference that does not read, or whose digest the policy
    /// refuses, names none.
    pub(super) fn names(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        index: usize,
        certificate: &Certificate<'_>,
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
                let key = EffectiveKey::standing(certificate.tbs().public_key());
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

    /// The timestamp properties of the signature. Those over references whose
    /// names are not read are added to `unsupported`.
    pub(super) fn timestamps(
        &self,
        session: &VerifiedSession<'v, 's, 'i, W>,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        unsupported: &mut OwnedVec<NodeIdentity>,
    ) -> Result<Timestamps<'_, 'a, 'v, 's, 'i, W>, ValidationError> {
        match self {
            Self::Current { bound, .. } => {
                let original = admits(session.xades_syntax(), Profile::PreEn);
                let syntax = reference_syntax(access, bound, original, unsupported)?;
                extended::prepare(access, bound, syntax)
                    .map(|properties| Timestamps::Current { bound, properties })
                    .map_err(unextended)
            }
            Self::Historical(prepared) => {
                legacy::inventory(access, prepared, HashDataUri::Standard)
                    .map(Timestamps::Historical)
                    .map_err(|error| historical(Ts101903Error::Inventory(error)))
            }
        }
    }

    /// The properties that keep [`Self::timestamps`] from reading any: the
    /// shared readers stop at the first one, so each is looked at alone. A
    /// fault of the containers themselves is found in none. They come after
    /// what `document` goes without already, whose timestamps stamp `roles`.
    pub(super) fn malformed(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        roles: OwnedVec<Role>,
    ) -> Result<Withheld, ValidationError> {
        let session = document.session();
        let (snapshot, work) = (document.snapshot(), session.execution());
        let memory = work.memory();
        let mut found = Withheld {
            elements: document.passed_over()?,
            roles,
        };
        match self {
            Self::Current { bound, .. } => {
                let groups = Groups::read(document, bound, memory)?;
                if groups.repeated {
                    return Ok(found);
                }
                for (_, node, entry) in &groups.entries {
                    if matches!(entry, Entry::Text) {
                        found.add(*node, None)?;
                    }
                }
                sort_nodes(&mut found.elements, memory)?;
                let mut elements = memory.vector();
                elements
                    .try_extend_from_slice(&found.elements)
                    .map_err(Error::from)?;
                let elements = Document::without(session, elements.into_owned());
                let access = Access::new(&elements, snapshot, work);
                let original = admits(session.xades_syntax(), Profile::PreEn);
                let mut unsupported = memory.vector().into_owned();
                let syntax = match reference_syntax(&access, bound, original, &mut unsupported) {
                    Err(error) if is_unreadable(&error) => return Ok(found),
                    syntax => syntax?,
                };
                let mut seen = [false; SINGLETONS.len()];
                let mut alone = Document::new(session);
                for (group, node, entry) in &groups.entries {
                    let role = match entry {
                        Entry::Text => continue,
                        Entry::Singleton(name) if core::mem::replace(&mut seen[*name], true) => {
                            found.add(*node, None)?;
                            continue;
                        }
                        Entry::Singleton(_) | Entry::Other => None,
                        Entry::Stamp(role) | Entry::Original(role) => Some(*role),
                    };
                    alone.single = Some(Single {
                        groups: groups.nodes,
                        group: *group,
                        node: *node,
                    });
                    let access = Access::new(&alone, snapshot, work);
                    let read = extended::prepare(&access, bound, syntax);
                    found.unless_read(read.map_err(unextended), *node, role)?;
                }
            }
            Self::Historical(prepared) => {
                let access = Access::new(document, snapshot, work);
                for (node, role) in stamps(prepared) {
                    if document.is_withheld(node, work).map_err(Error::from)? {
                        continue;
                    }
                    let read = match prepared.profile() {
                        Profile::V111 => {
                            HashDataStamp::read(&access, prepared, node, HashDataUri::Standard)
                                .map(|_| ())
                        }
                        Profile::V122 => {
                            legacy::timestamp::read(&access, prepared, node).map(|_| ())
                        }
                        Profile::PreEn => {
                            legacy::timestamp::read_pre_en(&access, prepared, node).map(|_| ())
                        }
                    };
                    let read = read.map_err(|error| {
                        let error = legacy::ValidationError::Input(error);
                        historical(Ts101903Error::Inventory(error))
                    });
                    found.unless_read(read, node, Some(role))?;
                }
            }
        }
        sort_nodes(&mut found.elements, memory)?;
        Ok(found)
    }

    /// What each timestamp property stamps, whether it reads or not. Those in
    /// names that are not read count where there are none `unsupported`.
    pub(super) fn stamped(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        unsupported: &[NodeIdentity],
        memory: &Memory,
    ) -> Result<OwnedVec<Role>, ValidationError> {
        let mut roles = memory.vector();
        match self {
            Self::Current { bound, .. } => {
                for (.., entry) in &Groups::read(document, bound, memory)?.entries {
                    match entry {
                        Entry::Stamp(role) => roles.try_push(*role),
                        Entry::Original(role) if unsupported.is_empty() => roles.try_push(*role),
                        _ => Ok(()),
                    }
                    .map_err(Error::from)?;
                }
            }
            Self::Historical(prepared) => {
                for (_, role) in stamps(prepared) {
                    roles.try_push(role).map_err(Error::from)?;
                }
            }
        }
        Ok(roles.into_owned())
    }

    /// The certificates and revocation data the signature's own unsigned
    /// properties embed, decoded and not yet parsed. A property or value that
    /// does not read is left out; the first such cause comes beside the rest.
    pub(super) fn embedded(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        reader: &Reader<'_>,
        memory: &Memory,
    ) -> Result<(Sources<'a, 'v, 's, 'i, W>, Option<ValidationError>), ValidationError> {
        let mut found = Embedded {
            sources: memory.vector().into_owned(),
            unread: None,
        };
        let layout = self.bound().containers();
        let Some(unsigned) = layout.unsigned() else {
            return Ok((found.sources, None));
        };
        let namespace = layout.syntax().namespace();
        for group in access.children(unsigned) {
            let group = group.map_err(child)?;
            let signature_properties = Name {
                namespace,
                local: "UnsignedSignatureProperties",
            };
            if !named(access, group, signature_properties)? {
                continue;
            }
            for node in access.children(group) {
                let node = node.map_err(child)?;
                let mut values = false;
                for local in VALUES {
                    values = values || named(access, node, Name { namespace, local })?;
                }
                if values {
                    let catalogue = match self {
                        Self::Current { .. } => material::read(access, node),
                        Self::Historical(prepared) => prepared.values(access, node),
                    };
                    found.add(document, catalogue, reader)?;
                    continue;
                }
                let mut container = false;
                for local in CONTAINERS {
                    let namespace = XADES_141;
                    container = container || named(access, node, Name { namespace, local })?;
                }
                if container {
                    for values in access.children(node) {
                        let values = values.map_err(child)?;
                        found.add(document, material::read(access, values), reader)?;
                    }
                }
            }
        }
        Ok((found.sources, found.unread))
    }
}

/// What a timestamp property named `local` stamps.
fn stamp_role(local: &str) -> Option<Role> {
    Some(match local {
        "AllDataObjectsTimeStamp" => Role::AllDataObjects,
        "IndividualDataObjectsTimeStamp" => Role::IndividualDataObjects,
        "SignatureTimeStamp" => Role::Signature,
        "SigAndRefsTimeStamp" | "SigAndRefsTimeStampV2" => Role::SignatureAndReferences,
        "RefsOnlyTimeStamp" | "RefsOnlyTimeStampV2" => Role::ReferencesOnly,
        "ArchiveTimeStamp" => Role::Archive,
        _ => return None,
    })
}

/// The timestamp properties of a historical signature, in the order its
/// inventory has them.
fn stamps<X: structured_xades::xml::Xml>(
    prepared: &legacy::Prepared<X>,
) -> impl Iterator<Item = (X::Id, Role)> {
    let properties = prepared.signed_objects().iter().chain(prepared.unsigned());
    properties.filter_map(|property| Some((property.node, stamp_role(property.name)?)))
}

/// The unsigned properties a signature has at most one of (EN 319 132-1
/// V1.3.1 annex C and ETSI TS 101 903 V1.4.2 §7.4).
const SINGLETONS: [&str; 10] = [
    "CompleteCertificateRefs",
    "CompleteCertificateRefsV2",
    "CompleteRevocationRefs",
    "AttributeCertificateRefs",
    "AttributeCertificateRefsV2",
    "AttributeRevocationRefs",
    "CertificateValues",
    "RevocationValues",
    "AttrAuthoritiesCertValues",
    "AttributeRevocationValues",
];

/// What one child of a group of properties is, by its name alone.
#[derive(Clone, Copy)]
enum Entry {
    Stamp(Role),
    /// A timestamp over references in the names of ETSI TS 101 903 V1.4.2.
    Original(Role),
    /// The position of its name among [`SINGLETONS`].
    Singleton(usize),
    /// Character data, which a group does not have.
    Text,
    Other,
}

impl Entry {
    /// None for what stands between properties.
    fn of(node: Node<'_>, namespace: &str) -> Option<Self> {
        let Name {
            namespace: found,
            local,
        } = match node {
            Node::Element(name) => name,
            Node::Text(text) if text.bytes().all(|byte| b" \t\r\n".contains(&byte)) => return None,
            Node::Text(_) => return Some(Self::Text),
            Node::Other => return None,
        };
        let current = found == XADES_141;
        if !current && found != namespace {
            return Some(Self::Other);
        }
        if let Some(position) = SINGLETONS.iter().position(|name| *name == local) {
            return Some(Self::Singleton(position));
        }
        Some(match stamp_role(local) {
            Some(role @ (Role::SignatureAndReferences | Role::ReferencesOnly)) if !current => {
                Self::Original(role)
            }
            Some(role) => Self::Stamp(role),
            None => Self::Other,
        })
    }
}

/// The groups a signature's timestamp properties are in, with their children
/// as the document has them.
struct Groups {
    /// The unsigned and the signed one.
    nodes: [Option<NodeIdentity>; 2],
    /// Whether there are two of one kind, so that which one holds is unknown.
    repeated: bool,
    /// Each child, after its group.
    entries: OwnedVec<(NodeIdentity, NodeIdentity, Entry)>,
}

impl Groups {
    fn read<W: Work>(
        document: &Doc<'_, '_, '_, '_, W>,
        bound: &Selected<Doc<'_, '_, '_, '_, W>>,
        memory: &Memory,
    ) -> Result<Self, ValidationError> {
        let (snapshot, work) = (document.snapshot(), document.session().execution());
        let layout = bound.containers();
        let namespace = layout.syntax().namespace();
        let mut entries = memory.vector();
        let (mut nodes, mut repeated) = ([None; 2], false);
        let parents = [
            (layout.unsigned(), "UnsignedSignatureProperties"),
            (Some(layout.signed()), "SignedDataObjectProperties"),
        ];
        for (kept, (parent, local)) in nodes.iter_mut().zip(parents) {
            let Some(parent) = parent else { continue };
            let mut next = document.first_child(snapshot, parent, work)?;
            while let Some(group) = next {
                next = document.next_sibling(snapshot, parent, group, work)?;
                let is_group = document.inspect(
                    snapshot,
                    group,
                    work,
                    |node| matches!(node, Node::Element(name) if name == Name { namespace, local }),
                )?;
                if !is_group {
                    continue;
                }
                repeated |= kept.replace(group).is_some();
                let mut child = document.first_child(snapshot, group, work)?;
                while let Some(node) = child {
                    child = document.next_sibling(snapshot, group, node, work)?;
                    let entry = document
                        .inspect(snapshot, node, work, |node| Entry::of(node, namespace))?;
                    if let Some(entry) = entry {
                        entries
                            .try_push((group, node, entry))
                            .map_err(Error::from)?;
                    }
                }
            }
        }
        Ok(Self {
            nodes,
            repeated,
            entries: entries.into_owned(),
        })
    }
}

fn unextended(error: extended::Error<Error, NodeIdentity>) -> ValidationError {
    unprepared(match error {
        extended::Error::Property(error) => prepare::Error::Property(error),
        extended::Error::Timestamp(error) => prepare::Error::Timestamp(error),
    })
}

fn sort_nodes(nodes: &mut OwnedVec<NodeIdentity>, memory: &Memory) -> Result<(), Error> {
    sort(nodes, |one, other| {
        memory.charge_work(1)?;
        Ok(one.cmp(other))
    })
}

/// The names the timestamps over references use in a signature whose signed
/// properties are those of EN 319 132-1. Its unsigned properties are added
/// later, by whoever extends it, and can still use the names of ETSI TS 101 903
/// V1.4.2 §7.5, which take the references of that specification into their
/// input. They are read when they are `admitted` and the only ones; otherwise
/// each is added to `unsupported`, since one input cannot follow both.
fn reference_syntax<W: Work>(
    access: &DocAccess<'_, '_, '_, '_, '_, W>,
    bound: &Selected<Doc<'_, '_, '_, '_, W>>,
    admitted: bool,
    unsupported: &mut OwnedVec<NodeIdentity>,
) -> Result<ReferenceSyntax, ValidationError> {
    let layout = bound.containers();
    let Some(unsigned) = layout.unsigned() else {
        return Ok(ReferenceSyntax::V2);
    };
    let is_named = |node, namespace, locals: [&str; 2]| {
        for local in locals {
            if named(access, node, Name { namespace, local })? {
                return Ok::<_, ValidationError>(true);
            }
        }
        Ok(false)
    };
    let namespace = layout.syntax().namespace();
    let mut current = false;
    for group in access.children(unsigned) {
        let group = group.map_err(child)?;
        let local = "UnsignedSignatureProperties";
        if !named(access, group, Name { namespace, local })? {
            continue;
        }
        for node in access.children(group) {
            let node = node.map_err(child)?;
            if is_named(
                node,
                namespace,
                ["SigAndRefsTimeStamp", "RefsOnlyTimeStamp"],
            )? {
                unsupported.try_push(node).map_err(Error::from)?;
            }
            current = current
                || is_named(
                    node,
                    XADES_141,
                    ["SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2"],
                )?;
        }
    }
    if admitted && !current && !unsupported.is_empty() {
        unsupported.clear();
        return Ok(ReferenceSyntax::Original);
    }
    Ok(ReferenceSyntax::V2)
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

struct Embedded<'a, 'v, 's, 'i, W: Work> {
    sources: Sources<'a, 'v, 's, 'i, W>,
    unread: Option<ValidationError>,
}

impl<'a, 'v, 's, 'i, W: Work> Embedded<'a, 'v, 's, 'i, W> {
    fn add(
        &mut self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        catalogue: Result<
            extended::ValuesFor<Doc<'a, 'v, 's, 'i, W>>,
            properties::Error<Error, NodeIdentity>,
        >,
        reader: &Reader<'_>,
    ) -> Result<(), ValidationError> {
        let failed = |error| ValidationError::Material(Box::new(error));
        let catalogue = match catalogue {
            Ok(catalogue) => catalogue,
            Err(error) => return self.leave_out(failed(material::PipelineError::Property(error))),
        };
        for index in 0..catalogue.entries().len() {
            match material::retain_entry(document, &catalogue, index, reader) {
                Ok(Some(source)) => self.sources.try_push(source).map_err(Error::from)?,
                // Neither an X.509 certificate, a CRL nor an OCSP response.
                Ok(None) => {}
                Err(cause) => {
                    let location = structured_xades::binary::Location {
                        snapshot: catalogue.snapshot(),
                        node: catalogue.parent(),
                    };
                    let error = material::PipelineError::Retain { location, cause };
                    self.leave_out(failed(error))?;
                }
            }
        }
        Ok(())
    }

    fn leave_out(&mut self, error: ValidationError) -> Result<(), ValidationError> {
        leave_out(&mut self.unread, error)
    }
}

/// Keep the first cause that says a part of the document does not read; any
/// other stops the operation.
pub(super) fn leave_out(
    unread: &mut Option<ValidationError>,
    error: ValidationError,
) -> Result<(), ValidationError> {
    if !is_unreadable(&error) {
        return Err(error);
    }
    unread.get_or_insert(error);
    Ok(())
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
        unread: &mut Option<ValidationError>,
    ) -> Result<Self, ValidationError> {
        let failed =
            |cause| ValidationError::Material(Box::new(material::PipelineError::Parse(cause)));
        let (mut certificates, mut lists) = (memory.vector(), memory.vector());
        let mut responses = memory.vector();
        for source in sources {
            let Located { location, value } = match source.read_in(reader) {
                Ok(value) => value,
                Err(cause) => {
                    leave_out(unread, failed(cause))?;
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
                        leave_out(unread, failed(Located { location, value }))?;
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

/// The CRLs and basic OCSP responses inside the timestamp tokens, each with
/// the element of its token.
pub(super) struct Carried<'d> {
    pub(super) lists: OwnedVec<(NodeIdentity, CertificateList<'d>)>,
    pub(super) responses: OwnedVec<(NodeIdentity, BasicResponse<'d>)>,
}

impl<'d> Carried<'d> {
    pub(super) fn none(memory: &Memory) -> Self {
        Self {
            lists: memory.vector().into_owned(),
            responses: memory.vector().into_owned(),
        }
    }

    /// Read `SignedData.crls` of each token. No signature covers the field
    /// (RFC 5652 §5.1), so one value of it that does not read says nothing of
    /// its token or of the others, and is left out alone.
    pub(super) fn read(
        tokens: &TokenView<'d, NodeIdentity, DocumentIdentity, u64>,
        operation: &Reader<'d>,
        memory: &Memory,
        unread: &mut Option<ValidationError>,
    ) -> Result<Self, ValidationError> {
        let mut found = Self::none(memory);
        for (token, (source, reading)) in tokens.sources().iter().zip(tokens.readings()).enumerate()
        {
            let location = source.location();
            let message = reading.token().message();
            for (choice, entry) in message.revocations().iter().enumerate() {
                let read = message
                    .revocation_reader_in(operation, choice)
                    .map_err(CarriedCause::Cms)
                    .and_then(|reader| match reader {
                        Some(reader) => found.add(location.node, &reader, entry, operation),
                        None => Ok(()),
                    });
                if let Err(cause) = read {
                    let error = CarriedError {
                        location,
                        origin: CarriedOrigin { token, choice },
                        cause,
                    };
                    leave_out(unread, ValidationError::Carried(Box::new(error)))?;
                }
            }
        }
        Ok(found)
    }

    /// Read `entry`, a `RevocationInfoChoice`: a CRL, or another format, of
    /// which only OCSP responses are known.
    fn add(
        &mut self,
        node: NodeIdentity,
        reader: &Reader<'d>,
        entry: &DerElement<'d>,
        operation: &Reader<'d>,
    ) -> Result<(), CarriedCause> {
        if entry.tag() == Tag::constructed(universal::SEQUENCE) {
            let list = CertificateList::read_element(reader, entry).map_err(CarriedCause::Pkix)?;
            return self
                .lists
                .try_push((node, list))
                .map_err(CarriedCause::Resource);
        }
        let format = OtherRevocationInfo::read(reader, entry).map_err(CarriedCause::Cms)?;
        let Some(response) = format.ocsp().map_err(CarriedCause::Cms)? else {
            return Ok(());
        };
        match response.basic_in(operation).map_err(CarriedCause::Pkix)? {
            Some(basic) => self
                .responses
                .try_push((node, basic))
                .map_err(CarriedCause::Resource),
            None => Ok(()),
        }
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

fn named<W: Work>(
    access: &DocAccess<'_, '_, '_, '_, '_, W>,
    node: NodeIdentity,
    name: Name<'_>,
) -> Result<bool, ValidationError> {
    access
        .has_name(node, name)
        .map_err(|cause| unprepared(prepare::Error::Access(cause)))
}

/// Whether the token at `node` decodes and reads as `profile` has it read,
/// which the shared pool answers for all tokens at once.
pub(super) fn is_token_readable<W: Work>(
    document: &Doc<'_, '_, '_, '_, W>,
    node: NodeIdentity,
    reader: &Reader<'_>,
    profile: TokenProfile,
) -> Result<bool, ValidationError> {
    use TokenPipelineError as Pool;
    let snapshot = document.snapshot();
    let location = Location { snapshot, node };
    let unread = |error| {
        let error = ValidationError::Tokens(Box::new(error));
        if is_unreadable(&error) {
            Ok(false)
        } else {
            Err(error)
        }
    };
    let declared = binary::with_token(document, location, reader, |_, _| Ok::<_, Infallible>(()));
    let (error, may_be_ber) = match declared {
        Ok(()) => return Ok(true),
        Err(BinaryError::UnknownEncoding { .. }) => {
            let cause = BinaryError::UnknownEncoding { location };
            (Pool::Encoding(cause), false)
        }
        Err(BinaryError::Access { cause, .. }) => (Pool::Access(cause), false),
        Err(BinaryError::UnsupportedEncoding { encoding, .. }) => {
            let cause = BinaryError::UnsupportedEncoding { location, encoding };
            (Pool::Encoding(cause), encoding == PkiEncoding::Cer)
        }
        Err(BinaryError::ReaderCreation { cause, .. }) => (Pool::Reader { location, cause }, true),
        Err(BinaryError::Callback { cause, .. }) => match cause {
            TokenError::Processing(cause) => (Pool::Token { location, cause }, true),
            TokenError::Callback(never) => match never {},
        },
    };
    // An account that refused the first reading says nothing about the token,
    // and a second one would hide which refusal stopped the operation.
    let readable = unread(error)?;
    if !may_be_ber || profile != TokenProfile::Cms {
        return Ok(readable);
    }
    // This profile reads every token as BER, whatever it declares.
    unread(match binary::owned_source(document, location, reader) {
        Err(cause) => Pool::Access(cause),
        Ok(source) => match source.value.reader_in(reader, Encoding::Ber) {
            Err(cause) => Pool::Reader { location, cause },
            Ok(mut reader) => match Token::read_from(&mut reader) {
                Ok(_) => return Ok(true),
                Err(cause) => Pool::Token { location, cause },
            },
        },
    })
}

/// What is passed over so that the other timestamps can be read.
pub(super) struct Withheld {
    /// The properties and tokens that do not read, and each property left
    /// without a token or without a known input, sorted.
    pub(super) elements: OwnedVec<NodeIdentity>,
    /// What each malformed timestamp property stamps, then what each token
    /// passed over does.
    pub(super) roles: OwnedVec<Role>,
}

impl Withheld {
    fn add(&mut self, node: NodeIdentity, role: Option<Role>) -> Result<(), Error> {
        self.elements.try_push(node)?;
        if let Some(role) = role {
            self.roles.try_push(role)?;
        }
        Ok(())
    }

    /// Add `node` where `read` says that the document has it malformed.
    fn unless_read<T>(
        &mut self,
        read: Result<T, ValidationError>,
        node: NodeIdentity,
        role: Option<Role>,
    ) -> Result<(), ValidationError> {
        match read {
            Ok(_) => Ok(()),
            Err(error) if is_unreadable(&error) => Ok(self.add(node, role)?),
            Err(error) => Err(error),
        }
    }
}

/// The timestamp properties of one signature, in the vocabulary of its signed
/// ones.
pub(super) enum Timestamps<'p, 'a, 'v, 's, 'i, W: Work> {
    Current {
        bound: &'p Selected<Doc<'a, 'v, 's, 'i, W>>,
        properties: extended::Properties<Doc<'a, 'v, 's, 'i, W>>,
    },
    Historical(legacy::Inventory<'p, Doc<'a, 'v, 's, 'i, W>>),
}

impl<'a, 'v, 's, 'i, W: Work> Timestamps<'_, 'a, 'v, 's, 'i, W> {
    /// What checking one of their tokens reads.
    pub(super) fn stamped(&self) -> Stamped<'_, Doc<'a, 'v, 's, 'i, W>> {
        match self {
            Self::Current { bound, properties } => Stamped::Extended { bound, properties },
            Self::Historical(inventory) => Stamped::Historical(inventory),
        }
    }

    /// The tokens that do not read: one of them keeps the shared pool from
    /// opening for all. They come after what `document` goes without already,
    /// whose timestamps stamp `roles`. `signed` is as the document has it.
    pub(super) fn unreadable(
        &self,
        signed: &Signed<'a, 'v, 's, 'i, W>,
        document: &Doc<'a, 'v, 's, 'i, W>,
        reader: &Reader<'_>,
        profile: TokenProfile,
        mut roles: OwnedVec<Role>,
    ) -> Result<Withheld, ValidationError> {
        let execution = document.session().execution();
        let memory = execution.memory();
        let access = Access::new(document, document.snapshot(), execution);
        let namespace = signed.bound().containers().syntax().namespace();
        let local = "XMLTimeStamp";
        let mut found = document.passed_over()?;
        // Whether no token of `property` is left. A `lost` property is passed
        // over whole, whichever of its tokens read.
        let mut read = |property, tokens: &[NodeIdentity], role, lost| {
            let mut left = tokens.len();
            for token in tokens {
                // The pool holds the encapsulated tokens only.
                if named(&access, *token, Name { namespace, local })? {
                    continue;
                }
                let readable = is_token_readable(document, *token, reader, profile)?;
                if !readable {
                    found.try_push(*token).map_err(Error::from)?;
                    left -= 1;
                }
                if lost || !readable {
                    roles.try_push(role).map_err(Error::from)?;
                }
            }
            if left == 0 || lost {
                found.try_push(property).map_err(Error::from)?;
            }
            Ok::<_, ValidationError>(left == 0)
        };
        match self {
            Self::Current { properties, .. } => {
                for stamp in properties.timestamps() {
                    read(stamp.node(), stamp.tokens(), stamp.role(), false)?;
                }
            }
            Self::Historical(inventory) => {
                // Before V1.3.2 the input of a timestamp is collected from
                // the properties that are left, not from the document. One
                // that takes in a property passed over has no known input
                // and is passed over with it.
                let collected = namespace != Profile::PreEn.namespace();
                let (mut lost_signature, mut lost_later) = (false, false);
                let Signed::Historical(prepared) = signed else {
                    return Err(Error::Changed.into());
                };
                let mut left = inventory.entries().iter();
                for (node, role) in stamps(prepared) {
                    let depends = collected
                        && match role {
                            Role::SignatureAndReferences => lost_signature,
                            Role::Archive => lost_signature || lost_later,
                            _ => false,
                        };
                    if document.withheld.binary_search(&node).is_err() {
                        let stamp = left.next().ok_or(Error::Changed)?;
                        if !read(node, stamp.tokens(), role, depends)? && !depends {
                            continue;
                        }
                    }
                    match role {
                        Role::Signature => lost_signature = true,
                        Role::AllDataObjects | Role::IndividualDataObjects => {}
                        Role::SignatureAndReferences | Role::ReferencesOnly | Role::Archive => {
                            lost_later = true;
                        }
                    }
                }
            }
        }
        sort_nodes(&mut found, memory)?;
        Ok(Withheld {
            elements: found,
            roles,
        })
    }

    /// Run `visitor` over every token, decoded once.
    pub(super) fn with_tokens<R>(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        reader: &Reader<'_>,
        profile: TokenProfile,
        visitor: impl for<'t> FnOnce(
            &Reader<'t>,
            TokenView<'t, NodeIdentity, DocumentIdentity, u64>,
        ) -> R,
    ) -> Result<R, ValidationError> {
        match self {
            Self::Current { properties, .. } => timestamp::with_extended_tokens(
                document,
                properties,
                reader,
                profile,
                |operation, tokens| Ok::<_, Infallible>(visitor(operation, tokens)),
            ),
            Self::Historical(inventory) => {
                inventory.with_tokens(document, reader, profile, |operation, tokens| {
                    Ok::<_, Infallible>(visitor(operation, tokens))
                })
            }
        }
        .map_err(|error| ValidationError::Tokens(Box::new(error)))
    }

    /// The elements the property at `index` takes into its input, for one
    /// that takes in unsigned properties. None where the shared reader states
    /// no element coverage: a historical timestamp over the signature and its
    /// references, which then proves the signature value alone.
    pub(super) fn coverage(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        index: usize,
        memory: &Memory,
    ) -> Result<Option<CoverageFor<Doc<'a, 'v, 's, 'i, W>, Memory>>, ValidationError> {
        match self {
            Self::Current { bound, properties } => {
                Input::prepare(document, bound, &properties.timestamps()[index], memory)
                    .map_err(RequirementError::from)
                    .and_then(|input| {
                        input
                            .element_coverage(memory)
                            .map_err(RequirementError::Coverage)
                    })
                    .map(Some)
            }
            Self::Historical(inventory) => {
                if inventory.entries()[index].role() != Role::Archive {
                    return Ok(None);
                }
                let access = Access::new(document, document.snapshot(), memory);
                inventory.archive_coverage(&access, index).map(Some)
            }
        }
        .map_err(|error| ValidationError::Requirements(Box::new(error)))
    }
}
