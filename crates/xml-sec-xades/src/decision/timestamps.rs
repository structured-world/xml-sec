//! The timestamp properties of one signature and their tokens, each read apart
//! from those beside it: one that does not read says nothing of the others.
//! The document itself is never read as if it lacked one, since what a later
//! timestamp takes in is the document as it is.

use super::reading::{Doc, DocAccess, Signed, grouped, historical, named, unprepared};
use super::unread::Unread;
use crate::Error;
use crate::basic::ValidationError;
use crate::fault::is_undecodable;
use crate::level::{Reading, Stamp, Stamped, TokenSet};
use crate::ts101903::{Ts101903Error, admits};
use alloc::boxed::Box;
use core::convert::Infallible;
use structured_asn1::Reader;
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_pkix::crl::CertificateList;
use structured_pkix::ocsp::BasicResponse;
use structured_xades::binary::Location;
use structured_xades::binding::Selected;
use structured_xades::extended;
use structured_xades::legacy::timestamp::HashDataUri;
use structured_xades::legacy::{self, Profile};
use structured_xades::prepare;
use structured_xades::timestamp::{
    CarriedCause, CarriedChoice, CarriedError, CoverageFor, Input, InputError, InspectionError,
    Property, ReferenceSyntax, RequirementError, RetainedSource, RetainedToken, Role,
    TokenPipelineError, TokenProfile, XADES_141,
};
use structured_xades::xml::{Access, AccessError, Name, Node, Xml as _};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::policy::TimestampTokenEncoding;

/// The timestamp properties of one signature, in the vocabulary of its signed
/// ones, with their tokens decoded and not yet parsed.
pub(super) struct Timestamps<'p, 'a, 'v, 's, 'i, W: Work> {
    /// Each property at its place, none for one that does not read.
    stamps: OwnedVec<Option<Stamp<'p, Doc<'a, 'v, 's, 'i, W>>>>,
    /// What they hold, in document order.
    entries: OwnedVec<Entry>,
    /// The properties that nothing here reads.
    pub(super) unsupported: OwnedVec<NodeIdentity>,
    /// How many encapsulated tokens the properties have, decoded or not.
    encapsulated: usize,
}

struct Entry {
    /// What it stamps.
    role: Role,
    /// None for a token that does not decode, or a property that does not
    /// read.
    token: Option<Encapsulated>,
}

/// A decoded token.
struct Encapsulated {
    /// Its position among all encapsulated ones.
    position: usize,
    source: RetainedSource<NodeIdentity, DocumentIdentity, u64>,
}

impl<'a, 'v, 's, 'i, W: Work> Signed<'a, 'v, 's, 'i, W> {
    /// The timestamp properties of the signature. Those over references whose
    /// names are not read are among the unsupported ones.
    pub(super) fn timestamps(
        &self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        reader: &Reader<'_>,
        unread: &mut Unread,
    ) -> Result<Timestamps<'_, 'a, 'v, 's, 'i, W>, ValidationError> {
        let session = document.session();
        let mut found = Timestamps::none(session.execution().memory());
        let walked = match self {
            Self::Current { bound, .. } => {
                let original = admits(session.xades_syntax(), Profile::PreEn);
                let syntax = reference_syntax(access, bound, original, &mut found.unsupported)?;
                extended::retain_timestamps(access, bound, syntax, |item| {
                    let property = item.property();
                    let (node, role) = (property.location().node, property.role());
                    let undecoded = found.decode(document, &property, reader, unread)?;
                    let stamp = item
                        .into_reading()
                        .map(|stamp| Stamp::Extended { bound, stamp })
                        .map_err(|error| unextended(extended::Error::Timestamp(error)));
                    found.keep(stamp, (node, role), undecoded, unread)
                })
                .map_err(|error| stopped(error, unextended))
            }
            Self::Historical(prepared) => {
                let uninventoried = |error| historical(Ts101903Error::Inventory(error));
                legacy::retain_timestamps(access, prepared, HashDataUri::Standard, |item| {
                    let property = item.property();
                    let (node, role) = (property.location().node, property.role());
                    let undecoded = found.decode(document, &property, reader, unread)?;
                    let stamp = item
                        .into_reading()
                        .map(Stamp::Historical)
                        .map_err(|error| uninventoried(legacy::ValidationError::Input(error)));
                    found.keep(stamp, (node, role), undecoded, unread)
                })
                .map_err(|error| stopped(error, uninventoried))
            }
        };
        if let Err(error) = walked {
            // A fault of the groups themselves: which property is whose is
            // not known, so none is read and each is known by its name only.
            unread.leave_out(self.bound().containers().qualifying(), error)?;
            found.stamps.clear();
            found.entries.clear();
            self.name_stamps(access, &mut found)?;
        }
        Ok(found)
    }

    /// Add what each timestamp property stamps by its name alone. Those in
    /// names that are not read count where there are none unsupported.
    fn name_stamps(
        &self,
        access: &DocAccess<'_, 'a, 'v, 's, 'i, W>,
        found: &mut Timestamps<'_, 'a, 'v, 's, 'i, W>,
    ) -> Result<(), ValidationError> {
        let mut add = |role| {
            let entry = Entry { role, token: None };
            found.entries.try_push(entry).map_err(Error::from)
        };
        let bound = match self {
            Self::Current { bound, .. } => bound,
            Self::Historical(prepared) => {
                let properties = prepared.signed_objects().iter().chain(prepared.unsigned());
                for role in properties.filter_map(|property| stamp_role(property.name)) {
                    add(role)?;
                }
                return Ok(());
            }
        };
        let layout = bound.containers();
        let namespace = layout.syntax().namespace();
        let groups = [
            (layout.unsigned(), "UnsignedSignatureProperties"),
            (Some(layout.signed()), "SignedDataObjectProperties"),
        ];
        let is_original_read = found.unsupported.is_empty();
        for (parent, local) in groups {
            let Some(parent) = parent else { continue };
            for node in &grouped(access, parent, Name { namespace, local })?.properties {
                let role = access.inspect(*node, |node| match node {
                    Node::Element(name) if name.namespace == XADES_141 => stamp_role(name.local),
                    Node::Element(name) if name.namespace == namespace => stamp_role(name.local)
                        .filter(|role| !is_over_references(*role) || is_original_read),
                    _ => None,
                });
                let role = role.map_err(|cause| unprepared(prepare::Error::Access(cause)))?;
                if let Some(role) = role {
                    add(role)?;
                }
            }
        }
        Ok(())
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

fn is_over_references(role: Role) -> bool {
    matches!(role, Role::SignatureAndReferences | Role::ReferencesOnly)
}

fn unextended(error: extended::Error<Error, NodeIdentity>) -> ValidationError {
    unprepared(match error {
        extended::Error::Property(error) => prepare::Error::Property(error),
        extended::Error::Timestamp(error) => prepare::Error::Timestamp(error),
    })
}

/// Why a walk over the properties stopped.
fn stopped<E>(
    error: InspectionError<E, ValidationError>,
    traversal: impl FnOnce(E) -> ValidationError,
) -> ValidationError {
    match error {
        InspectionError::Traversal(error) => traversal(error),
        InspectionError::Visitor(error) => error,
    }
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
    let local = "UnsignedSignatureProperties";
    let mut current = false;
    for node in &grouped(access, unsigned, Name { namespace, local })?.properties {
        let original = ["SigAndRefsTimeStamp", "RefsOnlyTimeStamp"];
        if is_named(*node, namespace, original)? {
            unsupported.try_push(*node).map_err(Error::from)?;
        }
        let locals = ["SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2"];
        current = current || is_named(*node, XADES_141, locals)?;
    }
    if admitted && !current && !unsupported.is_empty() {
        unsupported.clear();
        return Ok(ReferenceSyntax::Original);
    }
    Ok(ReferenceSyntax::V2)
}

impl<'p, 'a, 'v, 's, 'i, W: Work> Timestamps<'p, 'a, 'v, 's, 'i, W> {
    /// The timestamps of a signature whose properties are not read.
    pub(super) fn none(memory: &Memory) -> Self {
        Self {
            stamps: memory.vector().into_owned(),
            entries: memory.vector().into_owned(),
            unsupported: memory.vector().into_owned(),
            encapsulated: 0,
        }
    }

    /// Decode the tokens of `property`, and say how many of them do not.
    fn decode(
        &mut self,
        document: &Doc<'a, 'v, 's, 'i, W>,
        property: &Property<'_, NodeIdentity, DocumentIdentity, u64>,
        reader: &Reader<'_>,
        unread: &mut Unread,
    ) -> Result<usize, ValidationError> {
        let profile = match document.session().timestamp_token_encoding() {
            TimestampTokenEncoding::Declared => TokenProfile::Etsi,
            TimestampTokenEncoding::Ber => TokenProfile::Cms,
        };
        let role = property.role();
        let mut undecoded = 0;
        let add = |location: Location<_, _, _>, _, token| {
            let node = location.node;
            let position = self.encapsulated;
            let error = match token {
                RetainedToken::Encoded(source) => {
                    self.encapsulated += 1;
                    let token = Some(Encapsulated { position, source });
                    let entry = Entry { role, token };
                    return Ok(self.entries.try_push(entry).map_err(Error::from)?);
                }
                // ETSI TS 101 903 V1.4.2 §7.1.4 leaves its format open, and
                // EN 319 132-1 has none, so in neither is it one to check.
                RetainedToken::Xml => {
                    undecoded += 1;
                    let error = prepare::Error::Timestamp(InputError::Unexpected { node });
                    return unread.leave_out(node, unprepared(error));
                }
                RetainedToken::Encoding(error) => TokenPipelineError::Encoding(error),
                RetainedToken::Decode(error) => TokenPipelineError::Access(AccessError::Xml(error)),
            };
            self.encapsulated += 1;
            undecoded += 1;
            unread.leave_out_token(node, position, ValidationError::Tokens(Box::new(error)))
        };
        property
            .retain_tokens(document, reader, profile, is_undecodable, add)
            .map_err(undecoded_pipeline)?;
        Ok(undecoded)
    }

    /// Keep `stamp`, the property `node` over `role` with `undecoded` tokens
    /// that do not decode. One that does not read counts once, whatever its
    /// tokens.
    fn keep(
        &mut self,
        stamp: Result<Stamp<'p, Doc<'a, 'v, 's, 'i, W>>, ValidationError>,
        (node, role): (NodeIdentity, Role),
        undecoded: usize,
        unread: &mut Unread,
    ) -> Result<(), ValidationError> {
        let (stamp, lost) = match stamp {
            Ok(stamp) => (Some(stamp), undecoded),
            Err(error) => {
                unread.leave_out(node, error)?;
                (None, 1)
            }
        };
        self.stamps.try_push(stamp).map_err(Error::from)?;
        for _ in 0..lost {
            let entry = Entry { role, token: None };
            self.entries.try_push(entry).map_err(Error::from)?;
        }
        Ok(())
    }

    /// What checking one of their tokens reads.
    pub(super) fn stamped(&self) -> Stamped<'_, Doc<'a, 'v, 's, 'i, W>> {
        Stamped::Apart(&self.stamps)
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
        match self.stamps[index].as_ref() {
            Some(Stamp::Extended { bound, stamp }) => {
                Input::prepare(document, bound, stamp, memory)
                    .map_err(RequirementError::from)
                    .and_then(|input| {
                        input
                            .element_coverage(memory)
                            .map_err(RequirementError::Coverage)
                    })
            }
            Some(Stamp::Historical(stamp)) if stamp.occurrence().role() == Role::Archive => {
                stamp.archive_coverage(&Access::new(document, document.snapshot(), memory))
            }
            None | Some(Stamp::Historical(_)) => return Ok(None),
        }
        .map(Some)
        .map_err(|error| ValidationError::Requirements(Box::new(error)))
    }

    /// Parse every decoded token once, with the revocation data it carries.
    pub(super) fn tokens<'t>(
        &'t self,
        operation: &Reader<'t>,
        memory: &Memory,
        unread: &mut Unread,
    ) -> Result<Tokens<'t>, ValidationError> {
        let mut found = Tokens::none(memory);
        for entry in &self.entries {
            let role = entry.role;
            let Some(Encapsulated { position, source }) = &entry.token else {
                found.unread.try_push(role).map_err(Error::from)?;
                continue;
            };
            let is_judged = self.stamps[source.stamp_index()].is_some();
            let reading = match source.read_in(operation) {
                Ok(reading) => reading,
                Err(error) => {
                    // Only what the token itself says wrong is left out.
                    let node = match &error {
                        TokenPipelineError::Token { location, cause } if !cause.is_terminal() => {
                            location.node
                        }
                        _ => return Err(unparsed(error)),
                    };
                    unread.leave_out_token(node, *position, unparsed(error))?;
                    if is_judged {
                        found.unread.try_push(role).map_err(Error::from)?;
                    }
                    continue;
                }
            };
            found.add_carried(&reading, *position, operation, unread)?;
            let tokens = if is_judged {
                &mut found.judged
            } else {
                &mut found.loose
            };
            tokens.try_push(reading).map_err(Error::from)?;
        }
        Ok(found)
    }
}

/// Why the tokens of a property could not be decoded.
fn undecoded_pipeline(
    error: TokenPipelineError<Error, ValidationError, NodeIdentity, DocumentIdentity, u64>,
) -> ValidationError {
    use TokenPipelineError as E;
    ValidationError::Tokens(Box::new(match error {
        E::Visitor(error) => return error,
        E::Foreign { node } => E::Foreign { node },
        E::Access(error) => E::Access(error),
        E::Encoding(error) => E::Encoding(error),
        E::Reader { location, cause } => E::Reader { location, cause },
        E::Token { location, cause } => E::Token { location, cause },
        E::Resource { node, cause } => E::Resource { node, cause },
    }))
}

/// Why a decoded token could not be parsed. Nothing of the document is read
/// for it, so no cause is an access to one.
fn unparsed(
    error: TokenPipelineError<Infallible, Infallible, NodeIdentity, DocumentIdentity, u64>,
) -> ValidationError {
    use TokenPipelineError as E;
    ValidationError::Tokens(Box::new(match error {
        E::Visitor(never) => match never {},
        E::Foreign { .. } | E::Access(_) | E::Encoding(_) => return Error::Changed.into(),
        E::Reader { location, cause } => E::Reader { location, cause },
        E::Token { location, cause } => E::Token { location, cause },
        E::Resource { node, cause } => E::Resource { node, cause },
    }))
}

/// The tokens of one signature that read, and the revocation data they carry.
pub(super) struct Tokens<'t> {
    /// Those of the properties that read, in document order.
    pub(super) judged: OwnedVec<Reading<'t>>,
    /// Those of the properties that do not: what they stamp is not known, and
    /// what they carry is as good as elsewhere.
    loose: OwnedVec<Reading<'t>>,
    /// The CRLs and the basic OCSP responses, each with the element of its
    /// token.
    pub(super) lists: OwnedVec<(NodeIdentity, CertificateList<'t>)>,
    pub(super) responses: OwnedVec<(NodeIdentity, BasicResponse<'t>)>,
    /// What those that do not read stamp, in document order.
    pub(super) unread: OwnedVec<Role>,
}

impl<'t> Tokens<'t> {
    pub(super) fn none(memory: &Memory) -> Self {
        Self {
            judged: memory.vector().into_owned(),
            loose: memory.vector().into_owned(),
            lists: memory.vector().into_owned(),
            responses: memory.vector().into_owned(),
            unread: memory.vector().into_owned(),
        }
    }

    /// Those a check finds its token and the signer of it among.
    pub(super) fn set(&self) -> TokenSet<'_, 't> {
        TokenSet::Readable {
            judged: &self.judged,
            loose: &self.loose,
        }
    }

    /// Every token that reads.
    pub(super) fn all(&self) -> impl Iterator<Item = &Reading<'t>> {
        self.judged.iter().chain(&self.loose)
    }

    /// Add what `SignedData.crls` of `reading` has. No signature covers the
    /// field (RFC 5652 §5.1), so one value of it that does not read says
    /// nothing of its token or of the others, and is left out alone. The token
    /// is at `position` among all encapsulated ones.
    fn add_carried(
        &mut self,
        reading: &Reading<'t>,
        position: usize,
        operation: &Reader<'t>,
        unread: &mut Unread,
    ) -> Result<(), ValidationError> {
        let mut stopped = None;
        let walked =
            reading
                .entry()
                .inspect_material_in(operation, position, |location, origin, choice| {
                    if stopped.is_some() {
                        return Ok(());
                    }
                    let node = location.node;
                    let cause = match choice {
                        CarriedChoice::Crl(list) => return self.lists.try_push((node, list)),
                        CarriedChoice::Ocsp {
                            basic: Ok(Some(basic)),
                            ..
                        } => return self.responses.try_push((node, basic)),
                        CarriedChoice::Ocsp {
                            basic: Ok(None), ..
                        }
                        | CarriedChoice::Other(_) => {
                            return Ok(());
                        }
                        CarriedChoice::Ocsp {
                            basic: Err(cause), ..
                        } => CarriedCause::Pkix(cause),
                        CarriedChoice::Unreadable(cause) => cause,
                    };
                    let error = carried(CarriedError {
                        location,
                        origin,
                        cause,
                    });
                    stopped = unread.leave_out_token(node, position, error).err();
                    Ok(())
                });
        // What stopped it comes before anything the rest of the walk met.
        stopped.map_or_else(|| walked.map_err(carried), Err)
    }
}

fn carried(error: CarriedError<NodeIdentity, DocumentIdentity, u64>) -> ValidationError {
    ValidationError::Carried(Box::new(error))
}
