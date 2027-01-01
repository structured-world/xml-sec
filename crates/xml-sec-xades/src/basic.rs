//! The `XAdES` B-B pipeline for one verified signature.

use crate::accuracy::{self, AuthorityAccuracy, Stated};
use crate::level::{RenewalFailure, TimestampFailure, signature_span};
use crate::path::{self, CounterPathError, DecidedPath};
use crate::status::{StatusError, StatusFailure};
use crate::{Document, Error};
use alloc::{boxed::Box, string::String};
use core::convert::Infallible;
use structured_asn1::memory::Work;
use structured_asn1::{Parser, Reader};
use structured_cms::content_source::ContentError;
use structured_cms::timestamp::InfoError;
use structured_ltv::baseline::{ArchiveCensusError, TimeError};
use structured_ltv::material::IndexError;
use structured_ltv::pki::{ParticipantClosureError, ParticipantError, TimestampBindingError};
use structured_ltv::timestamp::{ObligationError, TemporalError};
use structured_pkix::temporal::{Instant, LeapTable};
use structured_xades::baseline::{self, Basic, BasicInput, LevelError};
use structured_xades::binding::{self, BindingError};
use structured_xades::certificate::{self, CheckedPathCertificate, KeyAssociation};
use structured_xades::container::{self, ContainerError, DS, Syntax, XADES};
use structured_xades::counter::{self, WalkError};
use structured_xades::credential;
use structured_xades::hashes::{self, HashError, ParticipantBinding, ParticipantProblem};
use structured_xades::material::PipelineError;
use structured_xades::pki::{self, CounterPaths, CounterSelectionError};
use structured_xades::prepare::{self, Prepared};
use structured_xades::renewed;
use structured_xades::timestamp::{
    self, CarriedError, CounterTimestampError, RequirementError, TokenPipelineError, TokenProfile,
};
use structured_xades::unsigned::Requirements;
use structured_xades::xml::{Access, AccessError, Name, Xml};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::xmldsig::VerifiedSession;
use xml_sec::xmldsig::cms::CmsProviderError;

pub use crate::path::PathFailure;

/// The assembled B-B facts handed to the caller's visitor. Inspect
/// [`Basic::all_root_requirements_met`] and the individual facts; the report
/// asserts no timestamp, revocation or application trust decision.
pub type Report<'a> = Basic<'a, 'a, 'a, 'a, NodeIdentity, DocumentIdentity, u64>;

/// A completed B-B validation, or the completed negative fact that stopped it.
#[derive(Debug)]
pub enum Outcome<R> {
    /// The B-B facts were assembled; this is the visitor's result.
    Assessed(R),
    /// A signer of the root or of an incorporated countersignature has no
    /// checked certificate path.
    Path {
        /// Original signature whose signer lacks the path.
        signature: NodeIdentity,
        /// Why no path is available.
        failure: PathFailure,
    },
    /// A countersignature's verification key is not its path target's key.
    CounterKey {
        /// Original countersignature.
        signature: NodeIdentity,
        /// The completed or unproven association.
        association: KeyAssociation,
    },
    /// An original actor used MD5 or an unsupported or unprocessed hash
    /// (EN 319 132-1 §6.2.1).
    Hashes(ParticipantProblem<NodeIdentity>),
    /// A timestamp token has no usable evidence for this request.
    Timestamp {
        /// Original timestamp property.
        property: NodeIdentity,
        /// Why the token proves nothing here.
        failure: TimestampFailure,
    },
    /// A signed credential has no selected format handler.
    Credential {
        /// Original credential payload.
        node: NodeIdentity,
    },
    /// A path member has no usable status input.
    Status(StatusFailure),
    /// A `RenewedDigestsV2` property does not confirm its detached object.
    Renewal {
        /// Original renewal property.
        property: NodeIdentity,
        /// Why it does not.
        failure: RenewalFailure,
    },
    /// The signature's qualifying properties use another syntax than the
    /// operation reads: EN 319 132-1 levels do not apply to a TS 101 903
    /// V1.2.2 signature, which `validate_ts101903` validates, nor that
    /// operation to an EN 319 132-1 one.
    Syntax {
        /// Original signature.
        signature: NodeIdentity,
        /// The syntax its qualifying properties use.
        syntax: Syntax,
    },
}

impl<R> Outcome<R> {
    /// The same outcome, with an assessed visitor result mapped by `map`.
    pub fn map<S>(self, map: impl FnOnce(R) -> S) -> Outcome<S> {
        match self {
            Self::Assessed(value) => Outcome::Assessed(map(value)),
            Self::Path { signature, failure } => Outcome::Path { signature, failure },
            Self::CounterKey {
                signature,
                association,
            } => Outcome::CounterKey {
                signature,
                association,
            },
            Self::Hashes(problem) => Outcome::Hashes(problem),
            Self::Timestamp { property, failure } => Outcome::Timestamp { property, failure },
            Self::Credential { node } => Outcome::Credential { node },
            Self::Status(failure) => Outcome::Status(failure),
            Self::Renewal { property, failure } => Outcome::Renewal { property, failure },
            Self::Syntax { signature, syntax } => Outcome::Syntax { signature, syntax },
        }
    }
}

/// Countersignature traversal failure with the original selection cause.
pub type CounterError =
    WalkError<Error, CounterSelectionError<CounterPathError, Error, NodeIdentity>, NodeIdentity>;

/// Why the countersignature property enclosing a requested signature could
/// not be bound to the `SignatureValue` it countersigns.
#[derive(Debug)]
pub enum EnclosingError {
    /// The enclosing property or signature could not be read.
    Access(AccessError<Error, NodeIdentity>),
    /// The countersigned signature's qualifying properties could not be located.
    Container(ContainerError<Error, NodeIdentity>),
    /// The countersigned signature's qualifying properties are not bound to it.
    Binding(BindingError<Error, NodeIdentity>),
    /// The property is not a countersignature of that signature, or the
    /// requested signature does not cover its `SignatureValue`.
    Counter(counter::Error<Error, NodeIdentity>),
}

/// Processing failure of one pipeline stage, with the stage's original cause.
///
/// Stage causes nest the adapter's error with original locations; they are
/// boxed so the successful result stays small. The box is allocated only on
/// the failure path.
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    /// Adapter, path selection or session failure.
    #[error("XAdES adapter failure: {0}")]
    Adapter(#[from] Error),
    /// Qualifying-property structure, binding or reading failed.
    #[error("XAdES preparation failed: {0:?}")]
    Prepare(Box<prepare::Error<Error, NodeIdentity>>),
    /// A requested countersignature could not be bound to its parent.
    #[error("enclosing countersignature binding failed: {0:?}")]
    Enclosing(Box<EnclosingError>),
    /// Signed property attributes, URIs or the claimed signing time failed.
    #[error("XAdES signed field check failed: {0:?}")]
    Fields(Box<prepare::FieldError<Error, NodeIdentity, DocumentIdentity, u64>>),
    /// Countersignature traversal or binding failed.
    #[error("countersignature traversal failed: {0:?}")]
    Counters(Box<CounterError>),
    /// Hash-use receipts could not be checked.
    #[error("hash-use check failed: {0:?}")]
    Hashes(Box<HashError<Error, NodeIdentity>>),
    /// Signing-certificate references could not be checked against the path.
    #[error("signing certificate check failed: {0:?}")]
    Certificate(Box<certificate::CheckError<Error, Error, NodeIdentity, DocumentIdentity, u64>>),
    /// The final B-B assembly failed.
    #[error("B-B assembly failed: {0:?}")]
    Basic(Box<baseline::BasicError<Error, NodeIdentity, DocumentIdentity, u64>>),
    /// The ASN.1 operation for binary values could not start.
    #[error("ASN.1 operation could not start: {0:?}")]
    Operation(structured_asn1::Error),
    /// The stage reports do not describe the requested level.
    #[error("baseline level assembly failed: {0:?}")]
    Level(LevelError),
    /// A countersignature's timestamp properties could not be read.
    #[error("countersignature timestamps failed: {0:?}")]
    Stamps(Box<CounterTimestampError<Error, NodeIdentity>>),
    /// Original timestamp tokens could not be decoded.
    #[error("timestamp tokens failed: {0:?}")]
    Tokens(Box<TokenPipelineError<Error, Infallible, NodeIdentity, DocumentIdentity, u64>>),
    /// Original validation material could not be decoded.
    #[error("validation material failed: {0:?}")]
    Material(Box<PipelineError<Error, Infallible, NodeIdentity, DocumentIdentity, u64>>),
    /// A signature timestamp's generation time could not be read.
    #[error("timestamp information failed: {0:?}")]
    TokenInfo(Box<ContentError<InfoError<Infallible>>>),
    /// A token's signer could not be compared with a certificate.
    #[error("timestamp signer comparison failed: {0:?}")]
    Token(structured_cms::directory::Error),
    /// A timestamp check could not complete.
    #[error("timestamp check failed: {0:?}")]
    Timestamp(Box<TimestampCheckError>),
    /// A token's generation interval could not be established.
    #[error("timestamp generation interval failed: {0:?}")]
    Time(TemporalError),
    /// A token could not be bound to its checked path.
    #[error("timestamp path binding failed: {0:?}")]
    TimestampBinding(TimestampBindingError),
    /// The document's timestamp obligations could not be derived.
    #[error("timestamp requirements failed: {0:?}")]
    Requirements(Box<RequirementError<Error, NodeIdentity>>),
    /// The timestamp obligations could not be associated with their paths.
    #[error("timestamp obligation failed: {0:?}")]
    Obligation(ObligationError<NodeIdentity>),
    /// The B-T association could not complete.
    #[error("timestamp association failed: {0:?}")]
    Timing(TimeError<NodeIdentity>),
    /// A signed credential could not be processed.
    #[error("credential processing failed: {0:?}")]
    Credentials(Box<credential::Error<Error, Infallible, NodeIdentity>>),
    /// The participant census could not be derived or linked.
    #[error("participant census failed: {0:?}")]
    Participants(ParticipantError<NodeIdentity>),
    /// Material carried in a timestamp token could not be decoded.
    #[error("carried token material failed: {0:?}")]
    Carried(Box<CarriedError<NodeIdentity, DocumentIdentity, u64>>),
    /// The artifact index could not be built.
    #[error("artifact index failed: {0:?}")]
    Index(IndexError<NodeIdentity>),
    /// A path's status inputs could not be processed.
    #[error("status processing failed: {0}")]
    Status(Box<StatusError>),
    /// The reachable status authorities could not be closed.
    #[error("authority closure failed: {0:?}")]
    Closure(ParticipantClosureError<NodeIdentity>),
    /// Material presence or placement could not be assessed. The cause borrows
    /// certificates of this scope, so its diagnostic is what remains of it.
    #[error("validation material assessment failed: {0}")]
    Placement(String),
    /// The archive census could not be completed.
    #[error("archive census failed: {0:?}")]
    Archives(ArchiveCensusError<NodeIdentity>),
    /// A `RenewedDigestsV2` property could not be processed.
    #[error("renewed digest processing failed: {0:?}")]
    Renewal(Box<renewed::CheckError<Error, Error, NodeIdentity, DocumentIdentity, u64>>),
    /// A signature in a historical vocabulary (TS 101 903 V1.1.1, V1.2.2 or
    /// the TS 103 171 profile of V1.3.2) could not be processed; the cause
    /// names the profile where it matters.
    #[error("historical XAdES processing failed: {0:?}")]
    Ts101903(Box<crate::ts101903::Ts101903Error>),
    /// A decision was asked for under another policy than the one its session
    /// was verified under.
    #[error("the session was verified under another policy than that of the decision")]
    OtherPolicy,
}

/// A timestamp check that could not complete, with its original cause.
pub type TimestampCheckError =
    timestamp::CheckError<Error, NodeIdentity, DocumentIdentity, u64, CmsProviderError, Infallible>;

/// Validate the B-B level (ETSI EN 319 132-1 §6.3) of `signature`.
///
/// `signature` must be a Signature of `session`'s request. `certificates`
/// are the caller's DER certificates beyond the Signature's `KeyInfo`: the
/// trust anchors and intermediates the verification's key resolver used.
/// Each signer's path is the exact path verification validated, re-checked
/// by the shared processor; countersignatures need validated paths of their
/// own. A selected countersignature is prepared with its binding to the
/// `SignatureValue` it countersigns, which exempts that reference from
/// `DataObjectFormat` coverage (EN 319 132-1 §6.3(k)).
///
/// All limits come from the session's compiled policy: XML queries spend the
/// request's own execution, and certificate processing runs on a fresh
/// account bounded by the operation's X.509 resource and path policy, as the
/// verification's certificate processing does.
///
/// The visitor receives the assembled report; nothing borrowed from it can
/// escape. A completed negative fact returns as an [`Outcome`] variant.
///
/// # Errors
/// Returns the original cause of the stage that could not complete, and
/// [`Error::UnknownSignature`] for an identity outside the request.
pub fn validate_basic<W: Work, R>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    certificates: &[&[u8]],
    visitor: impl for<'a> FnOnce(&Report<'a>) -> R,
) -> Result<Outcome<R>, ValidationError> {
    with_stage(
        session,
        signature,
        Requirements::Basic,
        Vocabulary::Baseline,
        &Supplied {
            certificates: [certificates, &[]],
            paths: &[],
        },
        None,
        |_, report| Ok(Outcome::Assessed(visitor(report))),
    )
}

/// The inputs a higher level continues from, all of one verified signature.
pub(crate) struct Stage<'a, 'view, 'scope, 'inputs, W: Work> {
    pub(crate) session: &'a VerifiedSession<'view, 'scope, 'inputs, W>,
    pub(crate) document: &'a Document<'a, 'view, 'scope, 'inputs, W>,
    pub(crate) access: &'a Access<'a, Document<'a, 'view, 'scope, 'inputs, W>, W>,
    pub(crate) prepared: &'a Prepared<Document<'a, 'view, 'scope, 'inputs, W>>,
    pub(crate) counters: &'a CounterPaths<'a, 'a, NodeIdentity, DocumentIdentity, u64>,
    pub(crate) certificate: &'a CheckedPathCertificate<'a, 'a, NodeIdentity, DocumentIdentity, u64>,
    pub(crate) parser: &'a Parser,
    pub(crate) operation: &'a Reader<'a>,
    pub(crate) signer_time: Instant,
    pub(crate) stated: &'a [Stated<'a>],
    pub(crate) token_profile: TokenProfile,
}

/// What a level above B-B reads timestamp tokens with.
#[derive(Clone, Copy)]
pub(crate) struct Timing<'t> {
    pub(crate) utc: &'t LeapTable<'t>,
    pub(crate) accuracies: &'t [AuthorityAccuracy<'t>],
    pub(crate) profile: TokenProfile,
}

/// The completed negative fact of a countersignature binding, or its refusal.
pub(crate) fn counter_fact<R>(error: CounterError) -> Result<Outcome<R>, ValidationError> {
    match error {
        WalkError::Visitor(CounterSelectionError::Selection {
            signature,
            cause: CounterPathError::Missing(failure),
        }) => Ok(Outcome::Path { signature, failure }),
        WalkError::Visitor(CounterSelectionError::Differs { signature }) => {
            Ok(Outcome::CounterKey {
                signature,
                association: KeyAssociation::Differs,
            })
        }
        WalkError::Visitor(CounterSelectionError::Unproven { signature }) => {
            Ok(Outcome::CounterKey {
                signature,
                association: KeyAssociation::Unproven,
            })
        }
        error => Err(ValidationError::Counters(Box::new(error))),
    }
}

/// The binding of the `CounterSignature` property that encloses `signature`,
/// when it is one. EN 319 132-1 §6.3(k) exempts a countersignature's
/// countersigned-value reference from `DataObjectFormat` coverage, and only
/// this binding proves which reference covers the parent's `SignatureValue`.
/// <https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf>
pub(crate) fn enclosing_counter<'a, 'v, 's, 'i, W: Work, Q: Work>(
    document: &Document<'a, 'v, 's, 'i, W>,
    access: &Access<'_, Document<'a, 'v, 's, 'i, W>, Q>,
    signature: NodeIdentity,
) -> Result<Option<counter::Checked<NodeIdentity, DocumentIdentity, u64>>, ValidationError> {
    let enclosing = |error| ValidationError::Enclosing(Box::new(error));
    let named = |node, namespace, local| {
        access
            .has_name(node, Name { namespace, local })
            .map_err(|cause| enclosing(EnclosingError::Access(cause)))
    };
    let work = access.execution();
    let Some(property) = document.parent(signature, work)? else {
        return Ok(None);
    };
    if !named(property, XADES, "CounterSignature")? {
        return Ok(None);
    }
    // The countersigned signature is the nearest enclosing ds:Signature;
    // `counter::read` then requires the property in its unsigned properties.
    let mut node = property;
    let parent = loop {
        let Some(next) = document.parent(node, work)? else {
            return Ok(None);
        };
        if named(next, DS, "Signature")? {
            break next;
        }
        node = next;
    };
    let layout = container::locate(access, parent)
        .map_err(|cause| enclosing(EnclosingError::Container(cause)))?;
    let bound = binding::bind(access, &layout)
        .map_err(|cause| enclosing(EnclosingError::Binding(cause)))?;
    let original = counter::read(access, &bound, property)
        .map_err(|cause| enclosing(EnclosingError::Counter(cause)))?;
    counter::bind(access, original)
        .map(Some)
        .map_err(|cause| enclosing(EnclosingError::Counter(cause)))
}

/// The unsigned-property vocabulary a validation reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Vocabulary {
    /// EN 319 132-1 baseline signatures, which hold no validation references.
    Baseline,
    /// Also the TS 101 903 C, X, XL and A properties in the EN 319 132-1
    /// Annex A names (`CompleteCertificateRefsV2`, `SigAndRefsTimeStampV2`),
    /// which only the augmentation that writes them reads.
    #[cfg(feature = "produce")]
    ExtendedV2,
}

impl Vocabulary {
    /// The preparation of `signature` in this vocabulary. The caller names
    /// the vocabulary; a signature never selects a grammar that admits more.
    fn prepare<W: Work>(
        self,
        access: &Access<'_, Document<'_, '_, '_, '_, W>, W>,
        signature: NodeIdentity,
        requirements: Requirements,
        enclosing: Option<&counter::Binding<Document<'_, '_, '_, '_, W>>>,
    ) -> Result<prepare::Preparation<NodeIdentity, DocumentIdentity, u64>, ValidationError> {
        match self {
            Self::Baseline => prepare::prepare(access, signature, requirements, enclosing),
            #[cfg(feature = "produce")]
            Self::ExtendedV2 => {
                prepare::prepare_extended_v2(access, signature, requirements, enclosing)
            }
        }
        .map_err(|error| ValidationError::Prepare(Box::new(error)))
    }
}

/// What the caller brings for the paths of the signers.
#[derive(Clone, Copy)]
pub(crate) struct Supplied<'s> {
    /// The trust anchors, then the further certificates.
    pub(crate) certificates: [&'s [&'s [u8]]; 2],
    /// Paths of signers whose key verification judged no path for.
    pub(crate) paths: &'s [DecidedPath<'s>],
}

/// Run the B-B pipeline for the requested structural level, then `then` over
/// its assembled report. A completed negative fact stops before `then`.
pub(crate) fn with_stage<W: Work, R>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    requirements: Requirements,
    vocabulary: Vocabulary,
    supplied: &Supplied<'_>,
    timing: Option<Timing<'_>>,
    then: impl for<'a> FnOnce(
        &Stage<'a, '_, '_, '_, W>,
        &Report<'a>,
    ) -> Result<Outcome<R>, ValidationError>,
) -> Result<Outcome<R>, ValidationError> {
    let work = session.execution();
    path::require_member(session, signature, work)?;

    let document = Document::new(session);
    let access = Access::new(&document, document.snapshot(), work);
    if crate::ts101903::ts101903_signature(session, &access, signature)? {
        return Ok(Outcome::Syntax {
            signature,
            syntax: Syntax::Ts101903V122,
        });
    }
    let enclosing = enclosing_counter(&document, &access, signature)?;
    let prepared = vocabulary.prepare(&access, signature, requirements, enclosing.as_ref())?;
    let fields = prepare::check_fields(&prepared, &access)
        .map_err(|error| ValidationError::Fields(Box::new(error)))?;
    let incorporated = counter::walk(&access, prepared.bound(), |binding, _| {
        Ok::<_, CounterSelectionError<CounterPathError, Error, NodeIdentity>>(
            binding.original().child(),
        )
    })
    .map_err(|error| ValidationError::Counters(Box::new(error)))?;

    let parser = session.certificate_parser();
    let x509 = parser.memory();
    let signers = path::signers_on(session, signature, &incorporated, supplied.paths, x509)?;
    let decoded = path::key_info_certificates(session, signers.iter().map(|(id, _)| *id), x509)?;
    let candidates = path::candidates(&decoded, supplied.certificates, x509)?;
    let anchors = supplied.certificates[0];
    let selection = path::select(&signers, &candidates, anchors, &parser, x509)?;
    let operation = parser.read(&[], 0).map_err(ValidationError::Operation)?;
    let verified_at = path::verification_time(&signers, signature);
    let stated = accuracy::read(&parser, timing.map_or(&[], |timing| timing.accuracies))?;
    let span = signature_span(
        &document,
        &prepared,
        &operation,
        &stated,
        timing,
        path::check_time(&signers, signature),
    )?;
    let paths = path::check(session, &selection, (signature, span), x509)?;
    let root = match paths.get(signature, x509) {
        Ok(root) => root,
        Err(CounterPathError::Missing(failure)) => {
            return Ok(Outcome::Path { signature, failure });
        }
        Err(CounterPathError::Resource(cause)) => return Err(Error::from(cause).into()),
    };

    let bound = pki::bind_counters(prepared.bound(), &access, |binding, work| {
        paths.get(binding.original().child(), work)
    });
    let counters = match bound {
        Ok(counters) => counters,
        Err(error) => return counter_fact(error),
    };
    let hashes = match hashes::check_participants(&prepared, &counters, &access)
        .map_err(|error| ValidationError::Hashes(Box::new(error)))?
    {
        ParticipantBinding::Bound(hashes) => hashes,
        ParticipantBinding::Unproven(problem) => return Ok(Outcome::Hashes(problem)),
    };
    let certificate = certificate::check_path(
        &document,
        prepared.bound(),
        prepared.certificates(),
        root,
        &document,
        work,
    )
    .map_err(|error| ValidationError::Certificate(Box::new(error)))?;
    let report = baseline::basic(
        BasicInput {
            fields: &fields,
            hashes: &hashes,
            certificate: &certificate,
            counters: &counters,
        },
        &document,
        &operation,
    )
    .map_err(|error| ValidationError::Basic(Box::new(error)))?;
    then(
        &Stage {
            session,
            document: &document,
            access: &access,
            prepared: &prepared,
            counters: &counters,
            certificate: &certificate,
            parser: &parser,
            operation: &operation,
            signer_time: verified_at.expect("a checked root path has its trust evidence"),
            stated: &stated,
            // B-B reads no token, so this choice is never consulted there.
            token_profile: timing.map_or(TokenProfile::Etsi, |timing| timing.profile),
        },
        &report,
    )
}
