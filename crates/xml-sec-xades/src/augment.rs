//! `XAdES` augmentation to B-T, B-LT and B-LTA over a caller-owned
//! timestamp exchange.
//!
//! [`request_timestamp`] computes the `SignatureTimeStamp` input of one
//! signature that meets B-B (EN 319 132-1 §5.3) and encodes the RFC 3161
//! request over it; the caller sends that request to its TSA.
//! [`complete_timestamp`] checks the TSA response against that exact request
//! and the unchanged document, appends the token as a `SignatureTimeStamp`
//! and publishes the new generation only after it meets the requested level.
//! [`add_validation_data`] then appends the certificates and statuses a B-T
//! signature lacks for B-LT, and [`request_archive_timestamp`] requests the
//! `ArchiveTimeStamp` of B-LTA or of its renewal, which [`complete_timestamp`]
//! completes in the same way; [`request_archive_timestamp_with_renewal`] puts
//! a `RenewedDigestsV2` before that archive. Nothing is fetched and no clock
//! is read here.

mod extended;
mod historical;
mod seal;
mod store;
mod validation_data;
mod values;

pub use seal::{EvidenceError, SealKind, VerifyError, request_evidence_record};

pub use extended::{
    CompleteReferences, ExtendedKind, ReferenceSyntax, add_complete_references,
    request_extended_timestamp,
};
pub use historical::{
    add_historical_references, add_historical_values, request_historical_extended_timestamp,
    request_historical_timestamp,
};
pub use store::{PolicyStoreRequest, add_policy_store};
use structured_xades::legacy::Profile;
pub use validation_data::{
    DataAdded, ValidationData, add_extended_values, add_validation_data, refresh_validation_data,
};

use crate::accuracy;
use crate::basic::{Outcome, Stage, Supplied, ValidationError, Vocabulary, with_stage};
use crate::create::{Assessment, Carried};
use crate::draft::{Draft, DraftError, ValueError};
use crate::level::{
    ExtendedLevel, Inputs, Level, Met, Visit, read_certificates, unrecognized, validate_with,
};
use crate::placement::{self, DS, PlacementError, Unsigned};
use crate::{Error, Snapshot};
use alloc::{boxed::Box, string::String};
use core::convert::Infallible;
use structured_asn1::digest::{Digest, Resolution};
use structured_asn1::memory::{MemoryError, OwnedVec, Work};
use structured_asn1::{Oid, Parser, Reader, Tag, universal};
use structured_cms::directory::{CertificateAgreement, matches_certificate_in};
use structured_cms::stream::{self, Sink, StreamError};
use structured_cms::timestamp::response::Status;
use structured_cms::timestamp::{
    CheckContext, ImprintAgreement, NewRequest, Request, RequestAgreement, RequestEncodingError,
    RequestFields, RequestWindow, Requested, Response, Timeliness, Token,
};
use structured_pkix::Certificate;
use structured_pkix::algorithm::digest::{self, AsnDigest};
use structured_pkix::path::EffectiveKey;
use structured_xades::baseline::{self, Evidence};
use structured_xades::produce::{
    self, Augmentation, Event, ExtendedRequestError, PreparationError, ReferenceWriter,
    ResponseCheck, ResponseError, TimestampKind, Transaction, Writer,
};
use structured_xades::renewed::{self, CreationError};
use structured_xades::timestamp::InputError;
use structured_xades::unsigned::Requirements;
use structured_xades::xml::Xml;
use xml_sec::IdAttributeRegistration;
use xml_sec::document::{DocumentIdentity, NodeIdentity, XmlDocument, XmlDocumentError};
use xml_sec::xmldsig::DigestAlgorithm;
use xml_sec::xmldsig::cms::{CmsProvider, CmsProviderError, DigestOutput};
use xml_sec::xmldsig::extension::{ScalarError, TreeError};
use xml_sec::xmldsig::{
    DsigError, ReplayError, VerificationRequest, VerifiedSession, VerifyContext,
    with_verified_request,
};

/// The timestamp to request for one signature.
pub struct TimestampRequest<'a> {
    /// ID of the `Signature` to timestamp.
    pub signature: &'a str,
    /// Hash of the message imprint; the operation's digest policy must allow it.
    pub digest: digest::Algorithm,
    /// TSA policy to request, if any.
    pub policy: Option<Oid<'a>>,
    /// Unsigned nonce magnitude from the caller's entropy source. Without it,
    /// [`Completion::window`] has to establish that the response is fresh.
    pub nonce: Option<&'a [u8]>,
    /// ID attributes beyond the standard spellings.
    pub id_attributes: &'a [IdAttributeRegistration],
}

/// Detached objects of a signed `Manifest` to digest again under a new method
/// before an archive timestamp protects them (EN 319 132-1 §5.5.3).
///
/// Which digests are losing strength is the caller's decision; the format
/// only requires the new method to differ from each old one.
#[derive(Debug, Clone, Copy)]
pub struct DigestRenewal<'a> {
    /// `Algorithm` URI of the new digest, written as given. The operation's
    /// digest policy must allow it.
    pub method: &'a str,
    /// IDs of the `Manifest` `Reference` elements whose detached objects are
    /// renewed; the verification request supplies their bytes.
    pub references: &'a [&'a str],
}

/// A timestamp request bound to the document generation it covers.
///
/// Send [`PendingTimestamp::request`] to the TSA and pass the response to
/// [`complete_timestamp`]. Any change to the document in between makes the
/// request stale.
#[derive(Debug)]
pub struct PendingTimestamp {
    document: DocumentIdentity,
    generation: u64,
    signature: String,
    kind: Stamp,
    /// The level the signature met when the request was made, and must still
    /// meet when it is completed.
    basis: Requirements,
    request: OwnedVec<u8>,
    /// The `RenewedDigestsV2` the archive input covers, computed over the
    /// requested generation and published only together with the archive.
    renewal: Option<String>,
    /// What an extended request was made with, so that completion can make
    /// it again over the current generation.
    repeat: Option<Repeat>,
}

/// The parameters of a timestamp request, owned.
#[derive(Debug)]
struct Repeat {
    digest: digest::Algorithm,
    /// Content octets of the requested policy identifier.
    policy: Option<alloc::vec::Vec<u8>>,
    nonce: Option<alloc::vec::Vec<u8>>,
}

impl Repeat {
    fn of(request: &TimestampRequest<'_>) -> Self {
        Self {
            digest: request.digest,
            policy: request.policy.map(|oid| oid.as_bytes().to_vec()),
            nonce: request.nonce.map(<[u8]>::to_vec),
        }
    }

    /// The request for `signature` these parameters describe.
    fn request<'a>(&'a self, signature: &'a str) -> TimestampRequest<'a> {
        TimestampRequest {
            signature,
            digest: self.digest,
            // The octets came from a parsed identifier, so they are well formed.
            policy: self.policy.as_deref().map(Oid::from_bytes),
            nonce: self.nonce.as_deref(),
            id_attributes: &[],
        }
    }
}

/// The property a pending timestamp completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stamp {
    /// An EN 319 132-1 `SignatureTimeStamp` or `ArchiveTimeStamp`.
    Baseline(TimestampKind),
    /// A TS 101 903 X timestamp or archive timestamp.
    Extended(ExtendedKind),
    /// The `SignatureTimeStamp` of a signature in a historical vocabulary,
    /// or with a kind, its X timestamp or archive timestamp.
    Historical(Profile, Option<ExtendedKind>),
    /// The initial archive timestamp of a new evidence record.
    Seal(SealKind),
}

impl PendingTimestamp {
    /// The DER `TimeStampReq` (RFC 3161 §2.4.1) to send to the TSA.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        &self.request
    }
}

/// What a TSA response is checked with and what the result must meet.
pub struct Completion<'a, 'inputs> {
    /// The verification that assesses the document before and after the token
    /// is added.
    pub assessment: &'a Assessment<'a, 'inputs>,
    /// Evidence of the level the new generation must meet, B-T or above:
    /// anchors of the TSA's path, UTC facts and authority accuracies. A
    /// historical signature's timestamp reads only the evidence; its level
    /// does not apply (see [`complete_timestamp`]).
    pub inputs: &'a Inputs<'a>,
    /// Caller-established window in which the request was uniquely
    /// outstanding (RFC 3161 §6); it proves freshness when no nonce was sent.
    pub window: Option<RequestWindow>,
    /// ID attributes beyond the standard spellings.
    pub id_attributes: &'a [IdAttributeRegistration],
}

/// What the checker found about a token that is not evidence for the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenFacts {
    /// Whether the token's imprint covers the signature's timestamp input.
    pub imprint: ImprintAgreement,
    /// Whether the token's imprint is the requested one.
    pub requested_imprint: Option<RequestAgreement>,
    /// Whether the token repeats the requested nonce and policy.
    pub requested_fields: Option<RequestFields>,
    /// What establishes, or fails to establish, that the token is fresh.
    pub timeliness: Timeliness,
}

/// An augmentation that published nothing, with its original cause.
#[derive(Debug, thiserror::Error)]
pub enum AugmentError {
    /// No `Signature` element has the ID.
    #[error("no Signature has the ID {0:?}")]
    UnknownSignature(String),
    /// The signature has no `XAdES` qualifying properties targeting it.
    #[error("signature {0:?} has no XAdES qualifying properties")]
    NotXades(String),
    /// An evidence record seals the signature, which then takes no new
    /// unsigned property but its records' own edits (ETSI TS 119 132-3
    /// §5.1.1).
    #[error("signature {0:?} is sealed by an evidence record")]
    Sealed(String),
    /// The document changed since the request was made.
    #[error("the document changed since the timestamp was requested")]
    Changed,
    /// A digest renewal names no reference.
    #[error("a digest renewal names no reference")]
    NothingToRenew,
    /// No authenticated `Manifest` reference of the signature has the ID.
    #[error("no signed Manifest reference has the ID {0:?}")]
    UnknownReference(String),
    /// The shared renewal rules refused the selected references or method.
    #[error("digest renewal refused: {0:?}")]
    Renewal(Box<CreationError<Error, Error, NodeIdentity, DocumentIdentity, u64>>),
    /// The completion asks for a level below B-T.
    #[error("a completed timestamp is assessed at B-T or above, not {0:?}")]
    BelowTimestamped(Requirements),
    /// The completion of an archive timestamp asks for a level below B-LTA.
    #[error("a completed archive timestamp is assessed at B-LTA, not {0:?}")]
    BelowArchival(Requirements),
    /// Added validation data is assessed at a level below B-LT.
    #[error("added validation data is assessed at B-LT or above, not {0:?}")]
    BelowLongTerm(Requirements),
    /// A required OCSP response has no whole `OCSPResponse` among the caller's
    /// responses or the document's values.
    #[error("a required OCSP response has no whole OCSPResponse to incorporate")]
    MissingEnvelope,
    /// The document does not satisfy the assessment's verification request.
    #[error("the document does not satisfy the verification request")]
    NotAccepted,
    /// Verification could not complete.
    #[error(transparent)]
    Verification(#[from] DsigError),
    /// A baseline assessment could not complete.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The signature does not meet B-B before the token is added, or the new
    /// generation does not meet the requested level; the outcome names why.
    #[error("the required level is not met: {0:?}")]
    Unmet(Outcome<()>),
    /// The shared augmentation rules refused the step.
    #[error("augmentation refused: {0:?}")]
    Construction(produce::Error<Infallible>),
    /// The timestamp input could not be produced.
    #[error("timestamp input failed: {0:?}")]
    Input(Box<InputError<Error, NodeIdentity>>),
    /// The provider has no implementation of the requested digest.
    #[error("the requested imprint digest is not supported")]
    UnsupportedDigest,
    /// The provider could not compute the imprint.
    #[error(transparent)]
    Imprint(CmsProviderError),
    /// The request could not be encoded.
    #[error("timestamp request encoding failed: {0:?}")]
    Encoding(Box<RequestEncodingError>),
    /// ASN.1 processing could not start or failed.
    #[error("ASN.1 processing failed: {0:?}")]
    Asn1(structured_asn1::Error),
    /// The hash algorithm identifier could not be read.
    #[error("algorithm identifier failed: {0:?}")]
    Pkix(structured_pkix::Error),
    /// The request or response is not a conforming RFC 3161 message.
    #[error("timestamp message failed: {0:?}")]
    Message(structured_cms::Error),
    /// The TSA granted no token; the status is unauthenticated.
    #[error("the TSA granted no token: {0:?}")]
    Refused(Status),
    /// No supplied or carried certificate is the token's signer.
    #[error("no available certificate is the token's signer")]
    MissingAuthority,
    /// The token signer could not be compared with a certificate.
    #[error("timestamp signer comparison failed: {0:?}")]
    Signer(structured_cms::directory::Error),
    /// The response check could not complete.
    #[error("timestamp response check failed: {0:?}")]
    Check(Box<ResponseError<Error, NodeIdentity, CmsProviderError, Infallible>>),
    /// The token is not evidence for this request and document.
    #[error("the token is not evidence for the request: {0:?}")]
    Unproven(TokenFacts),
    /// The property draft could not be completed.
    #[error(transparent)]
    Draft(#[from] DraftError),
    /// The signature's canonicalization method could not be copied.
    #[error("canonicalization method copy failed: {0}")]
    Method(DsigError),
    /// The document refused the mutation.
    #[error(transparent)]
    Document(#[from] XmlDocumentError),
    /// The document could not be read.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// An attribute of the document could not be read.
    #[error(transparent)]
    Scalar(#[from] ScalarError),
    /// A supplied certificate could not be read.
    #[error(transparent)]
    Adapter(#[from] Error),
    /// The signature signed no explicit signature policy a store could hold
    /// (EN 319 132-1 §5.2.10).
    #[error("signature {0:?} signed no explicit signature policy")]
    NoExplicitPolicy(String),
    /// The signature already has a `SignaturePolicyStore`.
    #[error("signature {0:?} already stores its policy")]
    PolicyStored(String),
    /// The policy store was refused: the policy is not the signed one, or a
    /// value or its digest could not be drafted.
    #[error("policy store refused: {0:?}")]
    Store(Box<produce::Error<crate::properties::PropertyError>>),
    /// The actors or artifacts of the signature's paths could not be
    /// attributed.
    #[error("artifact attribution failed: {0:?}")]
    Uses(structured_ltv::pki::UsesError<NodeIdentity>),
    /// A reference digest could not be computed.
    #[error("reference digest failed: {0:?}")]
    ReferenceDigest(Box<structured_asn1::digest::OnceError<CmsProviderError>>),
    /// The reference digest is one these references may not use: MD5 in the
    /// V2 names, or a method without an external digest.
    #[error("the reference digest is not permitted for these references")]
    ProhibitedReferenceDigest,
    /// The request of an extended timestamp could not be made.
    #[error("extended timestamp request failed: {0:?}")]
    ExtendedRequest(Box<ExtendedRequestError<Error, NodeIdentity, CmsProviderError>>),
    /// The signature could not be read in its historical vocabulary.
    #[error("historical signature processing failed: {0}")]
    Historical(String),
    /// The TS 101 903 levels beyond T are written in the names of V1.3.2
    /// (`CompleteCertificateRefs`, `SigAndRefsTimeStamp`), which only the
    /// TS 103 171 profile of V1.3.2 uses among the historical vocabularies.
    #[error("the levels beyond T are not created in the {0:?} vocabulary")]
    HistoricalLevel(Profile),
    /// The V2 reference names (`CompleteCertificateRefsV2`,
    /// `SigAndRefsTimeStampV2`) are EN 319 132-1 Annex A's; a historical
    /// signature takes only the original ones.
    #[error("a historical signature takes no {0:?} references")]
    HistoricalReferenceSyntax(ReferenceSyntax),
    /// A timestamp's missing validation data belongs right after it (ETSI
    /// TS 101 903 V1.4.2 §8.1.1), but a later archive timestamp covers that
    /// place: it had to be added before that archive timestamp.
    #[error("a later archive timestamp covers the place of a timestamp's validation data")]
    TimestampDataCovered,
    /// A signed content timestamp's missing validation data must name it by
    /// URI (ETSI TS 101 903 V1.4.2 §8.1.1), but the timestamp has no `Id`.
    #[error("a signed timestamp whose validation data is missing has no Id")]
    TimestampDataUnaddressed,
    /// A signed content timestamp's missing validation data has no place
    /// after the last archive timestamp that does not follow another
    /// timestamp, which readers would take it for (EN 319 132-1 §5.5.1.2).
    #[error("no place for a signed timestamp's validation data follows no other timestamp")]
    TimestampDataAmbiguous,
    /// The signer's path is not bound to the signature, so no reference
    /// names its certificates or statuses.
    #[error("the signer's path is not bound to the signature")]
    UnboundSigner,
    /// An evidence record could not be added.
    #[error("evidence record refused: {0:?}")]
    Evidence(Box<EvidenceError>),
    /// The current execution refused work or storage.
    #[error("augmentation resource refusal: {0}")]
    Resource(MemoryError),
}

impl From<MemoryError> for AugmentError {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

impl From<PlacementError> for AugmentError {
    fn from(error: PlacementError) -> Self {
        match error {
            PlacementError::UnknownSignature(id) => Self::UnknownSignature(id),
            PlacementError::NotXades(id) => Self::NotXades(id),
            PlacementError::Sealed(id) => Self::Sealed(id),
            PlacementError::Tree(error) => Self::Tree(error),
            PlacementError::Scalar(error) => Self::Scalar(error),
            PlacementError::Resource(error) => Self::Resource(error),
        }
    }
}

/// Compute the `SignatureTimeStamp` input of `request.signature` and encode
/// the RFC 3161 request for it.
///
/// The signature must meet every B-B requirement under `assessment`. The
/// input is canonicalized with the signature's own `CanonicalizationMethod`,
/// which the completed property repeats. The request asks the TSA to include
/// its certificate.
///
/// # Errors
/// Returns the original cause; the document is never changed.
pub fn request_timestamp<W: Work>(
    document: &XmlDocument,
    request: &TimestampRequest<'_>,
    assessment: &Assessment<'_, '_>,
    work: &W,
) -> Result<PendingTimestamp, AugmentError> {
    requested(
        document,
        request,
        assessment,
        &Gate::Basic([assessment.certificates, &[]]),
        TimestampKind::Signature,
        work,
    )
}

/// Compute the input of a new `ArchiveTimeStamp` (EN 319 132-1 §5.5.2.3) of
/// `request.signature` and encode the RFC 3161 request for it.
///
/// The signature must meet `inputs.requirements`, B-LT for its first archive
/// and B-LTA to renew earlier ones, under `assessment` and the caller's
/// evidence in `inputs`. The archive input covers every earlier unsigned
/// property, archives included, so each renewal protects all that came before.
/// Validation data the next archive needs is added first with
/// [`add_validation_data`]. Pass the response to [`complete_timestamp`].
///
/// # Errors
/// Returns the original cause, [`AugmentError::BelowLongTerm`] for a level
/// below B-LT; the document is never changed.
///
/// # Examples
///
/// ```no_run
/// use structured_pkix::algorithm::digest::Algorithm;
/// use xml_sec_xades::{
///     Assessment, Completion, Inputs, Requirements, TimestampRequest, complete_timestamp,
///     request_archive_timestamp,
/// };
/// # fn archive(
/// #     document: &mut xml_sec::XmlDocument,
/// #     assessment: &Assessment<'_, '_>,
/// #     evidence: &Inputs<'_>,
/// #     tsa: impl Fn(&[u8]) -> Vec<u8>,
/// #     nonce: &[u8],
/// #     work: &structured_asn1::memory::Memory,
/// # ) -> Result<(), xml_sec_xades::AugmentError> {
/// // A fresh random nonce per request (RFC 3161 §2.4.1).
/// let pending = request_archive_timestamp(
///     document,
///     &TimestampRequest {
///         signature: "sig",
///         digest: Algorithm::Sha256,
///         policy: None,
///         nonce: Some(nonce),
///         id_attributes: &[],
///     },
///     assessment,
///     &Inputs { requirements: Requirements::LongTerm, ..*evidence },
///     work,
/// )?;
/// let response = tsa(pending.request());
/// complete_timestamp(
///     document,
///     &pending,
///     &response,
///     &Completion {
///         assessment,
///         inputs: &Inputs { requirements: Requirements::Archival, ..*evidence },
///         window: None,
///         id_attributes: &[],
///     },
///     work,
/// )
/// # }
/// ```
pub fn request_archive_timestamp<W: Work>(
    document: &XmlDocument,
    request: &TimestampRequest<'_>,
    assessment: &Assessment<'_, '_>,
    inputs: &Inputs<'_>,
    work: &W,
) -> Result<PendingTimestamp, AugmentError> {
    let certificates = archival(inputs, assessment, work)?;
    let inputs = Inputs {
        certificates: &certificates,
        ..*inputs
    };
    requested(
        document,
        request,
        assessment,
        &Gate::LongTerm(&inputs),
        TimestampKind::Archive,
        work,
    )
}

/// [`request_archive_timestamp`] over the signature with a `RenewedDigestsV2`
/// (EN 319 132-1 §5.5.3) of `renewal` added, which the archive then protects.
///
/// The renewal digests each selected detached object, and the canonical
/// `Reference` that names it, under `renewal.method`, with the signature's
/// own `CanonicalizationMethod`. Only references of a signed `Manifest` whose
/// objects verified as detached ones qualify. The property is computed over
/// the current generation but never published on its own:
/// [`complete_timestamp`] adds it with the archive timestamp as one new
/// generation. The document is borrowed mutably only to compute the archive
/// input with the property in place; that generation is discarded.
///
/// # Errors
/// Returns the original cause, among them [`AugmentError::UnknownReference`]
/// for an ID that names no signed `Manifest` reference and
/// [`AugmentError::Renewal`] for a reference or method the shared rules
/// refuse; the document is never changed.
///
/// # Examples
///
/// ```no_run
/// use structured_pkix::algorithm::digest::Algorithm;
/// use xml_sec_xades::{
///     Assessment, DigestRenewal, Inputs, Requirements, TimestampRequest,
///     request_archive_timestamp_with_renewal,
/// };
/// # fn renew(
/// #     document: &mut xml_sec::XmlDocument,
/// #     assessment: &Assessment<'_, '_>,
/// #     evidence: &Inputs<'_>,
/// #     nonce: &[u8],
/// #     work: &structured_asn1::memory::Memory,
/// # ) -> Result<xml_sec_xades::PendingTimestamp, xml_sec_xades::AugmentError> {
/// // A fresh random nonce per request (RFC 3161 §2.4.1).
/// let pending = request_archive_timestamp_with_renewal(
///     document,
///     &TimestampRequest {
///         signature: "sig",
///         digest: Algorithm::Sha256,
///         policy: None,
///         nonce: Some(nonce),
///         id_attributes: &[],
///     },
///     &DigestRenewal {
///         method: "http://www.w3.org/2001/04/xmlenc#sha512",
///         references: &["detached-object"],
///     },
///     assessment,
///     &Inputs { requirements: Requirements::LongTerm, ..*evidence },
///     work,
/// )?;
/// // Send `pending.request()` to the TSA, then pass its response to
/// // `complete_timestamp`, which adds the renewal and the archive together.
/// # Ok(pending)
/// # }
/// ```
pub fn request_archive_timestamp_with_renewal<W: Work>(
    document: &mut XmlDocument,
    request: &TimestampRequest<'_>,
    renewal: &DigestRenewal<'_>,
    assessment: &Assessment<'_, '_>,
    inputs: &Inputs<'_>,
    work: &W,
) -> Result<PendingTimestamp, AugmentError> {
    if renewal.references.is_empty() {
        return Err(AugmentError::NothingToRenew);
    }
    let certificates = archival(inputs, assessment, work)?;
    let inputs = Inputs {
        certificates: &certificates,
        ..*inputs
    };
    let gate = Gate::LongTerm(&inputs);
    let (identity, generation, unsigned) = document.with_view(|view| {
        let located = placement::locate(view, request.signature, request.id_attributes, work)?;
        Ok::<_, AugmentError>((view.identity(), view.generation(), located.unsigned))
    })?;
    // The renewal needs only the checked references; the staged generation
    // below is the one assessed at `inputs.requirements`, and the property
    // adds nothing a lower generation lacks for that level.
    let property = with_verified_request(
        document,
        assessment.context,
        assessment.request,
        work,
        |session| {
            Ok(
                selected(document, &session, request.signature, request.id_attributes).and_then(
                    |node| {
                        gated(
                            &session,
                            node,
                            &Gate::Basic([inputs.anchors, inputs.certificates]),
                            |stage, _| renewed_digests(stage, request, renewal, unsigned),
                        )
                    },
                ),
            )
        },
    )??;
    // The transaction only stages the property: failing it on purpose
    // restores the requested generation, which completion checks for.
    let Err(encoded) = document.transaction(|document| {
        Err::<Infallible, _>(staged(
            document, request, assessment, &gate, unsigned, &property, work,
        ))
    });
    Ok(PendingTimestamp {
        document: identity,
        generation,
        signature: request.signature.into(),
        kind: Stamp::Baseline(TimestampKind::Archive),
        basis: gate.requirements(),
        request: encoded?,
        renewal: Some(property),
        repeat: None,
    })
}

/// The pooled certificates of an archive request at `inputs.requirements`,
/// which must be B-LT or above.
fn archival<'c, W: Work>(
    inputs: &Inputs<'c>,
    assessment: &Assessment<'c, '_>,
    work: &W,
) -> Result<OwnedVec<&'c [u8]>, AugmentError> {
    if matches!(
        inputs.requirements,
        Requirements::Basic | Requirements::Timestamped
    ) {
        return Err(AugmentError::BelowLongTerm(inputs.requirements));
    }
    pooled(inputs, assessment, work)
}

/// The archive request over `document` with `property` inserted at `unsigned`.
fn staged<W: Work>(
    document: &mut XmlDocument,
    request: &TimestampRequest<'_>,
    assessment: &Assessment<'_, '_>,
    gate: &Gate<'_>,
    unsigned: Unsigned,
    property: &str,
    work: &W,
) -> Result<OwnedVec<u8>, AugmentError> {
    unsigned.insert(document, property)?;
    let carried = Carried::new::<_, AugmentError>(document, assessment.request, work)?;
    encoded(
        document,
        request,
        assessment.context,
        &carried.request(assessment.request),
        gate,
        TimestampKind::Archive,
        work,
    )
}

/// The `RenewedDigestsV2` of `renewal` over the stage's generation, as markup.
fn renewed_digests<W: Work>(
    stage: &Stage<'_, '_, '_, '_, W>,
    request: &TimestampRequest<'_>,
    renewal: &DigestRenewal<'_>,
    unsigned: Unsigned,
) -> Result<String, AugmentError> {
    let view = stage.session.view();
    let execution = stage.session.execution();
    let mut wanted = execution.memory().vector();
    wanted.try_reserve_exact(renewal.references.len())?;
    for id in renewal.references {
        let node = view
            .node_for_id(id, request.id_attributes)
            .ok_or_else(|| AugmentError::UnknownReference((*id).into()))?;
        wanted.try_push((node, false))?;
    }
    let method = signed_method(stage, request.signature)?;
    let created = renewed::create(
        stage.document,
        stage.prepared.bound(),
        method,
        renewal.method,
        stage.document,
        execution,
        |candidate, work| {
            work.charge_work(wanted.len() as u64)?;
            let mut chosen = false;
            for (node, seen) in &mut wanted {
                if *node == candidate.reference {
                    *seen = true;
                    chosen = true;
                }
            }
            Ok(chosen)
        },
    )
    .map_err(|error| AugmentError::Renewal(Box::new(error)))?;
    // An ID of an element that is no authenticated Manifest reference was
    // never offered for selection.
    if let Some(index) = wanted.iter().position(|(_, seen)| !seen) {
        return Err(AugmentError::UnknownReference(
            renewal.references[index].into(),
        ));
    }
    let mut staging = Staging {
        session: stage.session,
        base: stage.document.snapshot(),
        signature: stage.prepared.bound().containers().signature(),
        unsigned: unsigned.signature_properties(),
        draft: Draft::new(),
    };
    created
        .write(&mut staging, execution)
        .map_err(construction)?;
    Ok(staging.draft.finish()?.0)
}

/// The request of a `kind` timestamp over a signature that passes `gate`.
fn requested<W: Work>(
    document: &XmlDocument,
    request: &TimestampRequest<'_>,
    assessment: &Assessment<'_, '_>,
    gate: &Gate<'_>,
    kind: TimestampKind,
    work: &W,
) -> Result<PendingTimestamp, AugmentError> {
    let (identity, generation) = document.with_view(|view| {
        placement::locate(view, request.signature, request.id_attributes, work)?;
        Ok::<_, AugmentError>((view.identity(), view.generation()))
    })?;
    let encoded = encoded(
        document,
        request,
        assessment.context,
        assessment.request,
        gate,
        kind,
        work,
    )?;
    Ok(PendingTimestamp {
        document: identity,
        generation,
        signature: request.signature.into(),
        kind: Stamp::Baseline(kind),
        basis: gate.requirements(),
        request: encoded,
        renewal: None,
        repeat: None,
    })
}

/// The DER request of a `kind` timestamp over the signature of `document`
/// that passes `gate` under `verification`.
fn encoded<W: Work>(
    document: &XmlDocument,
    request: &TimestampRequest<'_>,
    context: &VerifyContext<'_>,
    verification: &VerificationRequest<'_>,
    gate: &Gate<'_>,
    kind: TimestampKind,
    work: &W,
) -> Result<OwnedVec<u8>, AugmentError> {
    with_verified_request(document, context, verification, work, |session| {
        Ok(
            selected(document, &session, request.signature, request.id_attributes).and_then(
                |node| {
                    gated(&session, node, gate, |stage, level| {
                        let method = signed_method(stage, request.signature)?;
                        let execution = stage.session.execution();
                        let mut input = Augmentation::new(stage.document, stage.prepared)
                            .input(level.baseline(), kind, method, execution)
                            .map_err(|error| match error {
                                PreparationError::Admission(error) => {
                                    AugmentError::Construction(error)
                                }
                                PreparationError::Input(error) => {
                                    AugmentError::Input(Box::new(error))
                                }
                            })?;
                        let cms = stage.session.cms_provider();
                        let identity = cms
                            .identity(request.digest)
                            .ok_or(AugmentError::UnsupportedDigest)?;
                        let hashed = imprint(&cms, identity, &mut input, execution)?;
                        encode(stage.parser, request, hashed.as_ref())
                    })
                },
            ),
        )
    })?
}

/// Check `response` against `pending` and publish its token as the
/// `SignatureTimeStamp` or `ArchiveTimeStamp` the request was for, as one new
/// generation of `document`, after that generation meets
/// `completion.inputs.requirements`: B-T or above for a signature timestamp,
/// B-LTA for an archive one.
///
/// The unchanged generation must still meet the level it met at the request.
/// The response must carry a token that the shared RFC 3161 checker accepts
/// for the exact request and for the signature's current timestamp input,
/// signed by a certificate the token carries or the caller supplies in
/// `completion.inputs`. Freshness comes from the request nonce or from
/// `completion.window`.
///
/// A timestamp of a historical signature (from
/// [`request_historical_timestamp`] or
/// [`request_historical_extended_timestamp`]) has no EN 319 132-1 level to
/// meet, so `completion.inputs.requirements` does not apply to it: the new
/// generation is published once it still meets the BES requirements of its
/// profile and every timestamp has a TSA path to the caller's anchors. Its
/// validation values are checked by [`add_historical_values`].
///
/// # Errors
/// Returns the original cause, and [`AugmentError::Changed`] when the
/// document is not the generation the request was made for; the document is
/// unchanged.
pub fn complete_timestamp<W: Work>(
    document: &mut XmlDocument,
    pending: &PendingTimestamp,
    response: &[u8],
    completion: &Completion<'_, '_>,
    work: &W,
) -> Result<(), AugmentError> {
    admitted(pending.kind, completion.inputs.requirements)?;
    if document.with_view(|view| (view.identity(), view.generation()))
        != (pending.document, pending.generation)
    {
        return Err(AugmentError::Changed);
    }
    let assessment = completion.assessment;
    let signature = pending.signature.as_str();
    let certificates = pooled(completion.inputs, assessment, work)?;
    let inputs = Inputs {
        certificates: &certificates,
        ..*completion.inputs
    };
    let basis = Inputs {
        requirements: pending.basis,
        ..inputs
    };
    let (gate, kind) = match pending.kind {
        Stamp::Baseline(TimestampKind::Signature) => (
            Gate::Basic([assessment.certificates, &[]]),
            Ok(TimestampKind::Signature),
        ),
        Stamp::Baseline(TimestampKind::Archive) => {
            (Gate::LongTerm(&basis), Ok(TimestampKind::Archive))
        }
        Stamp::Extended(kind) => (Gate::Extended(&basis), Err(kind)),
        // A historical signature is assessed under its own profile's
        // requirements, over the same pooled certificates as the others.
        Stamp::Historical(..) => {
            return historical::complete(document, pending, response, completion, &inputs, work);
        }
        Stamp::Seal(kind) => {
            return seal::complete(
                document,
                pending,
                kind,
                response,
                completion,
                [&inputs, &basis],
                work,
            );
        }
    };
    let unsigned = |document: &XmlDocument| {
        document.with_view(|view| {
            placement::locate(view, signature, completion.id_attributes, work)
                .map(|located| located.unsigned)
        })
    };
    // A renewal and the archive that protects it form one generation.
    document.transaction(|document| {
        if let Some(renewal) = &pending.renewal {
            unsigned(document)?.insert(document, renewal)?;
        }
        let unsigned = unsigned(document)?;
        let carried = Carried::new::<_, AugmentError>(document, assessment.request, work)?;
        let property = with_verified_request(
            document,
            assessment.context,
            &carried.request(assessment.request),
            work,
            |session| {
                Ok(
                    selected(document, &session, signature, completion.id_attributes).and_then(
                        |node| {
                            gated(&session, node, &gate, |stage, level| match kind {
                                Ok(kind) => timestamped(
                                    stage,
                                    level.baseline(),
                                    kind,
                                    pending,
                                    response,
                                    completion,
                                    unsigned,
                                ),
                                Err(kind) => extended::timestamped(
                                    stage, level, kind, pending, response, completion, unsigned,
                                ),
                            })
                        },
                    ),
                )
            },
        )??;
        publish(
            document,
            &Publication {
                assessment,
                inputs: &inputs,
                vocabulary: match pending.kind {
                    Stamp::Extended(_) => Vocabulary::ExtendedV2,
                    _ => Vocabulary::Baseline,
                },
                signature,
                id_attributes: completion.id_attributes,
                unsigned,
            },
            core::slice::from_ref(&property),
            work,
        )
    })
}

/// Whether a completed `kind` may be assessed at `requirements`.
fn admitted(kind: Stamp, requirements: Requirements) -> Result<(), AugmentError> {
    match kind {
        Stamp::Baseline(TimestampKind::Signature) | Stamp::Extended(_)
            if requirements == Requirements::Basic =>
        {
            Err(AugmentError::BelowTimestamped(requirements))
        }
        Stamp::Baseline(TimestampKind::Archive) if requirements != Requirements::Archival => {
            Err(AugmentError::BelowArchival(requirements))
        }
        Stamp::Seal(_)
            if matches!(
                requirements,
                Requirements::Basic | Requirements::Timestamped
            ) =>
        {
            Err(AugmentError::BelowLongTerm(requirements))
        }
        Stamp::Baseline(_) | Stamp::Extended(_) | Stamp::Historical(..) | Stamp::Seal(_) => Ok(()),
    }
}

/// The input certificates, then the ones the assessment's B-B path used.
///
/// The signer's path forms from the certificates its B-B assessment used, as
/// it did before anything was added. They join the pool any path may use,
/// never the anchors: every other path still has to end at an input anchor.
fn pooled<'c, W: Work>(
    inputs: &Inputs<'c>,
    assessment: &Assessment<'c, '_>,
    work: &W,
) -> Result<OwnedVec<&'c [u8]>, AugmentError> {
    let mut certificates = work.memory().vector();
    certificates.try_reserve_exact(inputs.certificates.len() + assessment.certificates.len())?;
    for certificate in inputs.certificates.iter().chain(assessment.certificates) {
        certificates.try_push(*certificate)?;
    }
    Ok(certificates.into_owned())
}

/// Where a new generation is published and what it must meet.
struct Publication<'p, 'a, 'inputs> {
    assessment: &'p Assessment<'a, 'inputs>,
    inputs: &'p Inputs<'p>,
    /// The vocabulary the new generation is assessed in.
    vocabulary: Vocabulary,
    signature: &'p str,
    id_attributes: &'p [IdAttributeRegistration],
    unsigned: Unsigned,
}

/// Insert `properties`, in order, among the unsigned signature properties and
/// keep the result only if it satisfies the assessment's verification request
/// and meets `inputs.requirements`. Without a property nothing is committed,
/// so the document keeps its generation either way.
fn publish<W: Work>(
    document: &mut XmlDocument,
    publication: &Publication<'_, '_, '_>,
    properties: &[String],
    work: &W,
) -> Result<(), AugmentError> {
    let unsigned = publication.unsigned;
    publish_with(
        document,
        publication,
        |document| Ok(unsigned.insert_all(document, properties)?),
        work,
    )
}

/// [`publish`] with the new generation made by `insert`.
fn publish_with<W: Work>(
    document: &mut XmlDocument,
    publication: &Publication<'_, '_, '_>,
    insert: impl FnOnce(&mut XmlDocument) -> Result<(), AugmentError>,
    work: &W,
) -> Result<(), AugmentError> {
    let Publication {
        assessment,
        inputs,
        vocabulary,
        signature,
        id_attributes,
        unsigned: _,
    } = *publication;
    document.transaction(|document| {
        insert(document)?;
        // The caller's targets and keys name elements of the requested
        // generation; they hold for the same elements in the new one.
        let carried = Carried::new::<_, AugmentError>(document, assessment.request, work)?;
        let outcome = with_verified_request(
            document,
            assessment.context,
            &carried.request(assessment.request),
            work,
            |session| {
                Ok(selected(document, &session, signature, id_attributes)
                    .and_then(|node| Ok(validate_with(&session, node, inputs, vocabulary, Met)?)))
            },
        )??;
        match outcome {
            Outcome::Assessed(true) => Ok(()),
            outcome => Err(AugmentError::Unmet(outcome.map(|_| ()))),
        }
    })
}

/// The signature `id` of a generation that satisfies the verification request.
fn selected<W: Work>(
    document: &XmlDocument,
    session: &VerifiedSession<'_, '_, '_, W>,
    id: &str,
    registrations: &[IdAttributeRegistration],
) -> Result<NodeIdentity, AugmentError> {
    if !session.evidence().accepted(document)? {
        return Err(AugmentError::NotAccepted);
    }
    session
        .view()
        .node_for_id(id, registrations)
        .ok_or_else(|| AugmentError::UnknownSignature(id.into()))
}

/// The level a signature must meet before a timestamp is requested or added.
enum Gate<'g> {
    /// B-B, with certificates beyond `KeyInfo` the signer's path may end at,
    /// then ones it may only pass through.
    Basic([&'g [&'g [u8]]; 2]),
    /// `inputs.requirements`, B-LT or B-LTA, with the caller's evidence.
    LongTerm(&'g Inputs<'g>),
    /// `inputs.requirements` over a signature that may hold the TS 101 903
    /// references in the EN 319 132-1 Annex A names.
    Extended(&'g Inputs<'g>),
}

impl Gate<'_> {
    fn requirements(&self) -> Requirements {
        match self {
            Self::Basic(_) => Requirements::Basic,
            Self::LongTerm(inputs) | Self::Extended(inputs) => inputs.requirements,
        }
    }
}

/// Run `then` over the assessment of `signature` at `gate`. The shared rules
/// refuse an assessment whose requirements are not all met.
fn gated<W: Work, R>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    gate: &Gate<'_>,
    then: impl for<'a, 'j, 'l> FnOnce(
        &Stage<'a, '_, '_, '_, W>,
        Judged<'j, 'l>,
    ) -> Result<R, AugmentError>,
) -> Result<R, AugmentError> {
    let outcome = match gate {
        Gate::Basic(certificates) => with_stage(
            session,
            signature,
            Requirements::Basic,
            Vocabulary::Baseline,
            &Supplied {
                certificates: *certificates,
                paths: &[],
            },
            None,
            |stage, report| {
                let level =
                    baseline::assess(Evidence::Basic(report)).map_err(ValidationError::Level)?;
                Ok(Outcome::Assessed(then(stage, Judged::Baseline(&level))))
            },
        )?,
        Gate::LongTerm(inputs) => {
            validate_with(session, signature, inputs, Vocabulary::Baseline, Then(then))?
        }
        Gate::Extended(inputs) => validate_with(
            session,
            signature,
            inputs,
            Vocabulary::ExtendedV2,
            Then(then),
        )?,
    };
    match outcome {
        Outcome::Assessed(result) => result,
        outcome => Err(AugmentError::Unmet(outcome.map(|_| ()))),
    }
}

/// The assessment a gate passed: a baseline level, or the requirements of a
/// signature that holds TS 101 903 references.
#[derive(Clone, Copy)]
enum Judged<'j, 'l> {
    Baseline(&'j Level<'l>),
    Extended(ExtendedLevel),
}

impl<'j, 'l> Judged<'j, 'l> {
    fn all_requirements_met(self) -> bool {
        match self {
            Self::Baseline(level) => level.all_requirements_met(),
            Self::Extended(level) => level.all_requirements_met(),
        }
    }

    /// The baseline level a baseline step runs over.
    fn baseline(self) -> &'j Level<'l> {
        match self {
            Self::Baseline(level) => level,
            Self::Extended(_) => unreachable!("a baseline step runs behind a baseline gate"),
        }
    }
}

/// Refuse a level whose requirements are not all met. A baseline timestamp's
/// input is refused by the shared rules on that ground; an extended
/// timestamp's and a seal's are computed here, so the gate is checked here.
fn met(level: Judged<'_, '_>) -> Result<(), AugmentError> {
    if level.all_requirements_met() {
        Ok(())
    } else {
        Err(AugmentError::Unmet(Outcome::Assessed(())))
    }
}

/// A level visitor that runs a step over the stage and its assessment.
struct Then<F>(F);

impl<W: Work, F, R> Visit<W> for Then<F>
where
    F: for<'a, 'j, 'l> FnOnce(&Stage<'a, '_, '_, '_, W>, Judged<'j, 'l>) -> Result<R, AugmentError>,
{
    type Output = Result<R, AugmentError>;

    fn level(self, stage: &Stage<'_, '_, '_, '_, W>, level: &Level<'_>) -> Self::Output {
        (self.0)(stage, Judged::Baseline(level))
    }

    fn extended(self, stage: &Stage<'_, '_, '_, '_, W>, level: ExtendedLevel) -> Self::Output {
        (self.0)(stage, Judged::Extended(level))
    }
}

/// The `CanonicalizationMethod` of the signature's `SignedInfo`.
fn signed_method<W: Work>(
    stage: &Stage<'_, '_, '_, '_, W>,
    id: &str,
) -> Result<NodeIdentity, AugmentError> {
    let view = stage.session.view();
    let work = stage.session.execution();
    let signature = stage.prepared.bound().containers().signature();
    let missing = || AugmentError::UnknownSignature(id.into());
    let signed_info =
        placement::child(view, signature, DS, "SignedInfo", work)?.ok_or_else(missing)?;
    placement::child(view, signed_info, DS, "CanonicalizationMethod", work)?.ok_or_else(missing)
}

/// Digest state fed by one pass over the timestamp input.
struct Imprint<'a, P: Digest<'a>> {
    provider: &'a P,
    state: P::State,
}

impl<'a, P: Digest<'a>> Sink for Imprint<'a, P> {
    type Error = P::Error;

    fn write<Q: Work>(&mut self, bytes: &[u8], execution: &Q) -> Result<(), P::Error> {
        self.provider.update(&mut self.state, bytes, execution)
    }
}

/// The message imprint of `input` (RFC 3161 §2.4.1).
fn imprint<S, W: Work>(
    cms: &CmsProvider<'_>,
    identity: DigestAlgorithm,
    input: &mut S,
    work: &W,
) -> Result<DigestOutput, AugmentError>
where
    S: structured_cms::stream::Source<Error = InputError<Error, NodeIdentity>>,
{
    let state = match cms.start(&identity, work).map_err(AugmentError::Imprint)? {
        Resolution::Supported(state) => state,
        Resolution::Unsupported | Resolution::Malformed => {
            return Err(AugmentError::UnsupportedDigest);
        }
    };
    let mut sink = Imprint {
        provider: cms,
        state,
    };
    stream::run(input, &mut sink, work, "messageImprint", 0).map_err(|error| match error {
        StreamError::Source(error) => AugmentError::Input(Box::new(error)),
        StreamError::Callback(error) => AugmentError::Imprint(error),
        StreamError::Processing(error) => AugmentError::Message(error),
    })?;
    cms.finish(sink.state, work).map_err(AugmentError::Imprint)
}

/// The DER `TimeStampReq` over `hashed`.
fn encode(
    parser: &Parser,
    request: &TimestampRequest<'_>,
    hashed: &[u8],
) -> Result<OwnedVec<u8>, AugmentError> {
    with_algorithm(parser, request.digest, |reader, algorithm| {
        NewRequest {
            algorithm,
            hashed_message: hashed,
            policy: request.policy,
            nonce: request.nonce,
            cert_req: true,
            extensions: &[],
        }
        .encode_der(reader)
        .map_err(|error| AugmentError::Encoding(Box::new(error)))
    })
}

/// Run `then` with the `AlgorithmIdentifier` of `digest`, read in the reader
/// it is passed with.
fn with_algorithm<R>(
    parser: &Parser,
    digest: digest::Algorithm,
    then: impl for<'r> FnOnce(
        &Reader<'r>,
        structured_pkix::AlgorithmIdentifier<'r>,
    ) -> Result<R, AugmentError>,
) -> Result<R, AugmentError> {
    let oid = digest.identifier().as_bytes();
    // X.690 §8.1.3.4: every standard digest identifier is a few octets, so
    // both lengths of `SEQUENCE { OID }` take the short form.
    let length = u8::try_from(oid.len())
        .ok()
        .filter(|length| *length < 126)
        .expect("standard digest identifiers are short");
    let mut der = parser.memory().vector();
    der.try_reserve_exact(oid.len() + 4)?;
    der.try_extend_from_slice(&[0x30, length + 2, 0x06, length])?;
    der.try_extend_from_slice(oid)?;
    let mut reader = parser.read(&der, 0).map_err(AugmentError::Asn1)?;
    let element = reader
        .expect(Tag::constructed(universal::SEQUENCE))
        .map_err(AugmentError::Asn1)?;
    // RFC 5754 §2 and RFC 9688 §2: absent parameters identify each digest.
    let algorithm = structured_pkix::algorithm::read(&reader, &element, "hashAlgorithm")
        .map_err(AugmentError::Pkix)?;
    then(&reader, algorithm)
}

/// The `kind` timestamp property of a checked response, as markup.
fn timestamped<W: Work>(
    stage: &Stage<'_, '_, '_, '_, W>,
    level: &Level<'_>,
    kind: TimestampKind,
    pending: &PendingTimestamp,
    response: &[u8],
    completion: &Completion<'_, '_>,
    unsigned: Unsigned,
) -> Result<String, AugmentError> {
    let method = signed_method(stage, &pending.signature)?;
    with_response_check(stage, pending, response, completion, |check, status| {
        let augmentation = Augmentation::new(stage.document, stage.prepared);
        let checked = augmentation
            .check_response(level, kind, method, check, unrecognized())
            .map_err(|error| AugmentError::Check(Box::new(error)))?;
        let Some(timestamp) = checked.timestamp() else {
            return Err(unproven(checked.facts(), status));
        };
        let mut staging = Staging::over(stage, unsigned);
        augmentation
            .write_timestamp(&timestamp, &mut staging, stage.session.execution())
            .map_err(construction)?;
        Ok(staging.draft.finish()?.0)
    })
}

/// Why a checked response that carries no evidence for the request failed.
fn unproven(
    facts: &structured_cms::timestamp::response::CheckedResponse<'_>,
    status: Status,
) -> AugmentError {
    let Some(facts) = facts.timestamp() else {
        return AugmentError::Refused(status);
    };
    AugmentError::Unproven(TokenFacts {
        imprint: facts.imprint,
        requested_imprint: facts.requested_imprint,
        requested_fields: facts.requested_fields,
        timeliness: facts.timeliness,
    })
}

/// Run `then` with `response` read as a granted RFC 3161 response and the
/// context it is checked in: the requested `pending.request`, its authority
/// among the token's and the caller's certificates and the caller's time
/// facts.
fn with_response_check<W: Work, R>(
    stage: &Stage<'_, '_, '_, '_, W>,
    pending: &PendingTimestamp,
    response: &[u8],
    completion: &Completion<'_, '_>,
    then: impl for<'r> FnOnce(
        &ResponseCheck<'r, '_, CmsProvider<'_>>,
        Status,
    ) -> Result<R, AugmentError>,
) -> Result<R, AugmentError> {
    let checking = Checking {
        session: stage.session,
        parser: stage.parser,
        operation: stage.operation,
        signer_time: stage.signer_time,
    };
    checked_response(&checking, pending, response, completion, then)
}

/// What a TSA response is checked in: the verified session, its parser and
/// operation reader, and the time the signature is validated at.
pub(crate) struct Checking<'c, 'v, 's, 'i, W: Work> {
    pub(crate) session: &'c VerifiedSession<'v, 's, 'i, W>,
    pub(crate) parser: &'c Parser,
    pub(crate) operation: &'c Reader<'c>,
    pub(crate) signer_time: structured_pkix::temporal::Instant,
}

/// [`with_response_check`] in `checking`.
fn checked_response<W: Work, R>(
    checking: &Checking<'_, '_, '_, '_, W>,
    pending: &PendingTimestamp,
    response: &[u8],
    completion: &Completion<'_, '_>,
    then: impl for<'r> FnOnce(
        &ResponseCheck<'r, '_, CmsProvider<'_>>,
        Status,
    ) -> Result<R, AugmentError>,
) -> Result<R, AugmentError> {
    let parser = checking.parser;
    let mut source = parser.read(response, 0).map_err(AugmentError::Asn1)?;
    let response = Response::read(&mut source).map_err(AugmentError::Message)?;
    let status = response.status().status();
    let Some(token) = response.token().filter(|_| status.granted()) else {
        return Err(AugmentError::Refused(status));
    };
    let carrier = response
        .token_reader_in(checking.operation)
        .map_err(AugmentError::Message)?
        .ok_or(AugmentError::Refused(status))?;
    let mut asked = parser
        .read(pending.request(), 0)
        .map_err(AugmentError::Asn1)?;
    let element = asked
        .expect(Tag::constructed(universal::SEQUENCE))
        .map_err(AugmentError::Asn1)?;
    let request = Request::read(&asked, &element).map_err(AugmentError::Message)?;
    let supplied = read_certificates(parser, completion.inputs.certificates)?;
    let anchors = read_certificates(parser, completion.inputs.anchors)?;
    let (certificate, certificate_parent) =
        authority(token, &carrier, [&supplied, &anchors], checking.operation)?
            .ok_or(AugmentError::MissingAuthority)?;
    let stated = accuracy::read(parser, completion.inputs.accuracies)?;
    let policy_accuracy = accuracy::select_outside(&stated, token, &carrier, checking.operation)?;
    let context = CheckContext {
        certificate,
        certificate_parent,
        key: EffectiveKey::standing(certificate.tbs().public_key()),
        requested: Some(Requested {
            request: &request,
            parent: &asked,
        }),
        utc: completion.inputs.utc,
        // A token generated after the time the signature is validated at
        // cannot timestamp it at that time.
        reference: Some(checking.signer_time),
        window: completion.window,
        // RFC 3161 §2.4.2: the caller's policy accuracy answers only an
        // absent field, as in the level validation of the new generation.
        policy_accuracy,
    };
    let cms = checking.session.cms_provider();
    then(
        &ResponseCheck {
            response: &response,
            provider: &cms,
            query: checking.operation,
            context: &context,
        },
        status,
    )
}

/// The certificate `token` names as its signer, carried or supplied.
pub(crate) fn authority<'p, 't>(
    token: &'p Token<'t>,
    carrier: &'p Reader<'t>,
    [supplied, anchors]: [&'p [Certificate<'t>]; 2],
    supplied_parent: &'p Reader<'t>,
) -> Result<Option<(&'p Certificate<'t>, &'p Reader<'t>)>, AugmentError> {
    let named = token.signer().sid();
    // RFC 5652 §5.1: a token may omit its signer's certificate.
    for (certificates, parent) in [
        (token.message().certificates(), carrier),
        (supplied, supplied_parent),
        (anchors, supplied_parent),
    ] {
        for certificate in certificates {
            if matches!(
                matches_certificate_in(named, certificate, parent).map_err(AugmentError::Signer)?,
                CertificateAgreement::Matches
            ) {
                return Ok(Some((certificate, parent)));
            }
        }
    }
    Ok(None)
}

/// A refusal of the shared construction step, with its original cause.
fn construction(error: produce::Error<StagingError>) -> AugmentError {
    match error {
        produce::Error::Writer(StagingError::Draft(error)) => AugmentError::Draft(error),
        produce::Error::Writer(StagingError::Method(error)) => AugmentError::Method(error),
        produce::Error::Writer(StagingError::Name(error)) => AugmentError::Pkix(error),
        produce::Error::Writer(StagingError::Negative) => {
            AugmentError::Construction(produce::Error::Value("reference.integer"))
        }
        produce::Error::Writer(StagingError::Unidentified) => {
            AugmentError::Construction(produce::Error::Value("historicalTimestamp.reference"))
        }
        produce::Error::Writer(StagingError::Placement(cause)) => AugmentError::Historical(cause),
        produce::Error::Resource(error) => AugmentError::Resource(error),
        produce::Error::Value(value) => AugmentError::Construction(produce::Error::Value(value)),
        produce::Error::Foreign => AugmentError::Construction(produce::Error::Foreign),
        produce::Error::Prerequisites => AugmentError::Construction(produce::Error::Prerequisites),
    }
}

/// Why the staged property could not be written.
#[derive(Debug)]
enum StagingError {
    Draft(DraftError),
    Method(DsigError),
    /// A distinguished name could not be rendered.
    Name(structured_pkix::Error),
    /// A negative integer has no `xsd:integer` form these properties allow
    /// (RFC 5280 §4.1.2.2 and §5.2.3 make serials and CRL numbers positive).
    Negative,
    /// An element a property names carries no `Id` or `Algorithm` to name it by.
    Unidentified,
    /// The document could not be read where a property names an element.
    Placement(String),
}

impl From<ValueError> for StagingError {
    fn from(error: ValueError) -> Self {
        match error {
            ValueError::Draft(error) => Self::Draft(error),
            ValueError::Name(error) => Self::Name(error),
            ValueError::Negative => Self::Negative,
        }
    }
}

impl<W: Work> ReferenceWriter for Staging<'_, '_, '_, '_, W> {
    fn distinguished_name<Q: Work>(
        &mut self,
        name: &structured_pkix::Name<'_>,
        work: &Q,
    ) -> Result<(), StagingError> {
        Ok(self.draft.name_text(name, work)?)
    }

    fn integer<Q: Work>(
        &mut self,
        value: structured_asn1::Integer<'_>,
        work: &Q,
    ) -> Result<(), StagingError> {
        Ok(self.draft.integer_text(value, work)?)
    }

    fn datetime<Q: Work>(
        &mut self,
        value: structured_pkix::Time,
        work: &Q,
    ) -> Result<(), StagingError> {
        Ok(self.draft.time_text(value, work)?)
    }
}

/// The unpublished property of one augmentation, opened at the original
/// generation the token's input was computed over.
struct Staging<'s, 'v, 'sc, 'i, W: Work> {
    session: &'s VerifiedSession<'v, 'sc, 'i, W>,
    base: Snapshot,
    signature: NodeIdentity,
    unsigned: Option<NodeIdentity>,
    draft: Draft,
}

impl<'s, 'v, 'sc, 'i, W: Work> Staging<'s, 'v, 'sc, 'i, W> {
    /// An empty draft of one property over the stage's generation, appended
    /// at `unsigned`.
    fn over(stage: &Stage<'s, 'v, 'sc, 'i, W>, unsigned: Unsigned) -> Self {
        Self {
            session: stage.session,
            base: stage.document.snapshot(),
            signature: stage.prepared.bound().containers().signature(),
            unsigned: unsigned.signature_properties(),
            draft: Draft::new(),
        }
    }
}

impl<W: Work> Writer for Staging<'_, '_, '_, '_, W> {
    type Error = StagingError;

    fn write<Q: Work>(&mut self, event: Event<'_>, work: &Q) -> Result<(), StagingError> {
        self.draft.write(event, work).map_err(StagingError::Draft)
    }
}

impl<W: Work> Transaction for Staging<'_, '_, '_, '_, W> {
    type Id = NodeIdentity;
    type Document = DocumentIdentity;
    type Generation = u64;

    fn base(&self) -> Snapshot {
        self.base
    }

    fn signature(&self) -> NodeIdentity {
        self.signature
    }

    fn unsigned_parent(&self) -> Option<NodeIdentity> {
        self.unsigned
    }

    fn method<Q: Work>(&mut self, method: NodeIdentity, work: &Q) -> Result<(), StagingError> {
        let draft = &mut self.draft;
        // The method element canonicalized by itself is a complete element
        // that declares every namespace it uses, PrefixList included.
        self.session
            .canonicalize_element(method, method, work, &mut |bytes: &[u8]| {
                draft.copied(bytes, work)
            })
            .map_err(|error| match error {
                ReplayError::Processing(error) => StagingError::Method(error),
                ReplayError::Receiver(error) => StagingError::Draft(error),
            })
    }
}
