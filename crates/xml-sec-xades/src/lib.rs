//! `XAdES` baseline validation of signatures verified by xml-sec.
//!
//! [`Document`] implements the `structured-xades` XML access traits over a
//! [`VerifiedSession`]: the document generation, authenticated reference
//! catalogue, scalar kernels, hash-use and selected-key receipts that the
//! `XMLDSig` verification produced. No second XML representation is built and
//! no signature is verified again. [`validate_basic`] runs the B-B checks of
//! ETSI EN 319 132-1 for one selected signature, and [`validate`] any level up
//! to B-LTA over the document's own timestamps and validation material.
//! [`check_tokens`] reports each timestamp token's own checks, every token
//! answered, where [`validate`] stops at the first that fails.
//! [`decide`] concludes one signature by the validation processes of ETSI
//! EN 319 102-1 under one [`ValidationPolicy`], the one the session was
//! verified under, and the caller's explicit [`Conditions`]: every chain of
//! the signer and of each timestamp authority, their statuses and what each
//! timestamp proves to have existed. [`refusal_finding`] names the finding for
//! a signature the `XMLDSig` processing refused before there was a value to
//! decide on.
//! Under a policy that admits ETSI TS 101 903 V1.2.2, [`validate_ts101903`]
//! validates the BES form of a signature in that syntax, to which the
//! EN 319 132-1 levels do not apply. [`Document`] also implements the
//! trusted-list `ProfileXml`, so `structured_xades::trusted_list::profile::check`
//! reads the ETSI TS 119 612 Annex B.1 facts of a list's signature from the
//! same session: the document root, the enveloped coverage of the list's
//! reference and each `KeyInfo` value against the checked operator certificate.
//!
//! Signer paths are the paths xml-sec already validated: the adapter selects
//! the exact certificates recorded in each signature's X.509 trust evidence and
//! re-checks them through the shared path processor with the operation's
//! provider and certificate policy. Timestamp and revocation-authority paths
//! end only at the caller's [`Inputs::anchors`].
//!
//! A level states what the document structurally carries. Its reports keep
//! every status, including a revoked or stale one, so usability, chronology and
//! trust stay the caller's reading of those facts. Nothing is fetched and no
//! clock is read: statuses are evaluated at the operation's verification time.
//!
//! With the `produce` feature, `create` signs B-B signatures over
//! enveloped, enveloping, internally detached or detached data and
//! `countersign` countersigns an existing one. The signed properties follow
//! the shared `structured_xades::produce` rules through a `Draft`; the
//! signature is made by the `XMLDSig` signer with the caller's key and
//! provider. Each operation publishes one new document generation only after
//! that generation satisfies the caller's verification request and meets
//! every B-B requirement of [`validate_basic`]; otherwise the document is
//! unchanged. Verification-only builds do not take the signing dependencies.
//! The optional qualifying properties of `properties` (a signature policy and
//! its store, a production place, signer roles, commitments and format
//! details) are built by the same shared rules. A policy digest is computed
//! from the policy document under its declared plan, as ETSI TR 102 272 says
//! for an ASN.1 policy when the caller names that specification's rule, or
//! taken as the signer supplies it. Content timestamps are two
//! steps around the caller's TSA exchange: `request_content_timestamps`
//! encodes each request over the data references' output, computed by the
//! signing operation stopped before any signature value, and `create` checks
//! each response against its request before it signs. `add_policy_store`
//! stores the explicit policy an existing signature signed.
//!
//! B-T augmentation is two steps around the caller's own TSA exchange:
//! `request_timestamp` encodes the RFC 3161 request over a B-B signature's
//! `SignatureTimeStamp` input, and `complete_timestamp` checks the response
//! against that request and the unchanged generation, adds the token and
//! publishes only a generation that meets the requested level.
//! `add_validation_data` takes a B-T signature to B-LT: the level's own census
//! decides which certificates, CRLs and OCSP responses the document lacks, or
//! holds only where a timestamp may not use them, and they are appended from
//! the caller's inputs or the document as one `AnyValidationData`;
//! `refresh_validation_data` adds the caller's fresher statuses to a
//! signature that already meets B-LT.
//! `request_archive_timestamp` then takes a B-LT signature to B-LTA through the
//! same completion, and a B-LTA one to its next renewal: each new
//! `ArchiveTimeStamp` covers every earlier archive.
//! `request_archive_timestamp_with_renewal` first digests the detached objects
//! of a signed `Manifest` under a new method as a `RenewedDigestsV2`, which
//! the completion publishes together with the archive that protects it.
//! `request_evidence_record` seals a B-LT signature with an ETSI TS 119 132-3
//! evidence record, or adds a parallel one, through the same completion:
//! the staged record is verified and the document confirms it is the one
//! change before the generation is published. A sealed signature takes no
//! other unsigned property.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

/// Runs the README's example as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct Readme;

use structured_asn1::memory::{MemoryError, OwnedVec, Work};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::xmldsig::extension::{ScalarError, TreeError};
use xml_sec::xmldsig::{DsigError, VerifiedSession, X509ChainError};

mod accuracy;
#[cfg(feature = "produce")]
mod augment;
mod basic;
mod binary;
#[cfg(feature = "produce")]
mod content;
#[cfg(feature = "produce")]
mod create;
mod decision;
#[cfg(feature = "produce")]
mod draft;
mod evidence;
mod fault;
mod historical_xml;
mod level;
mod path;
#[cfg(feature = "produce")]
mod placement;
mod profile;
#[cfg(feature = "produce")]
pub mod properties;
mod refusal;
mod signature;
mod status;
mod tokens;
mod ts101903;
mod xml;

pub use accuracy::AuthorityAccuracy;
#[cfg(feature = "produce")]
pub use augment::{
    AugmentError, CompleteReferences, Completion, DataAdded, DigestRenewal, EvidenceError,
    ExtendedKind, PendingTimestamp, PolicyStoreRequest, ReferenceSyntax, SealKind,
    TimestampRequest, TokenFacts, ValidationData, VerifyError, add_complete_references,
    add_extended_values, add_historical_references, add_historical_values, add_policy_store,
    add_validation_data, complete_timestamp, refresh_validation_data, request_archive_timestamp,
    request_archive_timestamp_with_renewal, request_evidence_record, request_extended_timestamp,
    request_historical_extended_timestamp, request_historical_timestamp, request_timestamp,
};
pub use basic::{
    CounterError, EnclosingError, Outcome, PathFailure, Report, TimestampCheckError,
    ValidationError, validate_basic,
};
pub use binary::DigestIdentity;
#[cfg(feature = "produce")]
pub use content::{
    ContentError, ContentEvidence, ContentRequests, ContentScope, ContentTimestamp, StagedError,
};
#[cfg(feature = "produce")]
pub use create::{
    Assessment, Countersignature, CreateError, DataObject, Envelope, ManifestEntry, Placement,
    Prefixes, Request, Signer, SuppliedEntry, countersign, create, request_content_timestamps,
};
pub use decision::{
    AlgorithmConstraints, ChainDecision, ChainRejection, Conditions, SignatureDecision,
    TokenDecision, TokenFault, TrustedAnchor, ValidationConstraints, ValidationPolicy, decide,
};
#[cfg(feature = "produce")]
pub use draft::{Draft, DraftError};
pub use level::{
    ConfiguredResponder, Inputs, Level, NoCredential, RenewalFailure, TimestampFailure, validate,
    validate_on_decided_paths,
};
pub use path::{CounterPathError, DecidedPath};
pub use refusal::refusal_finding;
pub use status::{StatusError, StatusFailure};
pub use structured_xades::container::Syntax;
pub use structured_xades::unsigned::Requirements;
pub use tokens::{TimestampRole, TokenIntegrity, TokenResult, check_tokens};
pub use ts101903::{Ts101903Error, Ts101903Report, validate_historical, validate_ts101903};

/// Original document identity and generation, as seen by the shared core.
pub type Snapshot = structured_xades::xml::Snapshot<DocumentIdentity, u64>;

/// The structured-xades view of one verified document.
///
/// Every query checks the supplied snapshot against the session's view and
/// charges the caller's execution before data-dependent work.
pub struct Document<'s, 'view, 'scope, 'inputs, W: Work> {
    session: &'s VerifiedSession<'view, 'scope, 'inputs, W>,
    /// Elements that navigation passes over, sorted.
    withheld: OwnedVec<NodeIdentity>,
    /// The only property that navigation finds in its groups.
    single: Option<Single>,
    /// The one change of the open transaction this generation was staged
    /// in, when it adds an evidence record this crate drafted.
    #[cfg(feature = "produce")]
    sealing: Option<evidence::Sealing>,
}

/// One property looked at alone.
#[derive(Clone, Copy)]
struct Single {
    /// The elements that seem to have no other child than it.
    groups: [Option<NodeIdentity>; 2],
    /// The one of them that holds it.
    group: NodeIdentity,
    node: NodeIdentity,
}

impl<'s, 'view, 'scope, 'inputs, W: Work> Document<'s, 'view, 'scope, 'inputs, W> {
    /// Attach the adapter to a verified session; this performs no work.
    #[must_use]
    pub fn new(session: &'s VerifiedSession<'view, 'scope, 'inputs, W>) -> Self {
        Self::without(session, session.execution().memory().vector().into_owned())
    }

    /// The document as it reads without the elements `withheld`, sorted, for
    /// navigation only: what covers their octets still covers them.
    pub(crate) fn without(
        session: &'s VerifiedSession<'view, 'scope, 'inputs, W>,
        withheld: OwnedVec<NodeIdentity>,
    ) -> Self {
        Self {
            session,
            withheld,
            single: None,
            #[cfg(feature = "produce")]
            sealing: None,
        }
    }

    /// The property looked at alone, where `parent` is one of its groups.
    fn single_in(&self, parent: NodeIdentity) -> Option<Single> {
        self.single
            .filter(|single| single.groups.contains(&Some(parent)))
    }

    /// What navigation passes over, to add to.
    fn passed_over(&self) -> Result<OwnedVec<NodeIdentity>, Error> {
        let mut elements = self.session.execution().memory().vector();
        elements.try_extend_from_slice(&self.withheld)?;
        Ok(elements.into_owned())
    }

    fn is_withheld<Q: Work>(&self, node: NodeIdentity, work: &Q) -> Result<bool, MemoryError> {
        if self.withheld.is_empty() {
            return Ok(false);
        }
        work.charge_work(u64::from(usize::BITS - self.withheld.len().leading_zeros()))?;
        Ok(self.withheld.binary_search(&node).is_ok())
    }

    /// The verified session this adapter reads.
    #[must_use]
    pub fn session(&self) -> &'s VerifiedSession<'view, 'scope, 'inputs, W> {
        self.session
    }

    fn check(&self, snapshot: Snapshot) -> Result<(), Error> {
        let view = self.session.view();
        if snapshot.document != view.identity() || snapshot.generation != view.generation() {
            return Err(Error::Changed);
        }
        Ok(())
    }
}

/// Adapter failure, distinct from every completed `XAdES` fact.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The query named a different document or generation than the session.
    #[error("XAdES query uses a different document generation")]
    Changed,
    /// Original tree navigation or binary decoding failed.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// Original scalar or attribute reading failed.
    #[error(transparent)]
    Scalar(#[from] ScalarError),
    /// The verified session refused the lookup.
    #[error(transparent)]
    Verification(#[from] DsigError),
    /// A validated path certificate could not be processed again.
    #[error(transparent)]
    Certificate(#[from] X509ChainError),
    /// The current execution refused work or storage.
    #[error("XAdES adapter resource failure: {0}")]
    Resource(#[source] MemoryError),
    /// The signature is not part of the verified request.
    #[error("signature is not part of the verified request")]
    UnknownSignature,
    /// The ordinal is outside the verified `SignedInfo` references.
    #[error("reference ordinal outside the verified SignedInfo")]
    ReferenceOrdinal,
    /// The verified reference result carries no original node identity.
    #[error("verified reference has no original node identity")]
    ReferenceIdentity,
    /// The node is not a `SignedInfo` reference of the selected signature.
    #[error("node is not a verified SignedInfo reference of the signature")]
    ForeignReference,
    /// A URI read from simple content contains element children.
    #[error("reference URI source contains element content")]
    MalformedUri,
    /// A prohibited digest reached computation; the format check refuses it
    /// before any hashing, so this marks a broken invariant.
    #[error("prohibited digest algorithm cannot be computed")]
    ProhibitedDigest,
    /// The earlier chains of an XMLERS sequence are not in document order,
    /// so no document subset is their canonical input (RFC 6283 §4.2.2).
    #[error("XMLERS chains are not in document order")]
    ChainOrder,
    /// The replay receiver refused further bytes.
    #[error("reference replay receiver refused output")]
    ReceiverRefused,
    /// The request supplied no bytes for this admitted external reference.
    #[error("external reference bytes were not supplied")]
    Unavailable {
        /// Original authenticated reference.
        reference: NodeIdentity,
    },
}

impl From<MemoryError> for Error {
    fn from(error: MemoryError) -> Self {
        Self::Resource(error)
    }
}

fn source(
    source: structured_xades::reference::LexicalSource<'_>,
) -> xml_sec::xmldsig::LexicalSource<'_> {
    match source {
        structured_xades::reference::LexicalSource::Attribute(name) => {
            xml_sec::xmldsig::LexicalSource::Attribute {
                namespace: (!name.namespace.is_empty()).then_some(name.namespace),
                local_name: name.local,
            }
        }
        structured_xades::reference::LexicalSource::SimpleContent => {
            xml_sec::xmldsig::LexicalSource::SimpleContent
        }
    }
}
