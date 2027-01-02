//! What every `AdES` format is validated against, and what it answers.
//!
//! The terms are those of ETSI EN 319 102-1 V1.4.1, from `structured-ltv`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use structured_asn1::memory::{Memory, MemoryError, OwnedText, OwnedVec, Work};
use structured_pkix::temporal::{Instant, LeapTable, Transition};

use crate::{Error, FormatId};

/// Whether a certificate was revoked at the time it was used for.
pub use structured_ltv::pki::status::Status;
/// What a trust scheme says of an anchor, and what a signature has to carry.
pub use structured_ltv::validation::{
    Anchor as AnchorRecognition, Element, Elements, Recognition as TrustRecognition,
};
/// What the validation process concluded and on which facts.
pub use structured_ltv::validation::{
    Axes, Custom as CustomFinding, Indication, Integrity, SubIndication, long_term::Decision,
    long_term::Stage,
};
/// Time as the reports and the trust snapshot state it.
pub use structured_pkix::temporal;

/// A certificate the caller trusts, and what its trust scheme says of it.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    /// DER.
    pub certificate: Vec<u8>,
    /// Whether the scheme recognizes it now, which decides, and over the
    /// signature's interval, which is reported.
    pub recognition: AnchorRecognition,
    /// Whether it is recognized for past certificate validation (§5.6.2.1).
    pub recognized_in_past: bool,
    /// The instant after which a path to it proves nothing, if there is one.
    pub sunset: Option<Instant>,
}

impl TrustAnchor {
    /// The DER `certificate`, trusted at every time.
    #[must_use]
    pub fn always(certificate: Vec<u8>) -> Self {
        Self {
            certificate,
            recognition: AnchorRecognition {
                current: TrustRecognition::Recognized,
                over_interval: TrustRecognition::Recognized,
            },
            recognized_in_past: true,
            sunset: None,
        }
    }
}

/// The accuracy the policy of a timestamp authority states, for its tokens
/// that omit it (RFC 3161 §2.4.2).
#[derive(Debug, Clone)]
pub struct TimestampAuthority {
    /// The authority's certificate, DER.
    pub certificate: Vec<u8>,
    /// The policy's object identifier in dotted form, such as `1.2.3.4`.
    pub policy: String,
    /// Whole seconds.
    pub seconds: u64,
    /// Milliseconds, at most 999.
    pub millis: u64,
    /// Microseconds, at most 999.
    pub micros: u64,
}

/// An OCSP responder the caller trusts for one issuer's certificates.
#[derive(Debug, Clone)]
pub struct Responder {
    /// The responder's certificate, DER.
    pub certificate: Vec<u8>,
    /// The certificate of the issuer it answers for, DER.
    pub issuer: Vec<u8>,
}

/// The leap seconds the caller knows, and the period it knows them for. An
/// interval that leaves the period cannot be compared, so a timestamp there
/// proves nothing.
#[derive(Debug, Clone)]
pub struct Utc {
    from: i64,
    until: i64,
    leap_seconds: Vec<Transition>,
}

impl Utc {
    /// UTC from `from` until `until`, both in seconds since 1970, with every
    /// leap second in between.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty period, or leap seconds out of order or
    /// not at the end of a month.
    pub fn new(from: i64, until: i64, leap_seconds: Vec<Transition>) -> Result<Self, Error> {
        let utc = Self {
            from,
            until,
            leap_seconds,
        };
        utc.table().map(|_| ())?;
        Ok(utc)
    }

    /// The table the shared temporal rules read.
    ///
    /// # Errors
    /// None once constructed.
    pub fn table(&self) -> Result<LeapTable<'_>, Error> {
        LeapTable::new(self.from, self.until, &self.leap_seconds).map_err(|_| {
            Error::Invalid("the UTC facts are no period with leap seconds at month ends in order")
        })
    }
}

/// Everything a validation takes as true from the caller: one snapshot, the
/// same for every signature and every operation that uses it.
#[derive(Debug, Clone)]
pub struct Trust {
    /// The trust anchors.
    pub anchors: Vec<TrustAnchor>,
    /// The leap seconds known.
    pub utc: Utc,
    /// Timestamp authorities whose tokens omit their accuracy.
    pub timestamp_authorities: Vec<TimestampAuthority>,
    /// OCSP responders trusted by configuration.
    pub responders: Vec<Responder>,
}

impl Trust {
    /// Trust in `anchors` alone.
    #[must_use]
    pub fn new(anchors: Vec<TrustAnchor>, utc: Utc) -> Self {
        Self {
            anchors,
            utc,
            timestamp_authorities: Vec::new(),
            responders: Vec::new(),
        }
    }
}

/// What a validation established about one document, one entry for every
/// signature. It is paid for on the operation's account, which it keeps
/// alive, and borrows nothing from the document.
#[derive(Debug)]
pub struct Report {
    format: FormatId,
    signatures: OwnedVec<SignatureReport>,
}

impl Report {
    /// The report of `format` about `signatures`, in document order.
    #[must_use]
    pub fn new(format: FormatId, signatures: OwnedVec<SignatureReport>) -> Self {
        Self { format, signatures }
    }

    /// The format of the document.
    #[must_use]
    pub fn format(&self) -> FormatId {
        self.format
    }

    /// Every signature in document order, countersignatures included. Empty
    /// for a document that is not signed.
    #[must_use]
    pub fn signatures(&self) -> &[SignatureReport] {
        &self.signatures
    }
}

/// A signed object.
#[derive(Debug, PartialEq, Eq)]
pub enum Object {
    /// The document, or its whole root element.
    Document,
    /// The part of the document the signature was checked against.
    Part {
        /// The identifier the signature refers to it by, without the escapes
        /// of a URI, else its `Id`. `None` when it has neither.
        id: Option<OwnedText>,
        /// Which element of the document it is, counted from 1 in document
        /// order: the one the `XPath` expression `(//*)[position]` selects.
        position: usize,
    },
    /// An object outside the document, by the name the signature uses.
    Detached(OwnedText),
    /// An object nothing was resolved for, by the reference as the signature
    /// writes it, if it has one. Which object that is, or whether there is
    /// one, is not known.
    Unresolved(Option<OwnedText>),
}

/// How much of an object a signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// All of its elements, attributes and text. Comments are not covered.
    Whole,
    /// The same but for the signature itself.
    WithoutSignature,
    /// Octets that are not shown to be all of the object: those of an object
    /// outside the document, or what a transformation the signature names
    /// leaves.
    Transformed,
}

/// What became of a signed object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectState {
    /// It is what was signed.
    Intact,
    /// It is not what was signed.
    Changed,
    /// It was not supplied, so nothing is known about it.
    Missing,
    /// It was not looked at.
    Unchecked,
    /// The policy refuses how the signature refers to it, or the reference
    /// does not work out.
    Refused,
}

/// One object a signature refers to.
#[derive(Debug)]
pub struct Covered {
    /// The object.
    pub object: Object,
    /// How much of it is covered. `None` unless it was compared with what was
    /// signed: then `state` is neither intact nor changed.
    pub coverage: Option<Coverage>,
    /// What became of it.
    pub state: ObjectState,
}

/// A baseline level (ETSI EN 319 132-1 §6, EN 319 122-1 §6, EN 319 142-1 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// B-B: a signature with its signed properties.
    B,
    /// B-T: with a trusted time of existence.
    T,
    /// B-LT: with the material for long-term validation.
    Lt,
    /// B-LTA: with archive timestamps over that material.
    Lta,
}

/// The baseline level of a signature that verifies. It does not say that the
/// signature is valid: a revoked signer changes no level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Baseline {
    /// The highest level all of whose requirements are met.
    Achieved(Level),
    /// Not even B-B is met, as for a signature that does not verify.
    NotAchieved,
    /// The signature uses a syntax the baseline levels do not describe.
    NotApplicable,
    /// A level needs the signer's trusted path, and none was accepted.
    Undetermined,
}

/// What a timestamp covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stamped {
    /// Signed data, before the signature was made.
    Content,
    /// The signature value.
    Signature,
    /// References to validation data, with or without the signature value.
    References,
    /// The signature with its validation data.
    Archive,
}

/// What a timestamp token's own check established, before any trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampState {
    /// It matches what it covers and its signature verifies.
    Intact,
    /// It does not match, its signature does not verify, or it does not read.
    Broken,
    /// No certificate at hand is the one it names as its signer.
    MissingSigner,
    /// The format or the policy does not read this kind of timestamp, so
    /// nothing is known about it.
    Unsupported,
}

/// One timestamp of a signature.
#[derive(Debug, Clone, Copy)]
pub struct Timestamp {
    /// What it covers.
    pub stamped: Stamped,
    /// What its own check established.
    pub state: TimestampState,
    /// The earliest and latest time it was made at, for an intact token.
    pub made: Option<(Instant, Instant)>,
    /// Its own validation at the current time. `None` for one that proves
    /// nothing then.
    pub current: Option<Decision>,
    /// Its validation with the later timestamps taken into account, where the
    /// process got that far.
    pub past: Option<Decision>,
}

/// One path from the signer to a trust anchor.
#[derive(Debug)]
pub struct Chain {
    /// The anchor's position in the trust snapshot.
    pub anchor: usize,
    /// Whether it was accepted.
    pub accepted: bool,
    /// Its certificates, DER, the signer first and the anchor last.
    pub certificates: OwnedVec<OwnedVec<u8>>,
    /// The revocation status of each authority below the anchor.
    pub authorities: OwnedVec<Status>,
}

/// Something the caller could supply.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missing<'r> {
    /// A signed object, by the name the signature uses. An object that was
    /// supplied and differs is [`ObjectState::Changed`], not missing.
    Object(&'r str),
    /// The signer's certificate.
    SigningCertificate,
    /// The revocation status of the signer's certificate.
    SignerStatus,
    /// The revocation status of an authority of [`SignatureReport::chains`].
    AuthorityStatus {
        /// The chain's position.
        chain: usize,
    },
    /// The signer's certificate of one of [`SignatureReport::timestamps`].
    TimestampCertificate {
        /// The timestamp's position.
        timestamp: usize,
    },
}

/// What a finding rests on, in words, for a person who looks into it. The
/// typed facts of the report carry everything a program decides on.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Diagnostic {
    /// The signature was refused before its value was checked.
    Refused(OwnedText),
    /// A property, a timestamp token or a value either embeds does not read:
    /// one of these for each, with its cause, and with the position of its
    /// token among all encapsulated ones where it is one or is in one. The
    /// decision rests on the rest.
    PropertiesUnread(OwnedText),
    /// A timestamp was rejected because it does not read.
    TimestampRejected {
        /// Its position in [`SignatureReport::timestamps`].
        timestamp: usize,
        /// Why.
        reason: OwnedText,
    },
    /// The baseline level stopped at this finding.
    Baseline(OwnedText),
    /// The search for paths stopped at a limit of the policy, so another path
    /// may exist.
    PathSearchTruncated,
}

impl Diagnostic {
    /// `reason` as text on the account of `work`.
    ///
    /// # Errors
    /// The account's refusal.
    pub fn text(reason: impl fmt::Display, work: &impl Work) -> Result<OwnedText, MemoryError> {
        struct Paid {
            text: OwnedVec<u8>,
            refused: Option<MemoryError>,
        }
        impl fmt::Write for Paid {
            fn write_str(&mut self, part: &str) -> fmt::Result {
                self.text
                    .try_extend_from_slice(part.as_bytes())
                    .map_err(|refusal| {
                        self.refused = Some(refusal);
                        fmt::Error
                    })
            }
        }
        let memory: &Memory = work.memory();
        let mut paid = Paid {
            text: memory.vector(),
            refused: None,
        };
        if write!(paid, "{reason}").is_err() {
            return Err(paid.refused.unwrap_or(MemoryError::CapacityOverflow));
        }
        match OwnedText::from_utf8(paid.text) {
            Ok(text) => Ok(text),
            // Only whole `str` parts were written.
            Err(_) => Err(MemoryError::CapacityOverflow),
        }
    }
}

/// Whether the signature is a qualified one (ETSI TS 119 615).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Qualification {
    /// Not looked at. This is no negative answer.
    NotEvaluated,
}

/// The facts a format establishes about one signature.
#[derive(Debug)]
pub struct SignatureParts {
    /// The signature's identifier in the document.
    pub id: Option<OwnedText>,
    /// For a countersignature, whether it signs the signature around it.
    pub countersigns: Option<bool>,
    /// The objects it refers to.
    pub covered: OwnedVec<Covered>,
    /// The conclusion of the validation process.
    pub decision: Decision,
    /// The stage of the process that decided.
    pub stage: Option<Stage>,
    /// The independent facts at the current time.
    pub axes: Option<Axes>,
    /// The structural level.
    pub baseline: Baseline,
    /// Its timestamps.
    pub timestamps: OwnedVec<Timestamp>,
    /// The signing certificate, DER.
    pub signer: Option<OwnedVec<u8>>,
    /// The revocation status of the signing certificate.
    pub signer_status: Option<Status>,
    /// The paths from the signer.
    pub chains: OwnedVec<Chain>,
    /// The earliest time it is proven to have existed at.
    pub proven_at: Option<Instant>,
    /// The signing time it claims.
    pub claimed_at: Option<Instant>,
    /// Explanations.
    pub diagnostics: OwnedVec<Diagnostic>,
}

/// The answer about one signature. Each fact stands on its own: a valid
/// signature can cover less than the application needs, and a high level does
/// not make a signature valid.
#[derive(Debug)]
pub struct SignatureReport(SignatureParts);

impl From<SignatureParts> for SignatureReport {
    fn from(parts: SignatureParts) -> Self {
        Self(parts)
    }
}

impl SignatureReport {
    /// Its identifier in the document, if it has one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.0.id.as_deref()
    }

    /// For a countersignature, whether it signs the signature around it.
    #[must_use]
    pub fn countersigns(&self) -> Option<bool> {
        self.0.countersigns
    }

    /// Every object it refers to and what became of it. An application checks
    /// here that what it relies on is signed.
    ///
    /// Those of a signed XML `Manifest` are checked, and count for the
    /// decision, where the policy has Manifests processed. Otherwise they are
    /// [`ObjectState::Unchecked`] and the decision says nothing about them.
    ///
    /// Empty when the signature value does not verify: what such a signature
    /// names, no signer is shown to have named.
    #[must_use]
    pub fn covered(&self) -> &[Covered] {
        &self.0.covered
    }

    /// The conclusion of the validation (EN 319 102-1 §5.6.3).
    #[must_use]
    pub fn decision(&self) -> Decision {
        self.0.decision
    }

    /// The main status of that conclusion.
    #[must_use]
    pub fn indication(&self) -> Indication {
        self.0.decision.indication()
    }

    /// The stage of the process that decided; `None` when it did not begin.
    #[must_use]
    pub fn stage(&self) -> Option<Stage> {
        self.0.stage
    }

    /// Whether the signed objects and the signature value match, whoever
    /// signed. `None` when that was not computed.
    #[must_use]
    pub fn integrity(&self) -> Option<Integrity> {
        self.0.axes.map(|axes| axes.integrity)
    }

    /// The independent facts the current-time process established.
    #[must_use]
    pub fn axes(&self) -> Option<&Axes> {
        self.0.axes.as_ref()
    }

    /// The structural baseline level.
    #[must_use]
    pub fn baseline(&self) -> Baseline {
        self.0.baseline
    }

    /// Its timestamps in the order the format reads them, those that do not
    /// read or are not supported last.
    #[must_use]
    pub fn timestamps(&self) -> &[Timestamp] {
        &self.0.timestamps
    }

    /// Whether an archive timestamp protects it: `None` without one, and
    /// otherwise whether every one of them is intact.
    #[must_use]
    pub fn archive_intact(&self) -> Option<bool> {
        self.0
            .timestamps
            .iter()
            .filter(|timestamp| timestamp.stamped == Stamped::Archive)
            .fold(None, |all, timestamp| {
                Some(all.unwrap_or(true) && timestamp.state == TimestampState::Intact)
            })
    }

    /// The signing certificate, DER, once identified.
    #[must_use]
    pub fn signer(&self) -> Option<&[u8]> {
        self.0.signer.as_deref()
    }

    /// The revocation status of the signing certificate.
    #[must_use]
    pub fn signer_status(&self) -> Option<Status> {
        self.0.signer_status
    }

    /// Every path from the signer that was tried.
    #[must_use]
    pub fn chains(&self) -> &[Chain] {
        &self.0.chains
    }

    /// The earliest time it is proven to have existed at: the time of the
    /// validation when nothing proves an earlier one.
    #[must_use]
    pub fn proven_at(&self) -> Option<Instant> {
        self.0.proven_at
    }

    /// The signing time it claims. It proves nothing.
    #[must_use]
    pub fn claimed_at(&self) -> Option<Instant> {
        self.0.claimed_at
    }

    /// Whether it is a qualified signature.
    #[must_use]
    pub fn qualification(&self) -> Qualification {
        Qualification::NotEvaluated
    }

    /// What was missing. Supplying it can change the answer.
    pub fn missing(&self) -> impl Iterator<Item = Missing<'_>> {
        let objects =
            self.0
                .covered
                .iter()
                .filter_map(|covered| match (&covered.object, covered.state) {
                    (Object::Detached(name), ObjectState::Missing) => Some(Missing::Object(name)),
                    _ => None,
                });
        let signer = match self.0.signer {
            // A signature can also be refused before its signer is looked for.
            None => (self.0.decision
                == Decision::Finding(SubIndication::NoSigningCertificateFound))
            .then_some(Missing::SigningCertificate),
            Some(_) => {
                (self.0.signer_status == Some(Status::NoEvidence)).then_some(Missing::SignerStatus)
            }
        };
        let authorities = self
            .0
            .chains
            .iter()
            .enumerate()
            .filter_map(|(chain, facts)| {
                facts
                    .authorities
                    .contains(&Status::NoEvidence)
                    .then_some(Missing::AuthorityStatus { chain })
            });
        let stamps = self.0.timestamps.iter().enumerate();
        let stamps = stamps.filter_map(|(timestamp, facts)| {
            (facts.state == TimestampState::MissingSigner)
                .then_some(Missing::TimestampCertificate { timestamp })
        });
        objects.chain(signer).chain(authorities).chain(stamps)
    }

    /// Explanations of the findings, for a person.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.0.diagnostics
    }
}
