//! What every `AdES` format is validated against, and what it answers.
//!
//! The terms are those of ETSI EN 319 102-1 V1.4.1, from `structured-ltv`.

use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use structured_pkix::temporal::{Instant, LeapTable, Transition};

use crate::Error;

mod report;

pub use report::{
    Baseline, Chain, Coverage, Covered, Diagnostic, Level, Missing, Object, ObjectState,
    Qualification, Report, SignatureParts, SignatureReport, Stamped, Timestamp, TimestampState,
};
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

/// The constraints of a validation beyond those of the format's own policy,
/// which admits algorithms, keys and paths.
///
/// The default adds none: ETSI EN 319 102-1 states what then applies.
#[derive(Debug, Clone, Copy)]
pub struct Constraints {
    /// The greatest age of a revocation status at the time it is used for.
    /// `None` takes the period its own issuer states, and a status without
    /// one is not fresh (§5.2.5.4). Zero admits no earlier status.
    pub max_revocation_age_seconds: Option<u64>,
    /// How long after the claimed signing time a signature timestamp may have
    /// been made (§5.5.4 step 5). `None` sets no limit.
    pub max_timestamp_delay: Option<Duration>,
    /// What a signature has to carry beyond what its format and level require.
    pub required_elements: Elements,
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            max_revocation_age_seconds: None,
            max_timestamp_delay: None,
            required_elements: Elements::NONE,
        }
    }
}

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

/// What documents are validated against.
#[derive(Debug, Clone)]
pub struct Context {
    /// What the caller trusts.
    pub trust: Trust,
    /// The constraints beyond the format's policy.
    pub constraints: Constraints,
}
