//! What an authenticated trusted list says (ETSI TS 119 612 V2.4.1).
//!
//! A [`TrustedList`] is a record of its own: it borrows nothing from the
//! document, and its memory is paid for on the account of the operation that
//! read it, which it keeps alive. Only a scheme that authenticated the list,
//! such as [`eu`](crate::eu), makes one. The list is a statement of its
//! operator: neither the operator's certificate nor the services in it are
//! trust anchors by themselves.

mod read;

pub(crate) use read::{Content, Fault, read};

pub use structured_asn1::OwnedOid;
use structured_asn1::memory::{OwnedText, OwnedVec};

use crate::temporal::Instant;

/// Whether a list is still the one to use (TS 119 612 §5.3.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Its next update is still to come.
    Current,
    /// Its next update is overdue. What it states may no longer hold.
    Expired,
    /// It announces no next update: its scheme has ended, and this is its last
    /// statement.
    Closed,
}

/// One authenticated publication of a trusted list.
#[derive(Debug)]
pub struct TrustedList {
    pub(crate) location: OwnedText,
    pub(crate) sha256: [u8; 32],
    pub(crate) signer: OwnedVec<u8>,
    pub(crate) content: Content,
}

impl TrustedList {
    /// Where it was published.
    #[must_use]
    pub fn location(&self) -> &str {
        &self.location
    }

    /// The SHA-256 digest of its bytes.
    #[must_use]
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The certificate it was signed with, DER.
    #[must_use]
    pub fn signer(&self) -> &[u8] {
        &self.signer
    }

    /// Its type, a URI.
    #[must_use]
    pub fn list_type(&self) -> &str {
        &self.content.list_type
    }

    /// The territory of its scheme, such as `DE`.
    #[must_use]
    pub fn territory(&self) -> Option<&str> {
        self.content.territory.as_deref()
    }

    /// Its number, which grows with every publication.
    #[must_use]
    pub fn sequence_number(&self) -> u64 {
        self.content.sequence_number
    }

    /// When it was issued.
    #[must_use]
    pub fn issued(&self) -> Instant {
        self.content.issued
    }

    /// When the next one is due at the latest; `None` for the last one.
    #[must_use]
    pub fn next_update(&self) -> Option<Instant> {
        self.content.next_update
    }

    /// Whether it is still the one to use at `at`.
    #[must_use]
    pub fn freshness(&self, at: Instant) -> Freshness {
        match self.content.next_update {
            None => Freshness::Closed,
            Some(due) if at <= due => Freshness::Current,
            Some(_) => Freshness::Expired,
        }
    }

    /// The other lists it points to.
    #[must_use]
    pub fn pointers(&self) -> &[Pointer] {
        &self.content.pointers
    }

    /// The trust service providers, in the order of the list.
    #[must_use]
    pub fn providers(&self) -> &[Provider] {
        &self.content.providers
    }
}

/// Where another list is published and who signs it (TS 119 612 §5.3.13).
#[derive(Debug)]
#[non_exhaustive]
pub struct Pointer {
    /// Its location, a URI.
    pub location: OwnedText,
    /// The territory of its scheme.
    pub territory: Option<OwnedText>,
    /// The type of the list, a URI.
    pub list_type: Option<OwnedText>,
    /// The media type of what is at the location.
    pub media_type: Option<OwnedText>,
    /// The certificates it may be signed with, DER.
    pub certificates: OwnedVec<OwnedVec<u8>>,
}

/// A trust service provider (TS 119 612 §5.4).
#[derive(Debug)]
#[non_exhaustive]
pub struct Provider {
    /// Its name in each language.
    pub names: OwnedVec<OwnedText>,
    /// Its trade names and its registration identifiers.
    pub trade_names: OwnedVec<OwnedText>,
    /// Its services.
    pub services: OwnedVec<Service>,
}

/// A trust service with its whole history (TS 119 612 §5.5 and §5.6).
#[derive(Debug)]
pub struct Service {
    /// At least the current state, which is the first.
    pub(crate) states: OwnedVec<State>,
}

impl Service {
    /// What the list says of it now.
    #[must_use]
    pub fn current(&self) -> &State {
        &self.states[0]
    }

    /// What the list said of it before, in the order of the list, which puts
    /// the latest first.
    #[must_use]
    pub fn history(&self) -> &[State] {
        &self.states[1..]
    }
}

/// What holds for a service from one instant on.
#[derive(Debug)]
#[non_exhaustive]
pub struct State {
    /// The type of the service, a URI.
    pub service_type: OwnedText,
    /// Its name in each language.
    pub names: OwnedVec<OwnedText>,
    /// What identifies it.
    pub identities: OwnedVec<Identity>,
    /// Its status, a URI.
    pub status: OwnedText,
    /// The instant this state begins at.
    pub since: Instant,
    /// The URIs of its additional service information (§5.5.9.4).
    pub additional_information: OwnedVec<OwnedText>,
    /// Which of its certificates have which qualifiers (§5.5.9.2).
    pub qualifications: OwnedVec<Qualification>,
    /// Its revocation information also covers certificates that expired at
    /// this instant or later (§5.5.9.1).
    pub expired_certificates_since: Option<Instant>,
    /// Who is responsible for it now, if that is another provider (§5.5.9.3).
    pub taken_over_by: Option<Takeover>,
}

/// The provider that took over a service (TS 119 612 §5.5.9.3).
#[derive(Debug)]
#[non_exhaustive]
pub struct Takeover {
    /// Where its consequences are described, a URI.
    pub information: OwnedText,
    /// The name of the provider in each language.
    pub provider_names: OwnedVec<OwnedText>,
    /// The name of the operator of its scheme in each language.
    pub operator_names: OwnedVec<OwnedText>,
    /// The territory of its scheme.
    pub territory: Option<OwnedText>,
}

/// A digital identity of a service (TS 119 612 §5.5.3).
#[derive(Debug)]
#[non_exhaustive]
pub enum Identity {
    /// A certificate, DER.
    Certificate(OwnedVec<u8>),
    /// A subject name, as the list writes it.
    SubjectName(OwnedText),
    /// A subject key identifier.
    SubjectKeyIdentifier(OwnedVec<u8>),
    /// A key value, or an identity only the scheme of the list defines. The
    /// publication has it.
    Uninterpreted,
}

/// Qualifiers, and the conditions a certificate has them under.
#[derive(Debug)]
#[non_exhaustive]
pub struct Qualification {
    /// Whether the certificate has to be rejected when a part of this is not
    /// understood.
    pub critical: bool,
    /// The qualifiers, URIs, granted together.
    pub qualifiers: OwnedVec<OwnedText>,
    /// The conditions. One that has children comes after them, and the last
    /// one is the whole.
    pub conditions: OwnedVec<Condition>,
}

/// A condition on a certificate. The children are positions in
/// [`Qualification::conditions`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Condition {
    /// Every child holds.
    All(OwnedVec<usize>),
    /// At least one child holds.
    AtLeastOne(OwnedVec<usize>),
    /// No child holds.
    None(OwnedVec<usize>),
    /// Its key usage has every `required` bit and no `forbidden` one. Bit 0 of
    /// RFC 5280 §4.2.1.3 is the least significant.
    KeyUsage {
        /// The bits that have to be set.
        required: u16,
        /// The bits that have to be clear.
        forbidden: u16,
    },
    /// It has every one of these certificate policies.
    Policies(OwnedVec<OwnedOid>),
    /// It has every one of these extended key usages.
    ExtendedKeyUsage(OwnedVec<OwnedOid>),
    /// Its subject has every one of these attributes.
    SubjectAttributes(OwnedVec<OwnedOid>),
    /// It is not known what this asks for, so nothing is known to satisfy it.
    Unknown,
}
