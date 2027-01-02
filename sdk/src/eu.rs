//! The EU lists of trusted lists, authenticated (ETSI TS 119 615 V1.3.1 §4.1
//! and §4.2).
//!
//! The Commission publishes a list of the trusted lists of the member states
//! (LOTL). The Official Journal says where, and which certificates may sign
//! it. When the signers change, an instance of the LOTL stays published as a
//! *pivot*: it names the new ones and is signed by an old one.
//!
//! An application states the [`Authority`] it starts from and supplies the
//! bytes of every publication. Nothing is fetched or stored here:
//!
//! 1. [`Importer::open`] reads the LOTL, and [`Lotl::needed`] names the other
//!    publications its authentication takes.
//! 2. [`Lotl::authenticate`] follows the pivots from the authority to the LOTL.
//! 3. [`Update::admit`] takes the national lists, each at its own pace. One
//!    that is refused leaves the list of the previous generation in place.
//! 4. [`Update::finish`] makes the new [`Generation`]. Until then, and if the
//!    update is dropped, the previous one is unchanged.
//!
//! To keep a generation, an application stores the authority, the time, the
//! LOTL, what [`Lotl::needed`] named, the national lists in use and
//! [`Generation::accepted`]. The same steps at that time rebuild it, without a
//! previous generation, and authenticate everything again.
//! [`Request::accepted`] then bounds the next updates as before: a list that is
//! no longer in use, such as after a change of its signer, cannot be replaced
//! by an older one.
//!
//! A generation says which lists are authentic and what they state. It makes
//! nothing in them a trust anchor.
//!
#![cfg_attr(feature = "rustcrypto", doc = "```rust,no_run")]
#![cfg_attr(not(feature = "rustcrypto"), doc = "```rust,ignore")]
//! use structured_signature::eu::{Authority, Availability, Generation, Importer, Request};
//! use structured_signature::format::Operation;
//! use structured_signature::{Detached, Memory, PolicyProfile, RustCryptoProvider, Utc};
//!
//! # fn fetch(_: &str) -> std::io::Result<Vec<u8>> { unimplemented!() }
//! fn update(
//!     authority: &Authority,
//!     previous: Option<&Generation>,
//!     at: i64,
//!     utc: &Utc,
//!     account: &Memory,
//! ) -> Result<Generation, Box<dyn std::error::Error>> {
//!     let importer = Importer::new(RustCryptoProvider, PolicyProfile::Xades)?;
//!     let operation = Operation::new(account, None);
//!     let request = Request { authority, at, utc, previous, accepted: &[] };
//!     let lotl = importer.open(&fetch(&authority.location)?, request, &operation)?;
//!
//!     let mut fetched = Vec::new();
//!     for location in lotl.needed() {
//!         fetched.push((location, fetch(location)?));
//!     }
//!     let publications: Vec<_> = fetched
//!         .iter()
//!         .map(|(name, bytes)| Detached { name, bytes })
//!         .collect();
//!     let mut update = lotl.authenticate(&publications, &operation)?;
//!
//!     let location = update
//!         .pointers()
//!         .find(|pointer| pointer.territory.as_deref() == Some("DE"))
//!         .map(|pointer| pointer.location.to_string());
//!     if let Some(location) = location {
//!         // A failure here leaves the list of the previous generation.
//!         if let Err(error) = update.admit("DE", &fetch(&location)?, &operation) {
//!             eprintln!("{error}");
//!         }
//!     }
//!     let generation = update.finish();
//!     if let Some(Availability::Listed(list)) = generation.list("DE") {
//!         println!("DE {}: {} providers", list.sequence_number(), list.providers().len());
//!     }
//!     Ok(generation)
//! }
//! ```

mod authenticate;
mod update;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use structured_asn1::memory::{MemoryError, Work};
use xml_sec::policy::{TrustAnchorSigner, XadesSyntax};

pub use update::{Accepted, Availability, Generation, Lotl, Update};

use crate::format::Operation;
use crate::xades::{CryptoProvider, PolicyProfile, Xades, XadesPolicy};
use crate::{Cause, Decision, Error, Utc};

/// What an application takes as true of the LOTL: the facts of one publication
/// in the Official Journal of the European Union, obtained and checked by
/// people or carried over from [`Generation::next_authority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// The URL of the publication, exactly as the LOTL names it.
    pub publication: String,
    /// Where the LOTL is published.
    pub location: String,
    /// The certificates that may sign it, DER.
    pub certificates: Vec<Vec<u8>>,
}

/// What an update starts from.
#[derive(Clone, Copy)]
pub struct Request<'r> {
    /// Who may publish the LOTL.
    pub authority: &'r Authority,
    /// The current time, in seconds since 1970 UTC, from a clock the
    /// application trusts.
    pub at: i64,
    /// The leap seconds known.
    pub utc: &'r Utc,
    /// The active generation. Nothing older than what was accepted up to it is
    /// accepted now. Each of its lists stays until a newer one is admitted, as
    /// long as the LOTL names its signer. It has to come from an importer with
    /// a policy at least as strict.
    pub previous: Option<&'r Generation>,
    /// What [`Generation::accepted`] said of a generation that is rebuilt from
    /// storage to become the active one. Otherwise empty.
    pub accepted: &'r [Accepted],
}

/// Why an update, or a step of it, was not carried out. Nothing changed, and
/// the same step can be repeated.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// It did not complete. This says nothing about the publications.
    #[error(transparent)]
    Stopped(#[from] Error),
    /// A publication is not acceptable.
    #[error("{location}: {reason}")]
    Refused {
        /// Where the publication is from.
        location: String,
        /// What is wrong with it.
        #[source]
        reason: Refusal,
    },
}

impl UpdateError {
    fn refused(location: &str, reason: Refusal) -> Self {
        Self::Refused {
            location: location.into(),
            reason,
        }
    }
}

impl From<MemoryError> for UpdateError {
    fn from(refusal: MemoryError) -> Self {
        Self::Stopped(refusal.into())
    }
}

/// What is wrong with a publication. The names in parentheses are the
/// sub-statuses of TS 119 615 it corresponds to.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    /// It does not read as XML, or exceeds what the policy admits.
    #[error("it does not read: {0}")]
    Unreadable(#[source] Cause),
    /// It is no trusted list of TS 119 612.
    #[error("it is no trusted list")]
    Malformed,
    /// Its rules for reading are of a version that is not known.
    #[error("version {0} of trusted lists is not known")]
    Version(u64),
    /// It is a trusted list, but of another type or territory.
    #[error("it is another list than the one expected here")]
    AnotherList,
    /// It has a critical extension that is not understood.
    #[error("a critical extension of it is not understood")]
    CriticalExtension,
    /// It has no signature of the form TS 119 612 Annex B requires, which
    /// covers the whole list.
    #[error("no signature of the required form covers it")]
    SignatureForm,
    /// Its signature was not validated
    /// (`LOTL_SIGNATURE_VERIFICATION_FAILED`,
    /// `PIVOT_i_SIGNATURE_VERIFICATION_FAILED`,
    /// `EUTL_SIGNATURE_VERIFICATION_FAILED`).
    #[error("its signature was not validated: {0:?}")]
    Signature(Decision),
    /// The certificate that signed it is not one of those `by` names
    /// (`…_SIGNER_CERT_NOT_AUTHENTICATED_BY_…`). A certificate that one of
    /// them issued is not named.
    #[error("its signer is not named by {by}")]
    Signer {
        /// The publication that names the signers: the list itself, a pivot,
        /// the LOTL, or the Official Journal.
        by: String,
    },
    /// The LOTL does not name the publication of the authority
    /// (`OJEU_LOCATION_INPUT_NOT_MATCHING_OJEU_LOCATION_IN_LOTL`).
    #[error("it does not name the publication {0}")]
    Publication(String),
    /// A publication the authentication needs was not supplied.
    #[error("it was not supplied")]
    NotSupplied,
    /// Two publications that have to be the same are not, or two lists have
    /// the same number (`LOTL_FILE_CONFLICT`).
    #[error("another publication contradicts it")]
    Conflict,
    /// Its next update is overdue (`LOTL_NEXTUPDATE_PASSED`). National lists
    /// are not refused for this; they say so themselves.
    #[error("its next update is overdue")]
    Expired,
    /// It is older than the one accepted before.
    #[error("number {offered} is older than number {active}, which was accepted before")]
    Rollback {
        /// The number of the accepted one.
        active: u64,
        /// Its own number.
        offered: u64,
    },
    /// The LOTL does not point to a list of this territory, or to more than
    /// one.
    #[error("the list of trusted lists names no one list for it")]
    NotListed,
}

/// Authenticates the EU lists under one policy.
pub struct Importer {
    format: Xades,
}

impl Importer {
    /// An importer under the policy `profile`, which also reads the older
    /// forms of `XAdES` that pivots in use are signed in.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when `provider` cannot carry out the profile.
    pub fn new(
        provider: impl CryptoProvider + 'static,
        profile: PolicyProfile,
    ) -> Result<Self, Error> {
        let mut policy = XadesPolicy::from_profile(&provider, profile)?;
        policy.verification.xades_syntax = XadesSyntax::WithHistoricalVocabularies;
        Self::with_policy(Arc::new(provider), policy)
    }

    /// An importer under `policy`.
    ///
    /// Its rules of trust are not used: a list is signed by a certificate the
    /// authorized publication itself names, whoever issued it.
    ///
    /// # Errors
    /// Those of [`Xades::new`].
    pub fn with_policy(
        provider: Arc<dyn CryptoProvider>,
        mut policy: XadesPolicy,
    ) -> Result<Self, Error> {
        // TS 119 615 PRO-4.1.4-07 validates with the signer's certificate "as
        // directly trusted", which EN 319 102-1 §5.2.6.4 step 1(b) leaves to
        // the policy.
        policy.verification.key_trust.trust_anchor_signer = TrustAnchorSigner::Accepted;
        Ok(Self {
            format: Xades::new(provider, policy)?,
        })
    }

    /// Read the LOTL from the bytes published at the location of the
    /// authority. What it says is not authenticated yet.
    ///
    /// # Errors
    /// [`UpdateError`]
    pub fn open<'i, W: Work>(
        &'i self,
        lotl: &[u8],
        request: Request<'i>,
        operation: &Operation<'_, W>,
    ) -> Result<Lotl<'i>, UpdateError> {
        Lotl::open(&self.format, lotl, request, operation)
    }
}
