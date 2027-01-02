// The example of the README needs the built-in format and provider.
#![cfg_attr(
    all(feature = "xades", feature = "rustcrypto"),
    doc = include_str!("../README.md")
)]
#![cfg_attr(
    not(all(feature = "xades", feature = "rustcrypto")),
    doc = "Validate signed documents with one call."
)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod ades;
#[cfg(feature = "eu-trusted-lists")]
pub mod eu;
pub mod format;
#[cfg(feature = "jws")]
pub mod jws;
#[cfg(feature = "eu-trusted-lists")]
pub mod trusted_list;
mod validator;
#[cfg(feature = "xades")]
pub mod xades;

pub use ades::{
    AnchorRecognition, Axes, Baseline, Chain, Coverage, Covered, CustomFinding, Decision,
    Diagnostic, Element, Elements, Indication, Integrity, Level, Missing, Object, ObjectState,
    Qualification, Report, Responder, SignatureReport, Stage, Stamped, Status, SubIndication,
    Timestamp, TimestampAuthority, TimestampState, Trust, TrustAnchor, TrustRecognition, Utc,
    temporal,
};
pub use format::{Cancellation, Detached, Evidence, FormatId};
pub use structured_asn1::memory::{Memory, MemoryAccount, MemoryError, OwnedText, OwnedVec, Work};
pub use validator::{SignedInput, Validation, Validator};
#[cfg(all(feature = "xades", feature = "rustcrypto"))]
pub use xades::RustCryptoProvider;
#[cfg(feature = "xades")]
pub use xades::{CryptoProvider, PolicyProfile, ValidationConstraints};

/// The original failure, with its own type and causes.
pub type Cause = alloc::boxed::Box<dyn core::error::Error + Send + Sync + 'static>;

/// An operation that did not complete. None of these is a finding about a
/// signature: an invalid signature is part of a report.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The account of the operation, or one a format opens under its policy's
    /// limits, refused more work or memory. The same input can complete on a
    /// larger one.
    #[error("the operation's account refused more: {0}")]
    Resource(#[from] MemoryError),
    /// The caller cancelled the operation.
    #[error("the operation was cancelled")]
    Cancelled,
    /// No composed format recognizes the document. It is not known to be
    /// unsigned.
    #[error("no composed signature format recognizes the document")]
    UnknownFormat,
    /// The selected format is not composed.
    #[error("the signature format {0} is not composed")]
    FormatUnavailable(FormatId),
    /// More than one format recognizes the document; the caller selects one.
    #[error("the document is both {first} and {second}")]
    Ambiguous {
        /// The first format that recognizes it.
        first: FormatId,
        /// The next one.
        second: FormatId,
    },
    /// The document is not of the selected format.
    #[error("the document is not {0}")]
    NotThisFormat(FormatId),
    /// The document looks like this format and does not read as it, or
    /// exceeds what the format's policy admits.
    #[error("the {format} document does not read: {cause}")]
    Unreadable {
        /// The format.
        format: FormatId,
        /// Why it does not read.
        #[source]
        cause: Cause,
    },
    /// The configuration or the request contradicts itself.
    #[error("{0}")]
    Invalid(&'static str),
    /// The format could not complete a check, for example because the
    /// cryptographic provider failed.
    #[error("the {format} validation did not complete: {cause}")]
    Incomplete {
        /// The format.
        format: FormatId,
        /// Why it did not.
        #[source]
        cause: Cause,
    },
}
